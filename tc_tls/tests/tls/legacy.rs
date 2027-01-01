use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::thread;
use std::time::Duration;

use tc_algo::params::generate::DsaParameters;
use tc_asn1_x509::ext::{Extension, KeyPurposeId, KeyUsage};
use tc_bigint::{ArrayEncoding, PaddedBigUint};
use tc_tls::protocol::{AlertDescription, NamedGroup, SignatureScheme};
use tc_tls::{
    ChannelBinding, CipherSuite, PreSharedKey, ProtocolVersion, SrpCredentials, SrpGroup,
    SrpVerifier, TlsClientParams, TlsClientSessions, TlsCredentials, TlsCrypto, TlsServerParams,
    TlsServerSessions, TlsSettings,
};

use crate::support::{
    CA, HOST, Key, Pipe, client_params, connected, exchange, handshake, handshake_over,
    received_alert, sent_alert, server_params,
};

const P256: Key = Key::Ec("secp256r1");
const TLS_1_0: ProtocolVersion = ProtocolVersion::TLS_1_0;
const TLS_1_1: ProtocolVersion = ProtocolVersion::TLS_1_1;
const TLS_1_2: ProtocolVersion = ProtocolVersion::TLS_1_2;
const TLS_1_3: ProtocolVersion = ProtocolVersion::TLS_1_3;
const OLD: [ProtocolVersion; 3] = [TLS_1_0, TLS_1_1, TLS_1_2];

// 產生一組要很久，所以寫死
const DSA_P: &str = "\
    c8096cb03150ef3bddaaf384d92e1e5e1b6b05031eae5da3d42db0f9be2f4b2f705cecff4ca2a2c5\
    d3fa1f9dc708a31422b93bd50d08a4f3ffbaff33d6977eec03e66acea5806f06a5e1ad357b0b2ac2\
    0be0e903ee7905ea3c51f67fc56511ae314fc1e4ec9a6222a4ab372384f362fafa72950657bff986\
    7d7204a1ab02fb29";
const DSA_Q: &str = "\
    8efc345a54be2c2325b254aea413e4b3029e06a7d99c97e561120643";
const DSA_G: &str = "\
    6a8cdfabf31fde3e67dd49bc0efd6e87268fdbf3bd95627053b883480e207abfbe18580027752b00\
    e5438078448289dca5cab24d7adec3f9f345321b50594e8f184c02f7fe3e7f605811fc33c05b8647\
    dff3ccc549e73a82627b156bddb0db99bf0456b1992ceada0984d04614fe30bc150663cd841759e7\
    12079e524f67db7c";

pub fn dsa_domain() -> DsaParameters {
    let number = |digits: &str| {
        let pairs = (0..digits.len()).step_by(2);
        let bytes: Vec<u8> = pairs
            .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).unwrap())
            .collect();
        let Ok(value) = PaddedBigUint::from_be(&bytes);
        value
    };
    DsaParameters::new(number(DSA_P), number(DSA_Q), number(DSA_G))
}

pub fn settings(versions: &[ProtocolVersion], suites: &[CipherSuite]) -> TlsSettings {
    let mut schemes = vec![
        SignatureScheme::ECDSA_SECP256R1_SHA256,
        SignatureScheme::RSA_PSS_RSAE_SHA256,
        SignatureScheme::RSA_PKCS1_SHA256,
    ];
    schemes.extend([SignatureScheme::DSA_SHA256, SignatureScheme::DSA_SHA1]);
    TlsSettings::default()
        .with_versions(versions.to_vec())
        .with_cipher_suites(suites.to_vec())
        .with_signature_schemes(schemes)
}

fn psk() -> Vec<PreSharedKey> {
    vec![PreSharedKey::new("device", [7; 20])]
}

fn srp_client() -> SrpCredentials {
    SrpCredentials::new("alice", "password123")
}

fn with_srp(server: TlsServerParams, group: SrpGroup) -> TlsServerParams {
    let verifier = SrpVerifier::from_password(&TlsCrypto::default(), group, &srp_client()).unwrap();
    server.with_srp(Arc::new(vec![verifier]), group, [5; 32])
}

// 各個測試共用，產生一次就好
static IDENTITIES: LazyLock<(Vec<TlsCredentials>, Arc<Vec<SrpVerifier>>)> = LazyLock::new(|| {
    let keys = [P256, Key::Rsa, Key::Dsa];
    let group = SrpGroup::Rfc5054Bits2048;
    let verifier = SrpVerifier::from_password(&TlsCrypto::default(), group, &srp_client());
    let credentials = keys.map(|key| CA.server(key)).to_vec();
    (credentials, Arc::new(vec![verifier.unwrap()]))
});

// 每一種身分都準備好，由 cipher suite 決定用哪一種
pub fn everything(settings: &TlsSettings) -> (TlsClientParams, TlsServerParams) {
    let client = client_params()
        .with_settings(settings.clone())
        .with_pre_shared_keys(psk())
        .with_srp(srp_client());
    let (credentials, verifiers) = &*IDENTITIES;
    let server = TlsServerParams::new(credentials.clone())
        .with_settings(settings.clone())
        .with_pre_shared_keys(Arc::new(psk()))
        .with_srp(verifiers.clone(), SrpGroup::Rfc5054Bits2048, [5; 32]);
    (client, server)
}

// 名稱看得出來的性質；用來對照實作裡的表
pub struct Name(pub &'static str);

impl Name {
    // 名稱只存在原始碼裡
    pub fn of(suite: CipherSuite) -> Self {
        let code = format!("Self(0x{:04X});", u16::from_be_bytes(suite.to_be_bytes()));
        let line = include_str!("../../src/cipher_suite.rs")
            .lines()
            .find(|line| line.ends_with(&code));
        let name = line.and_then(|line| line.trim().strip_prefix("pub const "));
        Self(name.and_then(|name| name.split(':').next()).unwrap_or(""))
    }

    fn has(&self, part: &str) -> bool {
        self.0.contains(part)
    }

    fn fits(&self, version: ProtocolVersion) -> bool {
        // RFC 5487 的 PSK 例外；只有這些的 SHA-2 可以用在 TLS 1.2 以前
        let old_psk = self.has("PSK_WITH") && self.has("_CBC_") && !self.has("ARIA");
        version == TLS_1_2 || self.0.ends_with("_CBC_SHA") || old_psk
    }

    fn is_resumable(&self) -> bool {
        !self.has("SRP") && !self.has("ANON")
    }
}

pub fn legacy_suites() -> Vec<CipherSuite> {
    let is_known = |suite: CipherSuite| {
        let settings = settings(&[TLS_1_2], &[suite]);
        let (client, _) = everything(&settings);
        // 認得的才會送出東西，然後發現對方不在
        let (left, _) = Pipe::pair();
        let result = tc_tls::TlsStream::connect(left, &client);
        !matches!(result, Err(tc_tls::TlsError::Io(error))
            if error.kind() == std::io::ErrorKind::InvalidInput)
    };
    (0..0xD100_u16)
        .filter(|id| *id < 0x200 || *id >= 0xC000)
        .map(|id| CipherSuite::from_be_bytes(id.to_be_bytes()))
        .filter(|suite| {
            let name = Name::of(*suite).0;
            let modern = [
                "_AES_128_GCM",
                "_AES_256_GCM",
                "_AES_128_CCM",
                "_AES_256_CCM",
            ];
            let modern = name.contains("CHACHA20") || modern.iter().any(|one| name.contains(one));
            let modern = modern && name.starts_with("TLS_ECDHE_");
            name.contains("_WITH_") && !modern && is_known(*suite)
        })
        .collect()
}

#[test]
fn every_legacy_cipher_suite_carries_data_in_the_versions_it_fits() {
    let suites = legacy_suites();
    assert_eq!(suites.len(), LEGACY_SUITES);
    let next = AtomicUsize::new(0);
    let run = || {
        loop {
            let index = next.fetch_add(1, Ordering::Relaxed);
            let Some(&suite) = suites.get(index) else {
                break;
            };
            let name = Name::of(suite);
            let fitting: Vec<_> = OLD.into_iter().filter(|&old| name.fits(old)).collect();
            // 輪流用不同的版本，每個組合都做太久
            let version = fitting[index % fitting.len()];
            let (client, server) = everything(&settings(&[version], &[suite]));
            let (mut client, mut server) = connected(&client, &server);
            for stream in [&client, &server] {
                assert_eq!(stream.protocol_version(), version);
                assert_eq!(stream.cipher_suite(), suite);
                assert_eq!(
                    stream.psk_identity().is_some(),
                    name.has("PSK"),
                    "{suite:?}"
                );
                assert_eq!(
                    stream.srp_identity().is_some(),
                    name.has("SRP"),
                    "{suite:?}"
                );
            }
            let anonymous = name.has("ANON") || name.has("SRP_SHA_WITH");
            let without = anonymous || (name.has("PSK") && !name.has("RSA_PSK"));
            assert_eq!(client.peer_certificates().is_empty(), without, "{suite:?}");
            exchange(&mut client, &mut server);
            for &old in OLD.iter().filter(|&&old| !name.fits(old)) {
                let (client, _) = everything(&settings(&[old], &[suite]));
                let (left, _) = Pipe::pair();
                let result = tc_tls::TlsStream::connect(left, &client);
                assert!(matches!(result, Err(tc_tls::TlsError::Io(_))), "{suite:?}");
            }
        }
    };
    thread::scope(|scope| {
        for _ in 0..3 {
            scope.spawn(run);
        }
    });
}

const LEGACY_SUITES: usize = 214;

const RSA: CipherSuite = CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA;
const DHE: CipherSuite = CipherSuite::TLS_DHE_RSA_WITH_AES_256_CBC_SHA;
const ECDHE: CipherSuite = CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA;
const SRP: CipherSuite = CipherSuite::TLS_SRP_SHA_WITH_AES_128_CBC_SHA;
const ANON: CipherSuite = CipherSuite::TLS_ECDH_ANON_WITH_AES_128_CBC_SHA;
const MODERN: CipherSuite = CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256;

#[test]
fn nothing_old_is_used_unless_it_is_listed() {
    let (client, server) = connected(&client_params(), &server_params(P256));
    assert_eq!(client.protocol_version(), TLS_1_3);
    drop(server);
    // 預設的伺服器不接受只會舊東西的用戶端
    for (versions, suite) in [(&[TLS_1_1][..], ECDHE), (&[TLS_1_2], RSA)] {
        let (client, _) = everything(&settings(versions, &[suite]));
        let (client, server) = handshake(&client, &server_params(Key::Rsa));
        sent_alert(server);
        received_alert(client);
    }
}

#[test]
fn every_client_key_type_signs_and_every_application_length_survives_in_every_old_version() {
    for version in OLD {
        for (key, suite) in [(P256, ECDHE), (Key::Rsa, RSA), (Key::Dsa, DHE)] {
            let settings = settings(&[version], &[suite]);
            let client = client_params()
                .with_settings(settings.clone())
                .with_credentials(CA.client(key));
            let server = TlsServerParams::new(vec![CA.server(P256), CA.server(Key::Rsa)])
                .with_settings(settings)
                .with_required_client_certificate(CA.verifier());
            let (mut client, mut server) = connected(&client, &server);
            assert_eq!(server.peer_certificates().len(), 1);
            for len in [
                1,
                15,
                16,
                17,
                255,
                (1 << 14) - 1,
                1 << 14,
                (1 << 14) + 1,
                40000,
            ] {
                let sent: Vec<u8> = (0..len).map(|i| i as u8).collect();
                let mut received = vec![0; len];
                client.write_all(&sent).unwrap();
                server.read_exact(&mut received).unwrap();
                assert!(sent == received);
                server.write_all(&sent).unwrap();
                client.read_exact(&mut received).unwrap();
                assert!(sent == received);
            }
            exchange(&mut client, &mut server);
        }
    }
}

#[test]
fn the_newest_common_version_wins_and_a_removed_one_is_noticed() {
    let suites = [CipherSuite::TLS_AES_128_GCM_SHA256, MODERN, ECDHE];
    let lists: [&[ProtocolVersion]; 5] = [
        &[TLS_1_0],
        &[TLS_1_0, TLS_1_1],
        // 順序沒有影響
        &[TLS_1_0, TLS_1_2, TLS_1_1],
        &[TLS_1_2, TLS_1_3],
        &[TLS_1_3, TLS_1_2, TLS_1_1, TLS_1_0],
    ];
    for client in lists {
        for server in lists {
            let fits = |version: ProtocolVersion| -> Vec<CipherSuite> {
                let is_tls13 = version == TLS_1_3;
                let suites = suites.into_iter();
                suites
                    .filter(|suite| Name::of(*suite).0.starts_with("TLS_AES") == is_tls13)
                    .collect()
            };
            let suites_of = |versions: &[ProtocolVersion]| {
                let mut all: Vec<_> = versions.iter().flat_map(|&one| fits(one)).collect();
                all.sort_by_key(|suite| suite.to_be_bytes());
                all.dedup();
                all
            };
            let client_params = client_params().with_settings(settings(client, &suites_of(client)));
            let server_params =
                server_params(P256).with_settings(settings(server, &suites_of(server)));
            let common = client.iter().filter(|version| server.contains(version));
            let (left, right) = handshake(&client_params, &server_params);
            match common.max_by_key(|version| version.as_u16()) {
                Some(version) => assert_eq!(left.unwrap().protocol_version(), *version),
                None => {
                    assert_eq!(sent_alert(right), AlertDescription::PROTOCOL_VERSION);
                }
            }
        }
    }

    // 中間人把 supported_versions 拿掉並改小 legacy_version，伺服器就只看得到 TLS 1.1；它在 random 說出自己
    // 其實會更新的，用戶端就會發現
    let (left, right) = Pipe::pair();
    let mut first = true;
    let left = left.tamper(move |mut bytes| {
        if std::mem::take(&mut first) {
            bytes[10] = 2;
            let position = bytes
                .windows(4)
                .position(|four| four == [0, 43, 0, 9])
                .unwrap();
            bytes[position] = 0xFE;
        }
        bytes
    });
    let all = [TLS_1_3, TLS_1_2, TLS_1_1, TLS_1_0];
    let settings = settings(&all, &suites);
    let (client, server) = handshake_over(
        (left, right),
        &client_params().with_settings(settings.clone()),
        &server_params(P256).with_settings(settings),
    );
    assert_eq!(sent_alert(client), AlertDescription::ILLEGAL_PARAMETER);
    assert_eq!(received_alert(server), AlertDescription::ILLEGAL_PARAMETER);
}

#[test]
fn a_fallback_signal_is_refused_when_a_newer_version_was_possible() {
    let scsv = CipherSuite::TLS_FALLBACK_SCSV.to_be_bytes();
    for (newest, expected) in [(TLS_1_2, true), (TLS_1_1, false)] {
        let (left, right) = Pipe::pair();
        let mut first = true;
        // 把用戶端清單裡用不到的那個換成訊號
        let left = left.tamper(move |mut bytes| {
            if std::mem::take(&mut first) {
                let unused = RSA.to_be_bytes();
                let position = bytes.windows(2).position(|two| two == unused).unwrap();
                bytes[position..position + 2].copy_from_slice(&scsv);
            }
            bytes
        });
        let (_, server) = handshake_over(
            (left, right),
            &client_params().with_settings(settings(&[TLS_1_1], &[ECDHE, RSA])),
            &server_params(P256).with_settings(settings(&[newest, TLS_1_1], &[ECDHE, RSA])),
        );
        let alert = match server {
            Err(tc_tls::TlsError::FatalAlert { description, .. }) => description,
            Err(tc_tls::TlsError::FatalAlertReceived(description)) => description,
            _ => panic!("the changed hello was accepted"),
        };
        assert_eq!(alert == AlertDescription::INAPPROPRIATE_FALLBACK, expected);
    }
}

#[test]
fn sessions_resume_within_one_version_only() {
    let sessions = Arc::new(TlsClientSessions::new(4));
    let server_sessions = Arc::new(TlsServerSessions::new(64, Duration::from_secs(60)));
    let connect = |version: ProtocolVersion, suite: CipherSuite| {
        let (client, server) = everything(&settings(&[version], &[suite]));
        let (mut client, mut server) = connected(
            &client.with_sessions(sessions.clone()),
            &server.with_sessions(server_sessions.clone()),
        );
        assert_eq!(client.is_resumed(), server.is_resumed());
        let export = |stream: &tc_tls::TlsStream<Pipe>| {
            stream.export_keying_material("label", None, 50).unwrap()
        };
        assert_eq!(*export(&client), *export(&server));
        let unique = |stream: &tc_tls::TlsStream<Pipe>| {
            stream.channel_binding(ChannelBinding::TlsUnique).unwrap()
        };
        assert!(unique(&client).is_some_and(|value| value.len() == 12));
        assert_eq!(unique(&client), unique(&server));
        exchange(&mut client, &mut server);
        client.is_resumed()
    };
    for version in OLD {
        assert!(!connect(version, RSA));
        assert!(connect(version, RSA));
        assert!(connect(version, RSA));
    }
    assert!(!connect(
        TLS_1_2,
        CipherSuite::TLS_RSA_PSK_WITH_AES_128_CBC_SHA
    ));
    assert!(connect(
        TLS_1_2,
        CipherSuite::TLS_RSA_PSK_WITH_AES_128_CBC_SHA
    ));
    // 匿名的與 SRP 的每次都重來
    for suite in [ANON, SRP] {
        assert!(!connect(TLS_1_1, suite));
        assert!(!connect(TLS_1_1, suite));
        assert!(!Name::of(suite).is_resumable());
    }
}

#[test]
fn a_finite_field_group_follows_both_lists_and_small_ones_are_refused() {
    const SMALL: NamedGroup = NamedGroup::FFDHE2048;
    const LARGE: NamedGroup = NamedGroup::FFDHE3072;
    let suites = [DHE];
    let with = |groups: &[NamedGroup]| {
        let mut all = vec![NamedGroup::X25519];
        all.extend(groups);
        settings(&[TLS_1_2], &suites).with_groups(all)
    };
    for (client, server, expected) in [
        (&[][..], &[][..], Some(SMALL)),
        (&[], &[LARGE], Some(LARGE)),
        (&[SMALL, LARGE], &[LARGE, SMALL], Some(LARGE)),
        (&[SMALL], &[LARGE, SMALL], Some(SMALL)),
        (&[SMALL], &[], Some(SMALL)),
        // 用戶端說了要哪些，就不能用別的
        (&[LARGE], &[SMALL], None),
        (&[LARGE], &[], None),
    ] {
        let (client, server) = handshake(
            &client_params().with_settings(with(client)),
            &server_params(Key::Rsa).with_settings(with(server)),
        );
        match expected {
            Some(group) => {
                assert_eq!(client.unwrap().named_group(), Some(group));
                assert_eq!(server.unwrap().named_group(), Some(group));
            }
            None => assert_eq!(sent_alert(server), AlertDescription::HANDSHAKE_FAILURE),
        }
    }
    let (client, server) = handshake(
        &client_params().with_settings(with(&[]).with_min_dh_prime_bits(3072)),
        &server_params(Key::Rsa).with_settings(with(&[])),
    );
    assert_eq!(sent_alert(client), AlertDescription::INSUFFICIENT_SECURITY);
    received_alert(server);
}

fn srp_params(client: SrpCredentials, group: SrpGroup) -> (TlsClientParams, TlsServerParams) {
    let settings = settings(&[TLS_1_2], &[SRP]);
    let client = TlsClientParams::without_verifier(HOST)
        .with_settings(settings.clone())
        .with_srp(client);
    let server = TlsServerParams::new(Vec::new()).with_settings(settings);
    (client, with_srp(server, group))
}

#[test]
fn a_wrong_password_and_an_unknown_account_fail_alike() {
    let group = SrpGroup::Rfc5054Bits2048;
    let (client, server) = srp_params(srp_client(), group);
    let (mut client, mut server) = connected(&client, &server);
    assert_eq!(client.srp_identity(), Some(&b"alice"[..]));
    assert_eq!(server.srp_identity(), Some(&b"alice"[..]));
    assert!(client.peer_certificates().is_empty());
    exchange(&mut client, &mut server);

    for (identity, password) in [("alice", "password124"), ("mallory", "password123")] {
        let (client, server) = srp_params(SrpCredentials::new(identity, password), group);
        let (client, server) = handshake(&client, &server);
        // 伺服器解不開用戶端的 Finished
        assert_eq!(sent_alert(server), AlertDescription::BAD_RECORD_MAC);
        assert_eq!(received_alert(client), AlertDescription::BAD_RECORD_MAC);
    }

    let (client, server) = srp_params(srp_client(), SrpGroup::Rfc5054Bits1024);
    let (client, _) = handshake(&client, &server);
    assert_eq!(sent_alert(client), AlertDescription::INSUFFICIENT_SECURITY);
}

#[test]
fn the_salt_of_an_unknown_account_stays_the_same_but_differs_between_accounts() {
    let group = SrpGroup::Rfc5054Bits2048;
    let salt = |identity: &str| {
        let (client, server) = srp_params(SrpCredentials::new(identity, "x"), group);
        let (left, right) = Pipe::pair();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let record = seen.clone();
        let right = right.tamper(move |bytes| {
            record.lock().unwrap().extend_from_slice(&bytes);
            bytes
        });
        let _ = handshake_over((left, right), &client, &server);
        let seen = seen.lock().unwrap();
        // g 的長度與值之後就是 salt
        let start = seen
            .windows(4)
            .position(|four| four == [0, 1, 2, 16])
            .unwrap()
            + 4;
        seen[start..start + 16].to_vec()
    };
    assert_eq!(salt("mallory"), salt("mallory"));
    assert_ne!(salt("mallory"), salt("trent"));
    assert_eq!(salt("alice").len(), 16);
}

#[test]
fn secrets_of_srp_are_not_printed() {
    let credentials = SrpCredentials::new("alice", "hunter2");
    let crypto = TlsCrypto::default();
    let verifier =
        SrpVerifier::from_password(&crypto, SrpGroup::Rfc5054Bits1024, &credentials).unwrap();
    for text in [format!("{credentials:?}"), format!("{verifier:?}")] {
        assert!(!text.contains(&format!("{:?}", b"hunter2")));
        assert!(!text.contains("verifier: "));
    }
}

#[test]
fn a_required_client_certificate_rules_out_passwords_and_anonymity() {
    for suite in [ANON, SRP, CipherSuite::TLS_PSK_WITH_AES_128_CBC_SHA] {
        let (client, server) = everything(&settings(&[TLS_1_2], &[suite]));
        let server = server.with_required_client_certificate(CA.verifier());
        let (client, server) = handshake(&client, &server);
        assert_eq!(sent_alert(server), AlertDescription::HANDSHAKE_FAILURE);
        received_alert(client);
    }
    // 沒有強制就只是不要求
    let (client, server) = everything(&settings(&[TLS_1_2], &[ANON]));
    let server = server.with_optional_client_certificate(CA.verifier());
    let (_, server) = connected(&client, &server);
    assert!(server.peer_certificates().is_empty());
}

#[test]
fn an_anonymous_client_still_refuses_a_server_with_an_unverified_certificate() {
    let client = TlsClientParams::without_verifier(HOST);
    let mixed = settings(&[TLS_1_2], &[RSA, MODERN, ANON]);
    let server = server_params(P256).with_settings(mixed.clone());
    // 只提得出匿名的
    let (client, _) = connected(&client.clone().with_settings(mixed), &server);
    assert_eq!(client.cipher_suite(), ANON);
    // 伺服器以為是從 TLS 1.3 降下來的，但其實根本沒有提過
    let suites = [CipherSuite::TLS_AES_128_GCM_SHA256, ANON];
    let both = settings(&[TLS_1_3, TLS_1_2], &suites);
    let server = server_params(P256).with_settings(both.clone());
    let (client, _) = connected(
        &TlsClientParams::without_verifier(HOST).with_settings(both),
        &server,
    );
    assert_eq!(client.protocol_version(), TLS_1_2);

    let (left, _) = Pipe::pair();
    let alone = TlsClientParams::without_verifier(HOST);
    let result = tc_tls::TlsStream::connect(left, &alone);
    assert!(matches!(result, Err(tc_tls::TlsError::Io(error))
        if error.kind() == std::io::ErrorKind::InvalidInput));
}

#[test]
fn a_certificate_must_allow_the_key_exchange_it_is_used_for() {
    let issue = |key, usage: KeyUsage| -> TlsCredentials {
        let oid = "2.5.29.15".parse::<tc_asn1::Asn1Oid>().unwrap();
        let extension = Extension::with_value(oid, true, &usage).unwrap();
        CA.issue_with(key, HOST, KeyPurposeId::SERVER_AUTH.into(), Some(extension))
    };
    let static_ecdh = CipherSuite::TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256;
    let ecdhe_rsa = CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256;
    let encipherment = issue(Key::Rsa, KeyUsage::KEY_ENCIPHERMENT);
    let signing = issue(Key::Rsa, KeyUsage::DIGITAL_SIGNATURE);
    let agreement = issue(P256, KeyUsage::KEY_AGREEMENT);
    for (credentials, suite, works, strict) in [
        (&encipherment, RSA, true, false),
        (&encipherment, ecdhe_rsa, false, false),
        (&signing, RSA, false, false),
        (&signing, ecdhe_rsa, true, true),
        (&agreement, static_ecdh, true, false),
        (&agreement, MODERN, false, false),
    ] {
        for (verifier, expected) in [
            (CA.pkix_verifier(), strict),
            (CA.pkix_verifier().with_static_key_exchange(), works),
        ] {
            let client = TlsClientParams::new(HOST, Arc::new(verifier))
                .with_settings(settings(&[TLS_1_2], &[suite]));
            let server = TlsServerParams::new(vec![credentials.clone()])
                .with_settings(settings(&[TLS_1_2], &[suite]));
            let (client, _) = handshake(&client, &server);
            if expected {
                client.unwrap();
            } else {
                let alert = sent_alert(client);
                assert_eq!(alert, AlertDescription::UNSUPPORTED_CERTIFICATE);
            }
        }
    }
}

#[test]
fn a_changed_cbc_record_is_refused_in_every_old_version() {
    for version in OLD {
        let (client, server) = everything(&settings(&[version], &[ECDHE]));
        let (mut client, mut server) = connected(&client, &server);
        client.get_mut().set_tamper(|mut bytes| {
            let last = bytes.len() - 1;
            bytes[last] ^= 1;
            bytes
        });
        client.write_all(b"data").unwrap();
        // TLS 1.0 的第一筆只有一個位元組，沒有被改到
        let error = server.read_to_end(&mut Vec::new()).unwrap_err();
        let error = error.get_ref().unwrap().downcast_ref().unwrap();
        assert!(matches!(
            error,
            tc_tls::TlsError::FatalAlert {
                description: AlertDescription::BAD_RECORD_MAC,
                ..
            }
        ));
    }
}

#[test]
fn application_data_in_tls10_starts_with_a_record_of_one_byte() {
    for (version, expected) in [(TLS_1_0, 2), (TLS_1_1, 1)] {
        let (client, server) = everything(&settings(&[version], &[ECDHE]));
        let (mut client, mut server) = connected(&client, &server);
        let seen = Arc::new(std::sync::Mutex::new(HashMap::new()));
        let record = seen.clone();
        client.get_mut().set_tamper(move |bytes| {
            let mut rest = &bytes[..];
            while let [kind, 3, minor, high, low, ..] = *rest {
                *record.lock().unwrap().entry((kind, minor)).or_insert(0) += 1;
                rest = &rest[5 + usize::from(u16::from_be_bytes([high, low]))..];
            }
            bytes
        });
        client.write_all(b"data").unwrap();
        let mut buffer = [0; 4];
        server.read_exact(&mut buffer).unwrap();
        assert_eq!(&buffer, b"data");
        let expected = HashMap::from([((23, version.minor()), expected)]);
        assert_eq!(*seen.lock().unwrap(), expected);
    }
}
