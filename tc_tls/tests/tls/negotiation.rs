use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use tc_algo::params::generate::{MlDsaParameters, SlhDsaParameters};
use tc_asn1_x509::ext::KeyPurposeId;
use tc_tls::protocol::{
    AlertDescription, ClientHelloExtension, NamedGroup, ProtocolName, ProtocolNameList,
    SignatureScheme,
};
use tc_tls::{
    CipherSuite, ClientHello, ProtocolVersion, TlsClientParams, TlsCredentials, TlsError, TlsRead,
    TlsServerParams, TlsSettings, TlsStream,
};

use crate::support::{
    CA, Ca, HOST, Key, Pipe, client_params, connected, exchange, handshake, handshake_over, only,
    sent_alert, server_params,
};

const P256: Key = Key::Ec("secp256r1");
const VERSIONS: [ProtocolVersion; 2] = [ProtocolVersion::TLS_1_3, ProtocolVersion::TLS_1_2];

#[test]
fn the_highest_common_version_is_chosen() {
    for (client, server, expected) in [
        (&VERSIONS[..], &VERSIONS[..], ProtocolVersion::TLS_1_3),
        (&VERSIONS[1..], &VERSIONS[..], ProtocolVersion::TLS_1_2),
        (&VERSIONS[..], &VERSIONS[1..], ProtocolVersion::TLS_1_2),
    ] {
        let settings =
            |versions: &[ProtocolVersion]| TlsSettings::default().with_versions(versions.to_vec());
        let (mut client, mut server) = connected(
            &client_params().with_settings(settings(client)),
            &server_params(P256).with_settings(settings(server)),
        );
        assert_eq!(client.protocol_version(), expected);
        assert_eq!(server.protocol_version(), expected);
        exchange(&mut client, &mut server);
    }
}

#[test]
fn every_cipher_suite_carries_data_both_ways() {
    type S = CipherSuite;
    for (key, suites) in [
        (
            P256,
            &[
                S::TLS_AES_128_GCM_SHA256,
                S::TLS_AES_256_GCM_SHA384,
                S::TLS_CHACHA20_POLY1305_SHA256,
                S::TLS_AES_128_CCM_SHA256,
                S::TLS_AES_128_CCM_8_SHA256,
                S::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                S::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                S::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                S::TLS_ECDHE_ECDSA_WITH_AES_128_CCM,
                S::TLS_ECDHE_ECDSA_WITH_AES_256_CCM,
                S::TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8,
                S::TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8,
            ][..],
        ),
        (
            Key::Rsa,
            &[
                S::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                S::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                S::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            ],
        ),
    ] {
        for &suite in suites {
            // TLS 1.3 的 suite 編號都是 0x13xx
            let version = if suite.to_be_bytes()[0] == 0x13 {
                ProtocolVersion::TLS_1_3
            } else {
                ProtocolVersion::TLS_1_2
            };
            let settings = only(version).with_cipher_suites(vec![suite]);
            let (mut client, mut server) = connected(
                &client_params().with_settings(settings.clone()),
                &server_params(key).with_settings(settings),
            );
            assert_eq!(client.cipher_suite(), suite);
            assert_eq!(server.cipher_suite(), suite);
            exchange(&mut client, &mut server);
        }
    }
}

#[test]
fn every_group_agrees_on_a_secret_in_both_versions() {
    for group in [
        NamedGroup::X25519,
        NamedGroup::X448,
        NamedGroup::SECP256R1,
        NamedGroup::SECP384R1,
        NamedGroup::SECP521R1,
    ] {
        for version in VERSIONS {
            // 憑證用 Ed25519，曲線不受 supported_groups 限制
            let settings = only(version).with_groups(vec![group]);
            let (mut client, mut server) = connected(
                &client_params().with_settings(settings.clone()),
                &server_params(Key::Ed25519).with_settings(settings),
            );
            assert_eq!(client.named_group(), Some(group));
            assert_eq!(server.named_group(), Some(group));
            exchange(&mut client, &mut server);
        }
    }
}

#[test]
fn every_post_quantum_group_agrees_on_a_secret_directly_and_after_a_retry() {
    for group in [
        NamedGroup::MLKEM512,
        NamedGroup::MLKEM768,
        NamedGroup::MLKEM1024,
        NamedGroup::SECP256R1_MLKEM768,
        NamedGroup::X25519_MLKEM768,
        NamedGroup::SECP384R1_MLKEM1024,
    ] {
        let settings = |groups| only(ProtocolVersion::TLS_1_3).with_groups(groups);
        let server = server_params(P256).with_settings(settings(vec![group]));
        for groups in [vec![group], vec![NamedGroup::X25519, group]] {
            let client = client_params().with_settings(settings(groups));
            let (mut client, mut server) = connected(&client, &server);
            assert_eq!(client.named_group(), Some(group));
            assert_eq!(server.named_group(), Some(group));
            exchange(&mut client, &mut server);
        }
    }
}

#[test]
fn the_default_settings_agree_on_a_hybrid_group_and_fall_back_without_a_retry() {
    let (client, _) = connected(&client_params(), &server_params(P256));
    assert_eq!(client.named_group(), Some(NamedGroup::X25519_MLKEM768));

    // 傳統的公鑰一開始就送了，明文的握手記錄只有一筆，就是沒有第二個 ClientHello
    let (left, right) = Pipe::pair();
    let flights = Arc::new(AtomicUsize::new(0));
    let counter = flights.clone();
    let left = left.tamper(move |bytes| {
        counter.fetch_add(usize::from(bytes[0] == 22), Ordering::Relaxed);
        bytes
    });
    let server = server_params(P256)
        .with_settings(TlsSettings::default().with_groups(vec![NamedGroup::X25519]));
    let (client, server) = handshake_over((left, right), &client_params(), &server);
    assert!(server.is_ok());
    assert_eq!(client.unwrap().named_group(), Some(NamedGroup::X25519));
    assert_eq!(flights.load(Ordering::Relaxed), 1);
}

#[test]
fn tls12_never_uses_a_post_quantum_group() {
    let tls12 = only(ProtocolVersion::TLS_1_2);
    for (client, server) in [
        (tls12.clone(), TlsSettings::default()),
        (TlsSettings::default(), tls12.clone()),
    ] {
        let (client, _) = connected(
            &client_params().with_settings(client),
            &server_params(P256).with_settings(server),
        );
        assert_eq!(client.protocol_version(), ProtocolVersion::TLS_1_2);
        assert_eq!(client.named_group(), Some(NamedGroup::X25519));
    }

    for settings in [tls12, TlsSettings::default()] {
        let settings = settings.with_groups(vec![NamedGroup::X25519_MLKEM768]);
        let (left, _right) = Pipe::pair();
        let error = TlsStream::connect(left, &client_params().with_settings(settings));
        assert!(matches!(error.err(), Some(TlsError::Io(_))));
    }
}

#[test]
fn every_key_type_authenticates_both_sides_in_both_versions() {
    for key in [
        P256,
        Key::Ec("secp384r1"),
        Key::Ec("secp521r1"),
        Key::Ed25519,
        Key::Ed448,
        Key::Rsa,
    ] {
        for version in VERSIONS {
            let identity = CA.client(key);
            let (mut client, mut server) = connected(
                &client_params()
                    .with_settings(only(version))
                    .with_credentials(identity.clone()),
                &server_params(key)
                    .with_settings(only(version))
                    .with_required_client_certificate(CA.verifier()),
            );
            assert_eq!(client.peer_certificates().len(), 1);
            assert_eq!(server.peer_certificates(), identity.chain());
            exchange(&mut client, &mut server);
        }
    }
}

#[test]
fn ml_dsa_authenticates_both_sides_and_the_certificates_but_only_in_tls13() {
    type S = SignatureScheme;
    for (set, scheme) in [
        (MlDsaParameters::ML_DSA_44, S::MLDSA44),
        (MlDsaParameters::ML_DSA_65, S::MLDSA65),
        (MlDsaParameters::ML_DSA_87, S::MLDSA87),
    ] {
        // 憑證鏈、握手的簽章與金鑰交換都是後量子的
        let key = Key::MlDsa(set);
        let ca = Ca::with_key(key, set.name());
        let settings = only(ProtocolVersion::TLS_1_3)
            .with_signature_schemes(vec![scheme])
            .with_groups(vec![NamedGroup::MLKEM768]);
        let identity = ca.client(key);
        let (mut client, mut server) = connected(
            &TlsClientParams::new(HOST, ca.verifier())
                .with_settings(settings.clone())
                .with_credentials(identity.clone()),
            &TlsServerParams::new(vec![ca.server(key)])
                .with_settings(settings)
                .with_required_client_certificate(ca.verifier()),
        );
        assert_eq!(server.peer_certificates(), identity.chain());
        exchange(&mut client, &mut server);

        let (_, refused) = handshake(
            &client_params().with_settings(only(ProtocolVersion::TLS_1_2)),
            &server_params(key),
        );
        assert_eq!(sent_alert(refused), AlertDescription::HANDSHAKE_FAILURE);
    }
}

#[test]
fn clients_without_ml_dsa_get_the_traditional_certificate_behind_it() {
    let ml_dsa = CA.server(Key::MlDsa(MlDsaParameters::ML_DSA_65));
    let traditional = CA.server(P256);
    let server = TlsServerParams::new(vec![ml_dsa.clone(), traditional.clone()]);
    let without = TlsSettings::default()
        .with_signature_schemes(vec![SignatureScheme::ECDSA_SECP256R1_SHA256]);
    for (settings, expected) in [
        (TlsSettings::default(), &ml_dsa),
        (without, &traditional),
        (only(ProtocolVersion::TLS_1_2), &traditional),
    ] {
        let (mut client, mut server) = connected(&client_params().with_settings(settings), &server);
        assert_eq!(client.peer_certificates(), expected.chain());
        exchange(&mut client, &mut server);
    }

    // 只有 ML-DSA 身分的用戶端在 TLS 1.2 等於沒有身分
    let client =
        client_params().with_credentials(CA.client(Key::MlDsa(MlDsaParameters::ML_DSA_44)));
    let optional = server_params(P256)
        .with_settings(only(ProtocolVersion::TLS_1_2))
        .with_optional_client_certificate(CA.verifier());
    let (_, server) = connected(&client, &optional);
    assert!(server.peer_certificates().is_empty());
}

#[test]
fn ml_dsa_is_not_offered_where_only_tls12_is_allowed() {
    let offered = |settings: TlsSettings| {
        let (left, mut right) = Pipe::pair();
        thread::scope(|scope| {
            scope.spawn(|| TlsStream::connect(left, &client_params().with_settings(settings)));
            let mut header = [0; 9];
            right.read_exact(&mut header).unwrap();
            let len = usize::from(u16::from_be_bytes([header[3], header[4]])) - 4;
            let mut body = vec![0; len];
            right.read_exact(&mut body).unwrap();
            drop(right);
            let hello = ClientHello::decode(&mut &body[..]).unwrap();
            hello
                .extensions
                .iter()
                .flatten()
                .find_map(|extension| match extension {
                    ClientHelloExtension::SignatureAlgorithms(schemes) => Some(schemes.clone()),
                    _ => None,
                })
                .unwrap()
        })
    };
    let ml_dsa = SignatureScheme::MLDSA65;
    assert!(offered(TlsSettings::default()).contains(&ml_dsa));
    assert!(!offered(only(ProtocolVersion::TLS_1_2)).contains(&ml_dsa));

    let settings = TlsSettings::default().with_signature_schemes(vec![ml_dsa]);
    let (left, _right) = Pipe::pair();
    let error = TlsStream::connect(left, &client_params().with_settings(settings));
    assert!(matches!(error.err(), Some(TlsError::Io(_))));
}

#[test]
fn slh_dsa_authenticates_both_sides_but_only_when_it_is_asked_for() {
    let key = Key::SlhDsa(SlhDsaParameters::SHA2_128F);
    let settings = only(ProtocolVersion::TLS_1_3)
        .with_signature_schemes(vec![SignatureScheme::SLHDSA_SHA2_128F]);
    let identity = CA.client(key);
    let server = server_params(key)
        .with_settings(settings.clone())
        .with_required_client_certificate(CA.verifier());
    let client = client_params()
        .with_settings(settings)
        .with_credentials(identity.clone());
    let (mut client, mut server) = connected(&client, &server);
    assert_eq!(server.peer_certificates(), identity.chain());
    exchange(&mut client, &mut server);

    // 預設沒有提出 SLH-DSA
    let (_, refused) = handshake(&client_params(), &server_params(key));
    assert_eq!(sent_alert(refused), AlertDescription::HANDSHAKE_FAILURE);
}

#[test]
fn brainpool_uses_a_different_code_in_each_version() {
    type G = NamedGroup;
    type S = SignatureScheme;
    for (curve, groups, schemes) in [
        (
            "brainpoolP256r1",
            [G::BRAINPOOLP256R1_TLS13, G::BRAINPOOLP256R1],
            [
                S::ECDSA_BRAINPOOLP256R1_TLS13_SHA256,
                S::ECDSA_SECP256R1_SHA256,
            ],
        ),
        (
            "brainpoolP384r1",
            [G::BRAINPOOLP384R1_TLS13, G::BRAINPOOLP384R1],
            [
                S::ECDSA_BRAINPOOLP384R1_TLS13_SHA384,
                S::ECDSA_SECP384R1_SHA384,
            ],
        ),
        (
            "brainpoolP512r1",
            [G::BRAINPOOLP512R1_TLS13, G::BRAINPOOLP512R1],
            [
                S::ECDSA_BRAINPOOLP512R1_TLS13_SHA512,
                S::ECDSA_SECP521R1_SHA512,
            ],
        ),
    ] {
        // 兩個版本的代碼都列出來，各版本只用自己的
        let settings = |version| {
            only(version)
                .with_groups(groups.to_vec())
                .with_signature_schemes(schemes.to_vec())
        };
        let key = Key::Ec(curve);
        for (version, group) in VERSIONS.into_iter().zip(groups) {
            let (mut client, mut server) = connected(
                &client_params()
                    .with_settings(settings(version))
                    .with_credentials(CA.client(key)),
                &server_params(key)
                    .with_settings(settings(version))
                    .with_required_client_certificate(CA.verifier()),
            );
            assert_eq!(client.named_group(), Some(group));
            assert_eq!(server.peer_certificates().len(), 1);
            exchange(&mut client, &mut server);
        }

        // TLS 1.3 的 ecdsa_secp* 代碼綁定 NIST 的曲線
        let nist = only(ProtocolVersion::TLS_1_3).with_signature_schemes(vec![schemes[1]]);
        let (_, refused) = handshake(&client_params().with_settings(nist), &server_params(key));
        assert_eq!(sent_alert(refused), AlertDescription::HANDSHAKE_FAILURE);
    }
}

#[test]
fn every_allowed_version_needs_a_group_of_its_own() {
    for (version, group) in [
        (ProtocolVersion::TLS_1_3, NamedGroup::BRAINPOOLP256R1),
        (ProtocolVersion::TLS_1_2, NamedGroup::BRAINPOOLP256R1_TLS13),
        (ProtocolVersion::TLS_1_2, NamedGroup::CURVE_SM2),
    ] {
        for settings in [only(version), TlsSettings::default()] {
            let client = client_params().with_settings(settings.with_groups(vec![group]));
            let (left, _right) = Pipe::pair();
            let error = TlsStream::connect(left, &client);
            assert!(matches!(error.err(), Some(TlsError::Io(_))));
        }
    }
}

#[test]
fn the_shangmi_algorithms_work_together() {
    let key = Key::Ec("sm2p256v1");
    for suite in [CipherSuite::TLS_SM4_GCM_SM3, CipherSuite::TLS_SM4_CCM_SM3] {
        let settings = only(ProtocolVersion::TLS_1_3)
            .with_cipher_suites(vec![suite])
            .with_groups(vec![NamedGroup::CURVE_SM2])
            .with_signature_schemes(vec![SignatureScheme::SM2SIG_SM3]);
        let ca = Ca::with_key(key, "SM3withSM2");
        let (mut client, mut server) = connected(
            &TlsClientParams::new(HOST, ca.verifier())
                .with_settings(settings.clone())
                .with_credentials(ca.client(key)),
            &TlsServerParams::new(vec![ca.server(key)])
                .with_settings(settings)
                .with_required_client_certificate(ca.verifier()),
        );
        assert_eq!(client.cipher_suite(), suite);
        assert_eq!(client.named_group(), Some(NamedGroup::CURVE_SM2));
        assert_eq!(server.peer_certificates().len(), 1);
        exchange(&mut client, &mut server);
    }

    // SM2 的金鑰不用來簽 ECDSA
    for version in VERSIONS {
        let client = client_params().with_settings(only(version));
        let (_, refused) = handshake(&client, &server_params(key));
        assert_eq!(sent_alert(refused), AlertDescription::HANDSHAKE_FAILURE);
    }
}

#[test]
fn every_rsa_signature_scheme_works_where_the_version_allows_it() {
    type S = SignatureScheme;
    for (scheme, versions) in [
        (S::RSA_PSS_RSAE_SHA256, &VERSIONS[..]),
        (S::RSA_PSS_RSAE_SHA384, &VERSIONS),
        (S::RSA_PSS_RSAE_SHA512, &VERSIONS),
        (S::RSA_PKCS1_SHA256, &VERSIONS[1..]),
        (S::RSA_PKCS1_SHA384, &VERSIONS[1..]),
        (S::RSA_PKCS1_SHA512, &VERSIONS[1..]),
    ] {
        for &version in versions {
            let settings = only(version).with_signature_schemes(vec![scheme]);
            let (mut client, mut server) = connected(
                &client_params().with_settings(settings),
                &server_params(Key::Rsa),
            );
            exchange(&mut client, &mut server);
        }
    }
}

#[test]
fn a_missing_key_share_is_recovered_with_hello_retry_request() {
    let client = client_params().with_settings(
        TlsSettings::default().with_groups(vec![NamedGroup::X25519, NamedGroup::SECP384R1]),
    );
    let server = server_params(P256)
        .with_settings(TlsSettings::default().with_groups(vec![NamedGroup::SECP384R1]));
    let (mut client, mut server) = connected(&client, &server);
    assert_eq!(client.protocol_version(), ProtocolVersion::TLS_1_3);
    assert_eq!(client.named_group(), Some(NamedGroup::SECP384R1));
    exchange(&mut client, &mut server);
}

#[test]
fn the_server_prefers_its_own_order_of_protocols() {
    let protocols = |names: &[ProtocolName]| ProtocolNameList::new(names.to_vec()).unwrap();
    for version in VERSIONS {
        let client = client_params().with_settings(only(version).with_protocols(protocols(&[
            ProtocolName::HTTP_1_1,
            ProtocolName::HTTP_2_TLS,
        ])));
        let server = server_params(P256).with_settings(only(version).with_protocols(protocols(&[
            ProtocolName::HTTP_2_TLS,
            ProtocolName::HTTP_1_1,
        ])));
        let (client, server) = connected(&client, &server);
        assert_eq!(
            client.application_protocol(),
            Some(&ProtocolName::HTTP_2_TLS)
        );
        assert_eq!(
            server.application_protocol(),
            Some(&ProtocolName::HTTP_2_TLS)
        );

        // 有一方沒有設定就不協商
        let client = client_params().with_settings(only(version));
        let (client, _) = connected(&client, &server_params(P256));
        assert_eq!(client.application_protocol(), None);
    }
}

#[test]
fn the_certificate_follows_the_server_name_and_the_clients_algorithms() {
    let issue = |key, name: &str| CA.issue(key, name, KeyPurposeId::SERVER_AUTH.into());
    let credentials: Vec<TlsCredentials> = vec![
        issue(P256, "other.example"),
        issue(P256, HOST),
        issue(Key::Ed25519, HOST),
    ];
    let server = TlsServerParams::new(credentials.clone());
    let (client, stream) = connected(&client_params(), &server);
    assert_eq!(client.peer_certificates(), credentials[1].chain());
    assert_eq!(stream.server_name(), Some(HOST));

    let settings = TlsSettings::default()
        .with_signature_schemes(vec![SignatureScheme::ED25519, SignatureScheme::ED448]);
    let (client, _) = connected(&client_params().with_settings(settings), &server);
    assert_eq!(client.peer_certificates(), credentials[2].chain());
}

#[test]
fn an_ip_address_is_checked_against_the_certificate_but_not_sent_as_a_name() {
    let credentials = CA.issue(P256, "192.0.2.7", KeyPurposeId::SERVER_AUTH.into());
    let client = TlsClientParams::new("192.0.2.7", CA.verifier());
    let (_, server) = connected(&client, &TlsServerParams::new(vec![credentials]));
    assert_eq!(server.server_name(), None);
}

#[test]
fn an_optional_client_certificate_may_be_left_out() {
    for version in VERSIONS {
        let server = server_params(P256)
            .with_settings(only(version))
            .with_optional_client_certificate(CA.verifier());
        let (mut client, mut server) = connected(&client_params(), &server);
        assert!(server.peer_certificates().is_empty());
        exchange(&mut client, &mut server);
    }
}
