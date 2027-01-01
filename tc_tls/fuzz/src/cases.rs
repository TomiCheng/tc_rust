use std::sync::{Arc, LazyLock};
use std::time::Duration;

use tc_tls::protocol::{NamedGroup, ProtocolName, ProtocolNameList, SignatureScheme};
use tc_tls::{
    CipherSuite, PreSharedKey, ProtocolVersion, RawPublicKeyVerifier, SrpCredentials, SrpGroup,
    SrpVerifier, TlsClientParams, TlsClientSessions, TlsServerParams, TlsServerSessions,
    TlsSettings,
};

use crate::session::prepare;
use crate::{HOST, IDENTITIES, reset_random};

type V = ProtocolVersion;
type S = CipherSuite;

// 一對連線的設定；快取不跨次共用，結果才只由輸入決定
pub struct Case {
    pub client: TlsClientParams,
    pub server: TlsServerParams,
    pub early_data: &'static [u8],
}

static SRP: LazyLock<(SrpCredentials, Arc<Vec<SrpVerifier>>)> = LazyLock::new(|| {
    reset_random(2);
    let credentials = SrpCredentials::new("alice", "password123");
    let group = SrpGroup::Rfc5054Bits1024;
    let verifier = SrpVerifier::from_password(&IDENTITIES.crypto, group, &credentials);
    (credentials, Arc::new(vec![verifier.unwrap()]))
});

// 準備一整套演算法比一次失敗的握手還久，所以只做一次
static SETTINGS: LazyLock<TlsSettings> = LazyLock::new(|| {
    TlsSettings::default()
        .with_crypto(IDENTITIES.crypto.clone())
        .with_groups(vec![NamedGroup::X25519, NamedGroup::SECP256R1])
        .with_signature_schemes(vec![
            SignatureScheme::ED25519,
            SignatureScheme::ECDSA_SECP256R1_SHA256,
            SignatureScheme::RSA_PSS_RSAE_SHA256,
            SignatureScheme::RSA_PKCS1_SHA256,
        ])
        .with_min_dh_prime_bits(1024)
        // 沒有東西可收就由傳輸回報錯誤，不靠時間
        .with_dtls_resend_timeout(Duration::from_secs(1 << 20))
        .with_dtls_handshake_timeout(None)
});

fn settings(version: V, suites: &[S]) -> TlsSettings {
    let settings = SETTINGS.clone().with_versions(vec![version]);
    if suites.is_empty() {
        settings
    } else {
        settings.with_cipher_suites(suites.to_vec())
    }
}

fn plain(settings: TlsSettings) -> Case {
    let identities = &*IDENTITIES;
    let credentials = vec![
        identities.ed25519.clone(),
        identities.p256.clone(),
        identities.rsa.clone(),
    ];
    Case {
        client: TlsClientParams::new(HOST, identities.verifier()).with_settings(settings.clone()),
        server: TlsServerParams::new(credentials).with_settings(settings),
        early_data: b"",
    }
}

fn protocols(names: &[ProtocolName]) -> ProtocolNameList {
    ProtocolNameList::new(names.to_vec()).unwrap()
}

// 兩邊都出示憑證，並協商各種擴充
fn mutual(settings: TlsSettings) -> Case {
    let names = protocols(&[ProtocolName::HTTP_2_TLS, ProtocolName::HTTP_1_1]);
    let case = plain(settings.with_protocols(names));
    Case {
        client: case.client.with_credentials(IDENTITIES.p256.clone()),
        server: case
            .server
            .with_required_client_certificate(Arc::new(AnyClient)),
        ..case
    }
}

// 測試的憑證沒有限定用途，也沒有名稱的問題，所以只要鏈通過就好
struct AnyClient;

impl tc_tls::CertificateVerifier for AnyClient {
    fn verify_server_certificate(
        &self,
        chain: &[tc_x509::cert::X509Certificate],
        name: &str,
        response: Option<&[u8]>,
    ) -> Result<(), tc_tls::TlsError> {
        let verifier = IDENTITIES.verifier();
        verifier.verify_server_certificate(chain, name, response)
    }

    fn verify_client_certificate(
        &self,
        chain: &[tc_x509::cert::X509Certificate],
    ) -> Result<(), tc_tls::TlsError> {
        IDENTITIES.verifier().verify_client_certificate(chain)
    }
}

// 先好好握手一次，第二次就能恢復
fn resumed(settings: TlsSettings, early_data: &'static [u8]) -> Case {
    let case = plain(settings);
    let lifetime = Duration::from_secs(3600);
    let case = Case {
        client: case
            .client
            .with_sessions(Arc::new(TlsClientSessions::new(4))),
        server: case
            .server
            .with_sessions(Arc::new(TlsServerSessions::new(4, lifetime)))
            .with_early_data(1000),
        early_data: b"",
    };
    prepare(&case);
    Case { early_data, ..case }
}

fn psk(settings: TlsSettings) -> Case {
    let key = PreSharedKey::new("device", [7; 32]);
    Case {
        client: TlsClientParams::with_pre_shared_keys_only(HOST, vec![key.clone()])
            .with_settings(settings.clone()),
        server: TlsServerParams::new(Vec::new())
            .with_settings(settings)
            .with_pre_shared_keys(Arc::new(vec![key])),
        early_data: b"",
    }
}

fn raw(settings: TlsSettings) -> Case {
    let identities = &*IDENTITIES;
    let verifier = || Arc::new(RawPublicKeyVerifier::new(vec![identities.raw_key.clone()]));
    Case {
        client: TlsClientParams::new(HOST, verifier())
            .with_settings(settings.clone())
            .with_credentials(identities.raw.clone()),
        server: TlsServerParams::new(vec![identities.raw.clone()])
            .with_settings(settings)
            .with_optional_client_certificate(verifier()),
        early_data: b"",
    }
}

fn post_handshake(settings: TlsSettings) -> Case {
    let case = plain(settings);
    Case {
        client: case
            .client
            .with_credentials(IDENTITIES.ed25519.clone())
            .with_post_handshake_authentication(),
        server: case
            .server
            .with_post_handshake_client_certificate(IDENTITIES.verifier()),
        ..case
    }
}

fn srp(settings: TlsSettings) -> Case {
    let (credentials, verifiers) = &*SRP;
    let case = plain(settings);
    Case {
        client: case.client.with_srp(credentials.clone()),
        server: case
            .server
            .with_srp(verifiers.clone(), SrpGroup::Rfc5054Bits1024, [5; 32]),
        ..case
    }
}

// 和 TlsSettings 的群組一起列出來，才會選比較小也比較快的群組
fn dhe(settings: TlsSettings) -> Case {
    plain(settings.with_groups(vec![NamedGroup::X25519, NamedGroup::FFDHE2048]))
}

fn retry() -> Case {
    let base = settings(V::TLS_1_3, &[]);
    let groups = vec![NamedGroup::SECP256R1];
    Case {
        server: plain(base.clone().with_groups(groups)).server,
        ..plain(base)
    }
}

pub const CASES: [fn() -> Case; 22] = [
    || plain(settings(V::TLS_1_3, &[])),
    || mutual(settings(V::TLS_1_3, &[])),
    || resumed(settings(V::TLS_1_3, &[]), b"early data"),
    || psk(settings(V::TLS_1_3, &[])),
    || raw(settings(V::TLS_1_3, &[])),
    || post_handshake(settings(V::TLS_1_3, &[])),
    retry,
    || plain(settings(V::TLS_1_2, &[])),
    || mutual(settings(V::TLS_1_2, &[])),
    || resumed(settings(V::TLS_1_2, &[]), b""),
    || psk(settings(V::TLS_1_2, &[])),
    || raw(settings(V::TLS_1_2, &[])),
    || plain(settings(V::TLS_1_2, &[S::TLS_RSA_WITH_AES_128_CBC_SHA256])),
    || {
        mutual(settings(
            V::TLS_1_1,
            &[S::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA],
        ))
    },
    || {
        plain(settings(
            V::TLS_1_0,
            &[S::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA],
        ))
    },
    || {
        dhe(settings(
            V::TLS_1_2,
            &[S::TLS_DHE_RSA_WITH_AES_128_GCM_SHA256],
        ))
    },
    || dhe(settings(V::TLS_1_2, &[S::TLS_DH_ANON_WITH_AES_128_CBC_SHA])),
    || {
        srp(settings(
            V::TLS_1_2,
            &[S::TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA],
        ))
    },
    || srp(settings(V::TLS_1_0, &[S::TLS_SRP_SHA_WITH_AES_128_CBC_SHA])),
    || {
        let case = psk(settings(V::TLS_1_2, &[S::TLS_RSA_PSK_WITH_AES_128_CBC_SHA]));
        let verifier = IDENTITIES.verifier();
        let key = PreSharedKey::new("device", [7; 32]);
        let settings = settings(V::TLS_1_2, &[S::TLS_RSA_PSK_WITH_AES_128_CBC_SHA]);
        Case {
            client: TlsClientParams::new(HOST, verifier)
                .with_pre_shared_keys(vec![key.clone()])
                .with_settings(settings.clone()),
            server: TlsServerParams::new(vec![IDENTITIES.rsa.clone()])
                .with_settings(settings)
                .with_pre_shared_keys(Arc::new(vec![key])),
            ..case
        }
    },
    || {
        plain(settings(
            V::TLS_1_2,
            &[S::TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA],
        ))
    },
    || {
        let both = vec![V::TLS_1_3, V::TLS_1_2, V::TLS_1_1, V::TLS_1_0];
        let settings = settings(V::TLS_1_3, &[])
            .with_versions(both)
            .with_cipher_suites(vec![
                S::TLS_CHACHA20_POLY1305_SHA256,
                S::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                S::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
            ]);
        mutual(settings)
    },
];

pub const DTLS_CASES: [fn() -> Case; 7] = [
    || plain(settings(V::DTLS_1_2, &[])),
    || mutual(settings(V::DTLS_1_2, &[])),
    || psk(settings(V::DTLS_1_2, &[])),
    || plain(settings(V::DTLS_1_2, &[]).with_dtls_connection_id(4)),
    || {
        plain(settings(
            V::DTLS_1_0,
            &[S::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA],
        ))
    },
    || {
        dhe(settings(
            V::DTLS_1_2,
            &[S::TLS_DHE_RSA_WITH_AES_128_GCM_SHA256],
        ))
    },
    || raw(settings(V::DTLS_1_2, &[])),
];
