use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Duration;

use tc_asn1_x509::cert::SubjectPublicKeyInfo;
use tc_tls::protocol::{AlertDescription, CertificateType};
use tc_tls::{
    CertificateVerifier, ProtocolVersion, RawPublicKeyVerifier, TlsClientParams, TlsClientSessions,
    TlsError, TlsServerParams, TlsServerSessions, TlsSettings,
};
use tc_x509::cert::X509Certificate;

use crate::support::{
    CA, HOST, Key, client_params, connected, exchange, handshake, only, raw, received_alert,
    sent_alert, server_params,
};

type A = AlertDescription;
const P256: Key = Key::Ec("secp256r1");
const VERSIONS: [ProtocolVersion; 2] = [ProtocolVersion::TLS_1_3, ProtocolVersion::TLS_1_2];

fn trusting(key: &SubjectPublicKeyInfo) -> Arc<RawPublicKeyVerifier> {
    Arc::new(RawPublicKeyVerifier::new(vec![key.clone()]))
}

// 兩種都收，公鑰優先
struct Either(Arc<RawPublicKeyVerifier>);

impl CertificateVerifier for Either {
    fn certificate_types(&self) -> &[CertificateType] {
        &[CertificateType::RAW_PUBLIC_KEY, CertificateType::X509]
    }

    fn verify_server_certificate(
        &self,
        chain: &[X509Certificate],
        server_name: &str,
        ocsp_response: Option<&[u8]>,
    ) -> Result<(), TlsError> {
        CA.verifier()
            .verify_server_certificate(chain, server_name, ocsp_response)
    }

    fn verify_client_certificate(&self, chain: &[X509Certificate]) -> Result<(), TlsError> {
        CA.verifier().verify_client_certificate(chain)
    }

    fn verify_server_public_key(
        &self,
        public_key: &SubjectPublicKeyInfo,
        server_name: &str,
    ) -> Result<(), TlsError> {
        self.0.verify_server_public_key(public_key, server_name)
    }

    fn verify_client_public_key(&self, public_key: &SubjectPublicKeyInfo) -> Result<(), TlsError> {
        self.0.verify_client_public_key(public_key)
    }
}

#[test]
fn raw_public_keys_authenticate_both_sides_and_survive_resumption() {
    for version in VERSIONS {
        for key in [P256, Key::Ed25519, Key::Rsa] {
            let (server_identity, server_key) = raw(key);
            let (client_identity, client_key) = raw(key);
            let client = TlsClientParams::new(HOST, trusting(&server_key))
                .with_settings(only(version))
                .with_credentials(client_identity)
                .with_sessions(Arc::new(TlsClientSessions::new(1)));
            let sessions = TlsServerSessions::new(4, Duration::from_secs(60));
            let server = TlsServerParams::new(vec![server_identity])
                .with_required_client_certificate(trusting(&client_key))
                .with_sessions(Arc::new(sessions));
            for resumed in [false, true] {
                let (mut left, mut right) = connected(&client, &server);
                assert_eq!(left.is_resumed(), resumed);
                assert_eq!(left.peer_raw_public_key(), Some(&server_key));
                assert_eq!(right.peer_raw_public_key(), Some(&client_key));
                assert!(left.peer_certificates().is_empty());
                assert!(right.peer_certificates().is_empty());
                exchange(&mut left, &mut right);
            }

            // 不再信任的公鑰不能靠恢復繼續使用
            let (_, other) = raw(P256);
            let revoked = server.with_required_client_certificate(trusting(&other));
            let (_, right) = handshake(&client, &revoked);
            assert_eq!(sent_alert(right), A::CERTIFICATE_UNKNOWN);
        }
    }
}

#[test]
fn each_direction_chooses_its_own_kind_of_certificate() {
    for version in VERSIONS {
        let (server_identity, server_key) = raw(P256);
        let (client_identity, client_key) = raw(P256);
        let settings = only(version);

        let client = client_params()
            .with_settings(settings.clone())
            .with_credentials(client_identity);
        let server = server_params(P256).with_required_client_certificate(trusting(&client_key));
        let (mut left, mut right) = connected(&client, &server);
        assert_eq!(left.peer_certificates().len(), 1);
        assert_eq!(right.peer_raw_public_key(), Some(&client_key));
        exchange(&mut left, &mut right);

        let client = TlsClientParams::new(HOST, trusting(&server_key))
            .with_settings(settings.clone())
            .with_credentials(CA.client(P256));
        let server = TlsServerParams::new(vec![CA.server(P256), server_identity.clone()])
            .with_required_client_certificate(CA.verifier());
        let (mut left, mut right) = connected(&client, &server);
        assert_eq!(left.peer_raw_public_key(), Some(&server_key));
        assert_eq!(right.peer_certificates().len(), 1);
        exchange(&mut left, &mut right);

        // 兩種都收的用戶端，用哪一種由伺服器的身分決定
        let client = TlsClientParams::new(HOST, Arc::new(Either(trusting(&server_key))))
            .with_settings(settings);
        for (identity, is_raw) in [(server_identity, true), (CA.server(P256), false)] {
            let (left, _) = connected(&client, &TlsServerParams::new(vec![identity]));
            assert_eq!(left.peer_raw_public_key().is_some(), is_raw);
            assert_eq!(left.peer_certificates().is_empty(), is_raw);
        }
    }
}

#[test]
fn sides_without_a_common_kind_of_certificate_cannot_connect() {
    for version in VERSIONS {
        let settings = only(version);
        let (identity, key) = raw(P256);
        let x509 = client_params()
            .with_settings(settings.clone())
            .with_credentials(CA.client(P256));
        let raw_only = TlsClientParams::new(HOST, trusting(&key))
            .with_settings(settings)
            .with_credentials(identity.clone());
        let demanding = server_params(P256).with_required_client_certificate(trusting(&key));
        let raw_server = TlsServerParams::new(vec![identity]);
        for (client, server) in [
            (&x509, &raw_server),
            (&raw_only, &server_params(P256)),
            (&x509, &demanding),
            (
                &raw_only,
                &raw_server
                    .clone()
                    .with_required_client_certificate(CA.verifier()),
            ),
        ] {
            let (left, right) = handshake(client, server);
            assert_eq!(sent_alert(right), A::UNSUPPORTED_CERTIFICATE);
            assert_eq!(received_alert(left), A::UNSUPPORTED_CERTIFICATE);
        }

        // 用戶端的身分不是必要的，就當作沒有出示
        let optional = server_params(P256).with_optional_client_certificate(trusting(&key));
        let (mut left, mut right) = connected(&x509, &optional);
        assert!(right.peer_raw_public_key().is_none() && right.peer_certificates().is_empty());
        exchange(&mut left, &mut right);
    }
}

#[test]
fn an_unknown_or_misused_public_key_is_refused() {
    for version in VERSIONS {
        let (identity, key) = raw(P256);
        let (other, other_key) = raw(P256);
        let client = |key| TlsClientParams::new(HOST, trusting(key)).with_settings(only(version));
        let server = TlsServerParams::new(vec![identity.clone()]);
        let (left, right) = handshake(&client(&other_key), &server);
        assert_eq!(sent_alert(left), A::CERTIFICATE_UNKNOWN);
        assert_eq!(received_alert(right), A::CERTIFICATE_UNKNOWN);

        let server = server.with_required_client_certificate(trusting(&key));
        let (_, right) = handshake(&client(&key).with_credentials(other), &server);
        assert_eq!(sent_alert(right), A::CERTIFICATE_UNKNOWN);
        // 可以出示卻不出示
        let (_, right) = handshake(&client(&key), &server);
        assert_eq!(sent_alert(right), A::UNSUPPORTED_CERTIFICATE);
    }
}

#[test]
fn a_raw_public_key_can_be_shown_after_the_handshake() {
    let (identity, key) = raw(Key::Ed25519);
    let client = client_params()
        .with_credentials(identity)
        .with_post_handshake_authentication();
    let server = server_params(P256).with_post_handshake_client_certificate(trusting(&key));
    let (mut left, mut right) = connected(&client, &server);
    assert!(right.peer_raw_public_key().is_none());
    right.request_client_certificate().unwrap();
    right.write_all(b"1").unwrap();
    left.read_exact(&mut [0]).unwrap();
    left.write_all(b"2").unwrap();
    right.read_exact(&mut [0]).unwrap();
    assert_eq!(right.peer_raw_public_key(), Some(&key));
    exchange(&mut left, &mut right);

    // 協商不出共同的種類，就不能在握手後要求
    let client = client_params()
        .with_credentials(CA.client(P256))
        .with_post_handshake_authentication();
    let (_, mut right) = connected(&client, &server);
    assert!(right.request_client_certificate().is_err());
}

#[test]
fn a_verifier_that_accepts_nothing_is_a_mistake_in_the_settings() {
    struct Nothing;
    impl CertificateVerifier for Nothing {
        fn certificate_types(&self) -> &[CertificateType] {
            &[]
        }

        fn verify_server_certificate(
            &self,
            _: &[X509Certificate],
            _: &str,
            _: Option<&[u8]>,
        ) -> Result<(), TlsError> {
            Ok(())
        }

        fn verify_client_certificate(&self, _: &[X509Certificate]) -> Result<(), TlsError> {
            Ok(())
        }
    }
    let client =
        TlsClientParams::new(HOST, Arc::new(Nothing)).with_settings(TlsSettings::default());
    let (left, _) = handshake(&client, &server_params(P256));
    assert!(
        matches!(left, Err(TlsError::Io(error)) if error.kind() == std::io::ErrorKind::InvalidInput)
    );
}
