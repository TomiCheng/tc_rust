use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tc_asn1_x509::ext::KeyPurposeId;
use tc_tls::protocol::{NamedGroup, ProtocolName, ProtocolNameList, SignatureScheme};
use tc_tls::{
    CipherSuite, ProtocolVersion, TlsClientParams, TlsCredentials, TlsError, TlsServerParams,
    TlsSettings, TlsStream,
};

use crate::support::{
    CA, HOST, Key, Pipe, client_params, connected, exchange, handshake_over, only, server_params,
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
