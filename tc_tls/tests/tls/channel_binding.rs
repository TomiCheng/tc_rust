use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Duration;

use tc_tls::{
    ChannelBinding, PreSharedKey, ProtocolVersion, TlsClientParams, TlsClientSessions,
    TlsServerParams, TlsServerSessions, TlsStream,
};

use crate::support::{
    CA, Ca, HOST, Key, Pipe, client_params, connected, exchange, only, raw, server_params,
};

type B = ChannelBinding;
const P256: Key = Key::Ec("secp256r1");

// 兩邊一定要看到同樣的值
fn binding(
    (client, server): &(TlsStream<Pipe>, TlsStream<Pipe>),
    kind: ChannelBinding,
) -> Option<Vec<u8>> {
    let value = client.channel_binding(kind).unwrap();
    assert_eq!(value, server.channel_binding(kind).unwrap(), "{kind:?}");
    value
}

#[test]
fn both_sides_agree_on_values_that_differ_between_connections() {
    for version in [ProtocolVersion::TLS_1_3, ProtocolVersion::TLS_1_2] {
        let tls12 = version == ProtocolVersion::TLS_1_2;
        let client = client_params()
            .with_settings(only(version))
            .with_credentials(CA.client(P256))
            .with_sessions(Arc::new(TlsClientSessions::new(1)));
        let sessions = TlsServerSessions::new(4, Duration::from_secs(60));
        let identity = CA.server(P256);
        let server = TlsServerParams::new(vec![identity.clone()])
            .with_required_client_certificate(CA.verifier())
            .with_sessions(Arc::new(sessions));

        let mut seen = Vec::new();
        for resumed in [false, true, true] {
            let mut pair = connected(&client, &server);
            assert_eq!(pair.0.is_resumed(), resumed);
            let exporter = binding(&pair, B::TlsExporter).unwrap();
            assert_eq!(exporter.len(), 32);
            assert!(!seen.contains(&exporter));
            seen.push(exporter);
            let unique = binding(&pair, B::TlsUnique);
            assert_eq!(unique.is_some(), tls12);
            if let Some(unique) = unique {
                assert_eq!(unique.len(), 12);
                assert!(!seen.contains(&unique));
                seen.push(unique);
            }
            // 伺服器的憑證，不是用戶端的；恢復之後也一樣
            let encoded = identity.chain()[0].encode().unwrap();
            let digests = CA.crypto.algo().digest();
            let expected = digests.calculate_by_name("SHA-256", &encoded).unwrap();
            assert_eq!(binding(&pair, B::TlsServerEndPoint), Some(expected));
            exchange(&mut pair.0, &mut pair.1);
        }
    }
}

#[test]
fn the_end_point_hash_follows_the_signature_of_the_certificate() {
    for (key, signature, hash) in [
        (P256, "SHA-384withECDSA", Some("SHA-384")),
        (P256, "SHA-512withECDSA", Some("SHA-512")),
        (Key::Rsa, "SHA-1withRSA", Some("SHA-256")),
        (Key::Rsa, "SHA-384withRSA", Some("SHA-384")),
        (Key::Rsa, "SHA-256withRSAandMGF1", Some("SHA-256")),
        (Key::Rsa, "SHA-512withRSAandMGF1", Some("SHA-512")),
        (Key::Ed25519, "Ed25519", None),
    ] {
        let ca = Ca::with_key(key, signature);
        let identity = ca.server(P256);
        let pair = connected(
            &TlsClientParams::new(HOST, ca.verifier()),
            &TlsServerParams::new(vec![identity.clone()]),
        );
        let expected = hash.map(|hash| {
            let encoded = identity.chain()[0].encode().unwrap();
            let digests = ca.crypto.algo().digest();
            digests.calculate_by_name(hash, &encoded).unwrap()
        });
        assert_eq!(
            binding(&pair, B::TlsServerEndPoint),
            expected,
            "{signature}"
        );
    }
}

#[test]
fn without_a_server_certificate_there_is_no_end_point_value() {
    let (credentials, key) = raw(P256);
    let verifier = tc_tls::RawPublicKeyVerifier::new(vec![key]);
    let pair = connected(
        &TlsClientParams::new(HOST, Arc::new(verifier)),
        &TlsServerParams::new(vec![credentials]),
    );
    assert_eq!(binding(&pair, B::TlsServerEndPoint), None);
    assert!(binding(&pair, B::TlsExporter).is_some());

    let keys = vec![PreSharedKey::new("device", [7; 32])];
    let client = TlsClientParams::with_pre_shared_keys_only(HOST, keys.clone());
    let server = server_params(P256).with_pre_shared_keys(Arc::new(keys));
    for version in [ProtocolVersion::TLS_1_3, ProtocolVersion::TLS_1_2] {
        let pair = connected(&client.clone().with_settings(only(version)), &server);
        assert_eq!(binding(&pair, B::TlsServerEndPoint), None);
        assert!(binding(&pair, B::TlsExporter).is_some());
    }
}

#[test]
fn a_client_certificate_shown_later_does_not_change_the_end_point_value() {
    let client = client_params()
        .with_credentials(CA.client(P256))
        .with_post_handshake_authentication();
    let server = server_params(P256).with_post_handshake_client_certificate(CA.verifier());
    let mut pair = connected(&client, &server);
    let before = binding(&pair, B::TlsServerEndPoint);
    assert!(before.is_some());
    pair.1.request_client_certificate().unwrap();
    pair.1.write_all(b"1").unwrap();
    pair.0.read_exact(&mut [0]).unwrap();
    pair.0.write_all(b"2").unwrap();
    pair.1.read_exact(&mut [0]).unwrap();
    assert_eq!(pair.1.peer_certificates().len(), 1);
    assert_eq!(binding(&pair, B::TlsServerEndPoint), before);
}
