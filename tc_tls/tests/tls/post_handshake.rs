use std::io::{ErrorKind, Read, Write};
use std::sync::Arc;
use std::time::Duration;

use tc_tls::protocol::AlertDescription;
use tc_tls::{
    PreSharedKey, ProtocolVersion, TlsClientParams, TlsClientSessions, TlsCredentials, TlsError,
    TlsServerParams, TlsServerSessions, TlsStream,
};

use crate::support::{
    CA, Ca, HOST, Key, Pipe, client_params, connected, exchange, only, server_params,
};

type A = AlertDescription;
type Stream = TlsStream<Pipe>;
const P256: Key = Key::Ec("secp256r1");

fn willing(credentials: &TlsCredentials) -> TlsClientParams {
    client_params()
        .with_credentials(credentials.clone())
        .with_post_handshake_authentication()
}

fn asking() -> TlsServerParams {
    server_params(P256).with_post_handshake_client_certificate(CA.verifier())
}

// 送一則訊息並收下，收的那一方順便處理夾在前面的握手訊息
fn deliver(from: &mut Stream, to: &mut Stream) -> std::io::Result<()> {
    let mut buffer = [0; 4];
    from.write_all(b"data")?;
    to.read_exact(&mut buffer)?;
    assert_eq!(&buffer, b"data");
    Ok(())
}

// 伺服器要求，用戶端在讀取時回應，伺服器再於讀取時收下
fn authenticate(client: &mut Stream, server: &mut Stream) -> std::io::Result<()> {
    server.request_client_certificate().unwrap();
    assert!(server.is_client_certificate_pending());
    deliver(server, client)?;
    deliver(client, server)
}

fn alert_of(error: std::io::Error) -> AlertDescription {
    let error = error.into_inner().unwrap().downcast::<TlsError>().unwrap();
    match *error {
        TlsError::FatalAlert { description, .. } => description,
        TlsError::FatalAlertReceived(description) => description,
        error => panic!("unexpected error: {error:?}"),
    }
}

fn unsupported(server: &mut Stream) {
    match server.request_client_certificate() {
        Err(TlsError::Io(error)) => assert_eq!(error.kind(), ErrorKind::Unsupported),
        other => panic!("unexpected result: {other:?}"),
    }
}

#[test]
fn the_server_can_ask_for_a_certificate_after_the_handshake_as_often_as_it_likes() {
    for key in [P256, Key::Ed25519, Key::Rsa] {
        let identity = CA.client(key);
        let (mut client, mut server) = connected(&willing(&identity), &asking());
        assert!(server.peer_certificates().is_empty());
        assert!(!server.is_client_certificate_pending());
        for _ in 0..2 {
            authenticate(&mut client, &mut server).unwrap();
            assert!(!server.is_client_certificate_pending());
            assert_eq!(server.peer_certificates(), identity.chain());
            // 兩個方向換過金鑰之後，Finished 也要用新的
            client.update_keys().unwrap();
            server.update_keys().unwrap();
        }
        exchange(&mut client, &mut server);
    }
}

#[test]
fn data_and_key_updates_already_on_the_way_do_not_disturb_the_request() {
    let identity = CA.client(P256);
    let (mut client, mut server) = connected(&willing(&identity), &asking());
    server.request_client_certificate().unwrap();
    // 等待中重複要求沒有作用
    server.request_client_certificate().unwrap();
    deliver(&mut client, &mut server).unwrap();
    client.update_keys().unwrap();
    deliver(&mut client, &mut server).unwrap();
    assert!(server.is_client_certificate_pending());
    assert!(server.peer_certificates().is_empty());
    deliver(&mut server, &mut client).unwrap();
    deliver(&mut client, &mut server).unwrap();
    assert!(!server.is_client_certificate_pending());
    assert_eq!(server.peer_certificates(), identity.chain());
    exchange(&mut client, &mut server);
}

#[test]
fn a_client_without_a_certificate_declines_and_the_connection_goes_on() {
    let client = client_params().with_post_handshake_authentication();
    let (mut client, mut server) = connected(&client, &asking());
    authenticate(&mut client, &mut server).unwrap();
    assert!(!server.is_client_certificate_pending());
    assert!(server.peer_certificates().is_empty());
    exchange(&mut client, &mut server);
}

#[test]
fn the_answer_replaces_the_identity_shown_during_the_handshake() {
    let identity = CA.client(P256);
    let server = asking().with_optional_client_certificate(CA.verifier());
    let (mut client, mut server) = connected(&willing(&identity), &server);
    assert_eq!(server.peer_certificates(), identity.chain());
    authenticate(&mut client, &mut server).unwrap();
    assert_eq!(server.peer_certificates(), identity.chain());
    exchange(&mut client, &mut server);
}

#[test]
fn an_untrusted_or_unproven_certificate_ends_the_connection() {
    // 真的憑證配上別人的私鑰
    let stolen = Ca::new();
    let stolen = TlsCredentials::new(CA.client(P256).chain().to_vec(), stolen.key.clone());
    for (identity, alert) in [
        (Ca::new().client(P256), A::CERTIFICATE_UNKNOWN),
        (CA.server(P256), A::UNSUPPORTED_CERTIFICATE),
        (stolen, A::DECRYPT_ERROR),
    ] {
        let (mut client, mut server) = connected(&willing(&identity), &asking());
        let error = authenticate(&mut client, &mut server).unwrap_err();
        assert_eq!(alert_of(error), alert);
        assert!(server.peer_certificates().is_empty());
        assert!(server.write_all(b"data").is_err());
        assert_eq!(alert_of(client.read(&mut [0; 4]).unwrap_err()), alert);
    }
}

#[test]
fn asking_needs_tls13_and_the_consent_of_both_sides() {
    let identity = CA.client(P256);
    let unwilling = client_params().with_credentials(identity.clone());
    let tls12 = willing(&identity).with_settings(only(ProtocolVersion::TLS_1_2));
    for (client, server) in [
        (unwilling, asking()),
        (willing(&identity), server_params(P256)),
        (tls12, asking()),
    ] {
        let (mut client, mut server) = connected(&client, &server);
        unsupported(&mut server);
        unsupported(&mut client);
        assert!(!server.is_client_certificate_pending());
        exchange(&mut client, &mut server);
    }
}

#[test]
fn an_identity_shown_late_is_not_carried_into_resumed_connections() {
    let identity = CA.client(P256);
    let client = willing(&identity).with_sessions(Arc::new(TlsClientSessions::new(4)));
    let server = asking().with_sessions(Arc::new(TlsServerSessions::new(
        4,
        Duration::from_secs(3600),
    )));
    for round in 0..3 {
        let (mut client, mut server) = connected(&client, &server);
        assert_eq!(server.is_resumed(), round > 0);
        assert!(server.peer_certificates().is_empty());
        // 以 PSK 恢復的連線一樣可以在握手後要求
        authenticate(&mut client, &mut server).unwrap();
        assert_eq!(server.peer_certificates(), identity.chain());
        exchange(&mut client, &mut server);
    }
}

#[test]
fn a_connection_made_with_a_pre_shared_key_can_add_a_certificate_later() {
    let identity = CA.client(P256);
    let keys = vec![PreSharedKey::new("device", [0x5A; 32])];
    let client = TlsClientParams::with_pre_shared_keys_only(HOST, keys.clone())
        .with_credentials(identity.clone())
        .with_post_handshake_authentication();
    let server = asking().with_pre_shared_keys(Arc::new(keys));
    let (mut client, mut server) = connected(&client, &server);
    authenticate(&mut client, &mut server).unwrap();
    assert_eq!(server.psk_identity(), Some(&b"device"[..]));
    assert_eq!(server.peer_certificates(), identity.chain());
    exchange(&mut client, &mut server);
}

#[test]
fn a_client_that_closed_its_side_no_longer_answers() {
    let identity = CA.client(P256);
    let (mut client, mut server) = connected(&willing(&identity), &asking());
    server.request_client_certificate().unwrap();
    client.close().unwrap();
    deliver(&mut server, &mut client).unwrap();
    assert_eq!(server.read(&mut [0; 4]).unwrap(), 0);
    // 沒有得到回應，也就沒有身分
    assert!(server.is_client_certificate_pending());
    assert!(server.peer_certificates().is_empty());
}
