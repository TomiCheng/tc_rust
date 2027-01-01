use std::io::{ErrorKind, Read, Write};
use std::sync::Arc;
use std::time::Duration;

use tc_tls::protocol::{AlertDescription, NamedGroup};
use tc_tls::{
    ProtocolVersion, TlsBuffer, TlsClientParams, TlsClientSessions, TlsError, TlsHandshake,
    TlsServerParams, TlsServerSessions, TlsSettings, TlsStream,
};

use crate::support::{
    CA, Ca, HOST, Key, client_params, only, received_alert, sent_alert, server_params,
};

const P256: Key = Key::Ec("secp256r1");

type Attempt = Result<TlsStream<TlsBuffer>, TlsError>;

// 把輸出切成 chunk 個位元組，每放一塊就讓對方往前做一次；回傳有沒有東西可搬
fn deliver(
    from: &mut TlsHandshake,
    to: &mut TlsHandshake,
    result: &mut Option<Attempt>,
    chunk: usize,
) -> bool {
    let output = from.buffer().take_output();
    for bytes in output.chunks(chunk) {
        to.buffer().push_input(bytes);
        if result.is_none() {
            *result = to.advance().transpose();
        }
    }
    !output.is_empty()
}

// 直到兩邊都有結果；任何一步都不會阻塞
fn handshake(
    mut client: TlsHandshake,
    mut server: TlsHandshake,
    chunk: usize,
) -> (Attempt, Attempt) {
    let mut left = client.advance().transpose();
    let mut right = None;
    while left.is_none() || right.is_none() {
        let moved = deliver(&mut client, &mut server, &mut right, chunk)
            | deliver(&mut server, &mut client, &mut left, chunk);
        assert!(moved, "the handshake is stuck");
    }
    // 先完成的一方可能還有東西沒送
    deliver(&mut client, &mut server, &mut right, chunk);
    deliver(&mut server, &mut client, &mut left, chunk);
    (left.unwrap(), right.unwrap())
}

fn connected(
    client: &TlsClientParams,
    server: &TlsServerParams,
) -> (TlsStream<TlsBuffer>, TlsStream<TlsBuffer>) {
    let (client, server) = handshake(
        TlsHandshake::connect(client),
        TlsHandshake::accept(server),
        usize::MAX,
    );
    (client.unwrap(), server.unwrap())
}

fn transfer(from: &mut TlsBuffer, to: &mut TlsBuffer) {
    to.push_input(&from.take_output());
}

fn exchange(client: &mut TlsStream<TlsBuffer>, server: &mut TlsStream<TlsBuffer>) {
    let mut buffer = [0; 8];
    client.write_all(b"ping").unwrap();
    transfer(client.get_mut(), server.get_mut());
    assert_eq!(server.read(&mut buffer).unwrap(), 4);
    assert_eq!(&buffer[..4], b"ping");
    let error = server.read(&mut buffer).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::WouldBlock);
    server.write_all(b"pong").unwrap();
    transfer(server.get_mut(), client.get_mut());
    assert_eq!(client.read(&mut buffer).unwrap(), 4);

    client.close().unwrap();
    transfer(client.get_mut(), server.get_mut());
    assert_eq!(server.read(&mut buffer).unwrap(), 0);
    server.close().unwrap();
    transfer(server.get_mut(), client.get_mut());
    assert_eq!(client.read(&mut buffer).unwrap(), 0);
}

#[test]
fn a_handshake_proceeds_however_the_input_is_cut_up() {
    let retry = TlsSettings::default().with_groups(vec![NamedGroup::X25519, NamedGroup::SECP384R1]);
    for (client, server) in [
        (
            TlsSettings::default(),
            only(ProtocolVersion::TLS_1_3).with_groups(vec![NamedGroup::X25519]),
        ),
        // 多一次 HelloRetryRequest
        (
            retry,
            TlsSettings::default().with_groups(vec![NamedGroup::SECP384R1]),
        ),
        (only(ProtocolVersion::TLS_1_2), TlsSettings::default()),
    ] {
        let client = client_params()
            .with_settings(client)
            .with_credentials(CA.client(Key::Ed25519));
        let server = server_params(P256)
            .with_settings(server)
            .with_required_client_certificate(CA.verifier());
        for chunk in [1, 7, usize::MAX] {
            let (client, server) = handshake(
                TlsHandshake::connect(&client),
                TlsHandshake::accept(&server),
                chunk,
            );
            let (mut client, mut server) = (client.unwrap(), server.unwrap());
            assert_eq!(server.peer_certificates().len(), 1);
            exchange(&mut client, &mut server);
        }
    }
}

#[test]
fn a_partial_record_is_kept_until_the_rest_arrives() {
    let (mut client, mut server) = connected(&client_params(), &server_params(P256));
    client.write_all(&[7; 1000]).unwrap();
    let record = client.get_mut().take_output();
    let mut received = vec![0; 2000];
    for bytes in record[..record.len() - 1].chunks(100) {
        server.get_mut().push_input(bytes);
        let error = server.read(&mut received).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::WouldBlock);
    }
    server.get_mut().push_input(&record[record.len() - 1..]);
    assert_eq!(server.read(&mut received).unwrap(), 1000);
    assert_eq!(received[..1000], [7; 1000]);

    // 網路斷了而對方沒有說結束
    server.get_mut().close_input();
    let error = server.read(&mut received).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::UnexpectedEof);
}

#[test]
fn a_failed_handshake_leaves_the_alert_to_send_and_cannot_go_on() {
    let other = Ca::new();
    let client = TlsClientParams::new(HOST, other.verifier());
    let mut client = TlsHandshake::connect(&client);
    let mut server = TlsHandshake::accept(&server_params(P256));
    assert!(client.advance().unwrap().is_none());
    server.buffer().push_input(&client.buffer().take_output());
    assert!(server.advance().unwrap().is_none());
    client.buffer().push_input(&server.buffer().take_output());

    assert_eq!(
        sent_alert(client.advance()),
        AlertDescription::CERTIFICATE_UNKNOWN
    );
    assert!(client.buffer().has_output());
    server.buffer().push_input(&client.buffer().take_output());
    assert_eq!(
        received_alert(server.advance()),
        AlertDescription::CERTIFICATE_UNKNOWN
    );
    assert!(
        matches!(client.advance(), Err(TlsError::Io(error)) if error.kind() == ErrorKind::InvalidInput)
    );

    // 輸入在握手中結束
    let mut client = TlsHandshake::connect(&client_params());
    client.buffer().close_input();
    assert!(
        matches!(client.advance(), Err(TlsError::Io(error)) if error.kind() == ErrorKind::UnexpectedEof)
    );
}

#[test]
fn early_data_travels_with_the_first_flight() {
    let client = client_params().with_sessions(Arc::new(TlsClientSessions::new(1)));
    let sessions = TlsServerSessions::new(4, Duration::from_secs(60));
    let server = server_params(P256)
        .with_sessions(Arc::new(sessions))
        .with_early_data(100);
    let (mut first, mut second) = connected(&client, &server);
    // ticket 跟著伺服器的第一筆資料到
    exchange(&mut first, &mut second);

    let (client, server) = handshake(
        TlsHandshake::connect_with_early_data(&client, b"early"),
        TlsHandshake::accept(&server),
        usize::MAX,
    );
    let (mut client, mut server) = (client.unwrap(), server.unwrap());
    assert!(client.is_early_data_accepted());
    let mut received = [0; 5];
    server.read_exact(&mut received).unwrap();
    assert_eq!(&received, b"early");
    exchange(&mut client, &mut server);
}

#[test]
fn a_handshake_can_move_between_threads() {
    fn is_send<T: Send>(_: &T) {}
    is_send(&TlsHandshake::connect(&client_params()));
    is_send(&TlsHandshake::accept(&server_params(P256)));
}
