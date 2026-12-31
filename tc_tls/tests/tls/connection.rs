use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::thread;
use std::time::Duration;

use tc_tls::{ProtocolVersion, TlsListener, TlsStream};

use crate::support::{Key, client_params, connected, exchange, only, server_params};

const P256: Key = Key::Ec("secp256r1");
const VERSIONS: [ProtocolVersion; 2] = [ProtocolVersion::TLS_1_3, ProtocolVersion::TLS_1_2];

#[test]
fn data_longer_than_a_record_arrives_whole() {
    let data: Vec<u8> = (0..100_000_u32).map(|index| (index * 7) as u8).collect();
    for version in VERSIONS {
        let (mut client, mut server) = connected(
            &client_params().with_settings(only(version)),
            &server_params(P256),
        );
        client.write_all(&data).unwrap();
        client.close().unwrap();
        let mut received = Vec::new();
        server.read_to_end(&mut received).unwrap();
        assert!(received == data);
    }
}

#[test]
fn keys_can_be_updated_from_both_sides_at_any_time() {
    let (mut client, mut server) = connected(&client_params(), &server_params(P256));
    let mut buffer = [0; 4];
    for _ in 0..3 {
        client.update_keys().unwrap();
        server.update_keys().unwrap();
        server.update_keys().unwrap();
        client.write_all(b"ping").unwrap();
        server.read_exact(&mut buffer).unwrap();
        server.write_all(b"pong").unwrap();
        client.read_exact(&mut buffer).unwrap();
        assert_eq!(&buffer, b"pong");
    }
    exchange(&mut client, &mut server);

    let (mut client, _server) = connected(
        &client_params().with_settings(only(ProtocolVersion::TLS_1_2)),
        &server_params(P256),
    );
    assert!(client.update_keys().is_err());
}

#[test]
fn both_sides_export_the_same_material_bound_to_label_context_and_connection() {
    for version in VERSIONS {
        let params = (
            client_params().with_settings(only(version)),
            server_params(P256),
        );
        let (client, server) = connected(&params.0, &params.1);
        let export = |stream: &TlsStream<_>, label: &str, context: Option<&[u8]>| {
            stream.export_keying_material(label, context, 40).unwrap()
        };
        let material = export(&client, "EXPERIMENTAL label", Some(b"context"));
        assert_eq!(material.len(), 40);
        assert_eq!(
            *material,
            *export(&server, "EXPERIMENTAL label", Some(b"context"))
        );
        assert_ne!(
            *material,
            *export(&client, "EXPERIMENTAL other", Some(b"context"))
        );
        assert_ne!(*material, *export(&client, "EXPERIMENTAL label", None));

        let (other, _) = connected(&params.0, &params.1);
        assert_ne!(
            *material,
            *export(&other, "EXPERIMENTAL label", Some(b"context"))
        );
    }
}

#[test]
fn tls13_can_still_write_after_the_peer_closed_but_tls12_cannot() {
    for version in VERSIONS {
        let (mut client, mut server) = connected(
            &client_params().with_settings(only(version)),
            &server_params(P256),
        );
        client.close().unwrap();
        assert!(client.write(b"late").is_err());
        assert_eq!(server.read(&mut [0; 4]).unwrap(), 0);
        assert_eq!(
            server.write(b"tail").is_ok(),
            version == ProtocolVersion::TLS_1_3
        );
        server.close().unwrap();
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).unwrap();
        assert_eq!(rest.is_empty(), version == ProtocolVersion::TLS_1_2);
    }
}

#[test]
fn a_listener_serves_a_tcp_client_and_a_read_timeout_loses_nothing() {
    let listener = TlsListener::bind("127.0.0.1:0", server_params(P256)).unwrap();
    let address = listener.get_ref().local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = [0; 5];
        stream.read_exact(&mut request).unwrap();
        thread::sleep(Duration::from_millis(100));
        stream.write_all(&request).unwrap();
        stream.close().unwrap();
        // 讀到對方結束，避免 TCP 重設蓋掉還沒送達的資料
        let _ = stream.read(&mut request);
    });

    let transport = TcpStream::connect(address).unwrap();
    let mut client = TlsStream::connect(transport, &client_params()).unwrap();
    client
        .get_ref()
        .set_read_timeout(Some(Duration::from_millis(10)))
        .unwrap();
    client.write_all(b"hello").unwrap();
    let mut received = Vec::new();
    let mut timeouts = 0;
    loop {
        let mut buffer = [0; 16];
        match client.read(&mut buffer) {
            Ok(0) => break,
            Ok(len) => received.extend_from_slice(&buffer[..len]),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                timeouts += 1;
            }
            Err(error) => panic!("{error}"),
        }
    }
    assert_eq!(received, b"hello");
    assert!(timeouts > 0);
    client.close().unwrap();
    drop(client);
    server.join().unwrap();
}
