use std::io::{ErrorKind, Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use tc_tls::protocol::{AlertDescription, NamedGroup, ProtocolName, ProtocolNameList};
use tc_tls::{
    CipherSuite, PreSharedKey, ProtocolVersion, TlsClientParams, TlsClientSessions,
    TlsServerParams, TlsServerSessions, TlsSettings, TlsStream,
};

use crate::support::{
    Attempt, CA, HOST, Key, Pipe, client_params, connected, exchange, only, sent_alert,
    server_params,
};

const P256: Key = Key::Ec("secp256r1");
const LIMIT: u32 = 1000;

fn client() -> TlsClientParams {
    client_params().with_sessions(Arc::new(TlsClientSessions::new(8)))
}

fn server() -> TlsServerParams {
    server_params(P256)
        .with_sessions(Arc::new(TlsServerSessions::new(8, Duration::from_secs(60))))
        .with_early_data(LIMIT)
}

// 先完成一條連線，讓用戶端拿到 ticket
fn prepare(client: &TlsClientParams, server: &TlsServerParams) {
    let (mut client, mut server) = connected(client, server);
    exchange(&mut client, &mut server);
}

fn handshake_over(
    (left, right): (Pipe, Pipe),
    client: &TlsClientParams,
    server: &TlsServerParams,
    data: &[u8],
) -> (Attempt, Attempt) {
    thread::scope(|scope| {
        let server = scope.spawn(|| TlsStream::accept(right, server));
        let client = TlsStream::connect_with_early_data(left, client, data);
        (client, server.join().unwrap())
    })
}

fn handshake(
    client: &TlsClientParams,
    server: &TlsServerParams,
    data: &[u8],
) -> (Attempt, Attempt) {
    handshake_over(Pipe::pair(), client, server, data)
}

// 帶著早期資料連線；回傳是否接受與是否恢復，不論如何連線之後都要能用
fn attempt(client: &TlsClientParams, server: &TlsServerParams, data: &[u8]) -> (bool, bool) {
    let (client, server) = handshake(client, server, data);
    let (mut client, mut server) = (client.unwrap(), server.unwrap());
    let accepted = client.is_early_data_accepted();
    assert_eq!(accepted, server.is_early_data_accepted());
    assert_eq!(client.is_resumed(), server.is_resumed());
    if accepted {
        let mut received = vec![0; data.len()];
        server.read_exact(&mut received).unwrap();
        assert_eq!(received, data);
    }
    let result = (accepted, client.is_resumed());
    exchange(&mut client, &mut server);
    result
}

// 用戶端送出的第一批位元組，伺服器還沒有看到
fn first_flight(client: &TlsClientParams, data: &[u8]) -> Vec<u8> {
    let (left, mut right) = Pipe::pair();
    thread::scope(|scope| {
        let client = scope.spawn(|| TlsStream::connect_with_early_data(left, client, data));
        let mut flight = vec![0; 1 << 16];
        let len = right.read(&mut flight).unwrap();
        flight.truncate(len);
        drop(right);
        assert!(client.join().unwrap().is_err());
        flight
    })
}

#[test]
fn early_data_arrives_first_and_the_connection_and_its_tickets_keep_working() {
    let (client, server) = (client(), server());
    // 還沒有 ticket
    assert_eq!(attempt(&client, &server, b"early"), (false, false));
    for _ in 0..3 {
        assert_eq!(attempt(&client, &server, b"early"), (true, true));
    }
    assert_eq!(attempt(&client, &server, b""), (false, true));
}

#[test]
fn early_data_spanning_several_records_is_delivered_whole() {
    let (client, server) = (client(), server().with_early_data(100_000));
    prepare(&client, &server);
    let data: Vec<u8> = (0..100_000u32).map(|i| i as u8).collect();
    assert_eq!(attempt(&client, &server, &data), (true, true));
}

#[test]
fn early_data_over_the_limit_of_the_ticket_is_not_sent_at_all() {
    let (client, server) = (client(), server());
    prepare(&client, &server);
    let data = [7; LIMIT as usize + 1];
    assert_eq!(attempt(&client, &server, &data), (false, true));
    assert_eq!(attempt(&client, &server, &data[1..]), (true, true));
}

#[test]
fn the_server_can_answer_early_data_before_the_client_finishes() {
    let identity = CA.client(P256);
    let client = client().with_credentials(identity.clone());
    let server = server().with_required_client_certificate(CA.verifier());
    prepare(&client, &server);
    let (left, right) = Pipe::pair();
    thread::scope(|scope| {
        let peer = scope.spawn(|| {
            let mut early = TlsStream::accept_early(right, &server).unwrap();
            assert!(early.is_early_data_accepted());
            assert_eq!(early.server_name(), Some(HOST));
            assert_eq!(early.peer_certificates(), identity.chain());
            let mut buffer = [0; 3];
            early.read_exact(&mut buffer).unwrap();
            assert_eq!(&buffer, b"ear");
            early.write_all(b"half").unwrap();
            let mut rest = Vec::new();
            early.read_to_end(&mut rest).unwrap();
            assert_eq!(rest, b"ly");
            early.finish().unwrap()
        });
        let mut client = TlsStream::connect_with_early_data(left, &client, b"early").unwrap();
        assert!(client.is_early_data_accepted());
        let mut buffer = [0; 4];
        client.read_exact(&mut buffer).unwrap();
        assert_eq!(&buffer, b"half");
        exchange(&mut client, &mut peer.join().unwrap());
    });
}

#[test]
fn early_data_left_unread_follows_into_the_finished_connection() {
    let (client, server) = (client(), server());
    prepare(&client, &server);
    let (left, right) = Pipe::pair();
    thread::scope(|scope| {
        let peer = scope.spawn(|| {
            let mut early = TlsStream::accept_early(right, &server).unwrap();
            early.read_exact(&mut [0; 2]).unwrap();
            let mut stream = early.finish().unwrap();
            let mut rest = [0; 3];
            stream.read_exact(&mut rest).unwrap();
            assert_eq!(&rest, b"rly");
            stream
        });
        let mut client = TlsStream::connect_with_early_data(left, &client, b"early").unwrap();
        exchange(&mut client, &mut peer.join().unwrap());
    });
}

#[test]
fn without_early_data_the_early_stage_is_empty_and_reveals_no_unproven_identity() {
    for version in [ProtocolVersion::TLS_1_3, ProtocolVersion::TLS_1_2] {
        let client = client()
            .with_settings(only(version))
            .with_credentials(CA.client(P256));
        let server = server().with_required_client_certificate(CA.verifier());
        for _ in 0..2 {
            let (left, right) = Pipe::pair();
            thread::scope(|scope| {
                let peer = scope.spawn(|| {
                    let mut early = TlsStream::accept_early(right, &server).unwrap();
                    assert!(!early.is_early_data_accepted());
                    assert!(early.peer_certificates().is_empty());
                    assert_eq!(early.read(&mut [0; 4]).unwrap(), 0);
                    let refused = early.write(b"half").unwrap_err();
                    assert_eq!(refused.kind(), ErrorKind::Unsupported);
                    let stream = early.finish().unwrap();
                    assert_eq!(stream.peer_certificates().len(), 1);
                    stream
                });
                let mut client = TlsStream::connect(left, &client).unwrap();
                exchange(&mut client, &mut peer.join().unwrap());
            });
        }
    }
}

#[test]
fn a_replayed_first_flight_has_its_early_data_accepted_exactly_once() {
    let (client, server) = (client(), server());
    prepare(&client, &server);
    let flight = first_flight(&client, b"pay once");
    let accepted = AtomicUsize::new(0);
    thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                let (mut attacker, right) = Pipe::pair();
                attacker.write_all(&flight).unwrap();
                let mut early = TlsStream::accept_early(right, &server).unwrap();
                if early.is_early_data_accepted() {
                    accepted.fetch_add(1, Ordering::Relaxed);
                    let mut buffer = [0; 8];
                    early.read_exact(&mut buffer).unwrap();
                    assert_eq!(&buffer, b"pay once");
                } else {
                    assert_eq!(early.read(&mut [0; 8]).unwrap(), 0);
                }
                // 重送的人算不出 Finished
                drop(attacker);
                assert!(early.finish().is_err());
            });
        }
    });
    assert_eq!(accepted.into_inner(), 1);
}

#[test]
fn a_server_that_changed_its_mind_skips_the_early_data() {
    let limit = 100_000;
    let data = vec![7; limit as usize];
    let resume = |change: &dyn Fn(TlsServerParams) -> TlsServerParams| {
        let (client, server) = (client(), server().with_early_data(limit));
        prepare(&client, &server);
        attempt(&client, &change(server), &data)
    };
    assert_eq!(resume(&|server| server), (true, true));
    assert_eq!(resume(&|server| server.with_early_data(0)), (false, true));
    assert_eq!(
        resume(&|server| server.with_early_data(LIMIT)),
        (false, true)
    );
    // 忘了 session，只能從頭做一般的握手
    let forgetful = Arc::new(TlsServerSessions::new(8, Duration::from_secs(60)));
    assert_eq!(
        resume(&|server| server.with_sessions(forgetful.clone())),
        (false, false)
    );
    // HelloRetryRequest 之後不能有早期資料
    let groups = TlsSettings::default().with_groups(vec![NamedGroup::SECP384R1]);
    let client = client().with_settings(
        TlsSettings::default().with_groups(vec![NamedGroup::X25519, NamedGroup::SECP384R1]),
    );
    let server = server().with_early_data(limit);
    prepare(&client, &server);
    let retrying = server.clone().with_settings(groups);
    assert_eq!(attempt(&client, &retrying, &data), (false, true));
    assert_eq!(attempt(&client, &server, &data), (true, true));
}

#[test]
fn early_data_needs_the_original_cipher_suite_and_application_protocol() {
    let protocols = |names: &[ProtocolName]| ProtocolNameList::new(names.to_vec()).unwrap();
    let (h1, h2) = (ProtocolName::HTTP_1_1, ProtocolName::HTTP_2_TLS);
    let both = protocols(&[h2.clone(), h1.clone()]);
    let client = client().with_settings(TlsSettings::default().with_protocols(both.clone()));
    let server = server();
    let with = |settings: TlsSettings| server.clone().with_settings(settings);
    let first = with(
        only(ProtocolVersion::TLS_1_3)
            .with_protocols(both.clone())
            .with_cipher_suites(vec![CipherSuite::TLS_AES_128_GCM_SHA256]),
    );
    prepare(&client, &first);
    assert_eq!(attempt(&client, &first, b"early"), (true, true));

    let other_protocol = with(
        only(ProtocolVersion::TLS_1_3)
            .with_protocols(protocols(std::slice::from_ref(&h1)))
            .with_cipher_suites(vec![CipherSuite::TLS_AES_128_GCM_SHA256]),
    );
    assert_eq!(attempt(&client, &other_protocol, b"early"), (false, true));
    prepare(&client, &first);
    let other_suite = with(
        only(ProtocolVersion::TLS_1_3)
            .with_protocols(both)
            .with_cipher_suites(vec![CipherSuite::TLS_CHACHA20_POLY1305_SHA256]),
    );
    assert_eq!(attempt(&client, &other_suite, b"early"), (false, true));

    // 用戶端不再提出當初的協定時，自己就不送
    prepare(&client, &first);
    let narrowed = client.with_settings(TlsSettings::default().with_protocols(protocols(&[h1])));
    assert_eq!(attempt(&narrowed, &first, b"early"), (false, true));
}

#[test]
fn an_external_pre_shared_key_does_not_carry_early_data_but_its_ticket_does() {
    let key = PreSharedKey::new("device", [0x5A; 32]);
    let client = TlsClientParams::with_pre_shared_keys_only(HOST, vec![key.clone()])
        .with_sessions(Arc::new(TlsClientSessions::new(8)));
    let server = server().with_pre_shared_keys(Arc::new(vec![key]));
    assert_eq!(attempt(&client, &server, b"early"), (false, false));
    assert_eq!(attempt(&client, &server, b"early"), (true, true));
}

#[test]
fn a_server_that_went_back_to_tls12_fails_the_connection_but_not_the_next_one() {
    let (client, server) = (client(), server());
    prepare(&client, &server);
    let old = server_params(P256).with_settings(only(ProtocolVersion::TLS_1_2));
    let (refused, _) = handshake(&client, &old, b"early");
    assert_eq!(sent_alert(refused), AlertDescription::PROTOCOL_VERSION);
    assert_eq!(attempt(&client, &old, b"early"), (false, false));
}

#[test]
fn altered_early_data_is_refused() {
    let (client, server) = (client(), server());
    prepare(&client, &server);
    let (left, right) = Pipe::pair();
    let mut first = true;
    let left = left.tamper(move |mut bytes| {
        if std::mem::take(&mut first) {
            *bytes.last_mut().unwrap() ^= 1;
        }
        bytes
    });
    let (client, server) = handshake_over((left, right), &client, &server, b"early");
    assert_eq!(sent_alert(server), AlertDescription::BAD_RECORD_MAC);
    // 伺服器的 Finished 比警示先到，用戶端可能已經完成握手
    if let Ok(mut client) = client {
        assert!(client.read(&mut [0; 4]).is_err());
    }
}

#[test]
fn a_certificate_can_still_be_requested_after_early_data() {
    let client = client()
        .with_credentials(CA.client(P256))
        .with_post_handshake_authentication();
    let server = server().with_post_handshake_client_certificate(CA.verifier());
    prepare(&client, &server);
    let (client, server) = handshake(&client, &server, b"early");
    let (mut client, mut server) = (client.unwrap(), server.unwrap());
    assert!(server.is_early_data_accepted());
    server.read_exact(&mut [0; 5]).unwrap();
    server.request_client_certificate().unwrap();
    server.write_all(b"who?").unwrap();
    client.read_exact(&mut [0; 4]).unwrap();
    client.write_all(b"me").unwrap();
    server.read_exact(&mut [0; 2]).unwrap();
    assert_eq!(server.peer_certificates().len(), 1);
}
