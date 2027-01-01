use std::io;
use std::net::UdpSocket;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use tc_tls::protocol::{AlertDescription, NamedGroup, ProtocolName, ProtocolNameList};
use tc_tls::{
    CipherSuite, DatagramTransport, DtlsRequest, DtlsTransport, DtlsVerification, DtlsVerifier,
    PreSharedKey, ProtocolVersion, TlsClientParams, TlsClientSessions, TlsError, TlsServerParams,
    TlsServerSessions, TlsSettings,
};

use crate::support::{
    CA, HOST, Key, client_params, connected, exchange, only, received_alert, sent_alert,
    server_params,
};

mod extensions;
#[cfg(feature = "legacy")]
mod legacy;

const P256: Key = Key::Ec("secp256r1");
const DTLS: ProtocolVersion = ProtocolVersion::DTLS_1_2;
const RESEND: Duration = Duration::from_millis(40);
const LONG: Option<Duration> = Some(Duration::from_secs(20));
const SHORT: Option<Duration> = Some(Duration::from_millis(100));
const APPLICATION_DATA: u8 = 23;

// 每個送出的資料包變成零到多個
type Network = Box<dyn FnMut(Vec<u8>) -> Vec<Vec<u8>> + Send>;

// 記憶體裡的 UDP；對方不在了也看不出來
struct Link {
    sender: Sender<Vec<u8>>,
    receiver: Receiver<Vec<u8>>,
    network: Network,
    sent: Arc<Mutex<Vec<Vec<u8>>>>,
    max_len: usize,
}

impl Link {
    fn pair() -> (Self, Self) {
        let (left, right) = (channel(), channel());
        let link = |sender, receiver| Self {
            sender,
            receiver,
            network: Box::new(|datagram| vec![datagram]),
            sent: Arc::default(),
            max_len: 1200,
        };
        (link(left.0, right.1), link(right.0, left.1))
    }

    fn network(mut self, network: impl FnMut(Vec<u8>) -> Vec<Vec<u8>> + Send + 'static) -> Self {
        self.network = Box::new(network);
        self
    }

    // 只弄丟第 index 個
    fn losing(self, index: usize) -> Self {
        let mut count = 0;
        self.network(move |datagram| {
            count += 1;
            if count == index + 1 {
                Vec::new()
            } else {
                vec![datagram]
            }
        })
    }

    fn max_len(mut self, max_len: usize) -> Self {
        self.max_len = max_len;
        self
    }
}

impl DatagramTransport for Link {
    fn receive(
        &mut self,
        buffer: &mut [u8],
        timeout: Option<Duration>,
    ) -> io::Result<Option<usize>> {
        let timeout = timeout.unwrap_or(Duration::from_secs(60));
        match self.receiver.recv_timeout(timeout) {
            Ok(datagram) => {
                buffer[..datagram.len()].copy_from_slice(&datagram);
                Ok(Some(datagram.len()))
            }
            Err(RecvTimeoutError::Timeout) => Ok(None),
            Err(RecvTimeoutError::Disconnected) => {
                thread::sleep(timeout);
                Ok(None)
            }
        }
    }

    fn send(&mut self, datagram: &[u8]) -> io::Result<()> {
        assert!(datagram.len() <= self.max_len, "{}", datagram.len());
        self.sent.lock().unwrap().push(datagram.to_vec());
        for datagram in (self.network)(datagram.to_vec()) {
            let _ = self.sender.send(datagram);
        }
        Ok(())
    }

    fn max_datagram_len(&self) -> usize {
        self.max_len
    }
}

type Attempt = Result<DtlsTransport<Link>, TlsError>;

fn handshake(
    links: (Link, Link),
    client: &TlsClientParams,
    server: &TlsServerParams,
) -> (Attempt, Attempt) {
    let (left, right) = links;
    thread::scope(|scope| {
        let server = scope.spawn(|| DtlsTransport::accept(right, server));
        let client = DtlsTransport::connect(left, client);
        (client, server.join().unwrap())
    })
}

fn connect(
    client: &TlsClientParams,
    server: &TlsServerParams,
) -> (DtlsTransport<Link>, DtlsTransport<Link>) {
    let (client, server) = handshake(Link::pair(), client, server);
    (client.unwrap(), server.unwrap())
}

fn receive<T: DatagramTransport>(transport: &mut DtlsTransport<T>) -> Vec<u8> {
    let mut buffer = [0; 2048];
    let len = transport.receive(&mut buffer, LONG).unwrap();
    buffer[..len.expect("the peer closed the connection")].to_vec()
}

// 兩個方向都送得到，並且正常結束
fn converse<T: DatagramTransport>(client: &mut DtlsTransport<T>, server: &mut DtlsTransport<T>) {
    let one_way = |from: &mut DtlsTransport<T>, to: &mut DtlsTransport<T>| {
        for data in [&b"one"[..], b"", b"two"] {
            from.send(data).unwrap();
        }
        for data in [&b"one"[..], b"", b"two"] {
            assert_eq!(receive(to), data);
        }
    };
    one_way(client, server);
    one_way(server, client);
}

// 網路有狀況時，由用戶端重複送到有回音為止；伺服器一直回音到用戶端結束
fn echo(
    links: (Link, Link),
    client: &TlsClientParams,
    server: &TlsServerParams,
) -> (DtlsTransport<Link>, DtlsTransport<Link>) {
    let (left, right) = links;
    thread::scope(|scope| {
        let server = scope.spawn(|| {
            let mut server = DtlsTransport::accept(right, server).unwrap();
            let mut buffer = [0; 100];
            while let Some(len) = server.receive(&mut buffer, LONG).unwrap() {
                server.send(&buffer[..len]).unwrap();
            }
            server
        });
        let mut client = DtlsTransport::connect(left, client).unwrap();
        let mut buffer = [0; 100];
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            client.send(b"echo").unwrap();
            match client.receive(&mut buffer, Some(RESEND)) {
                Ok(len) => {
                    assert_eq!(&buffer[..len.unwrap()], b"echo");
                    break;
                }
                Err(error) if error.kind() == io::ErrorKind::TimedOut => {}
                Err(error) => panic!("{error}"),
            }
            assert!(Instant::now() < deadline, "no echo");
        }
        // 結束的通知不重送，所以不能弄丟
        client.get_mut().network = Box::new(|datagram| vec![datagram]);
        client.close().unwrap();
        (client, server.join().unwrap())
    })
}

fn quick() -> TlsSettings {
    only(DTLS).with_dtls_resend_timeout(RESEND)
}

fn mutual(settings: &TlsSettings) -> (TlsClientParams, TlsServerParams) {
    (
        client_params()
            .with_settings(settings.clone())
            .with_credentials(CA.client(P256)),
        server_params(P256)
            .with_settings(settings.clone())
            .with_required_client_certificate(CA.verifier()),
    )
}

#[test]
fn every_key_type_authenticates_both_sides_over_datagrams() {
    for key in [P256, Key::Ed25519, Key::Ed448, Key::Rsa] {
        let identity = CA.client(key);
        let protocols = ProtocolNameList::new(vec![ProtocolName::with_str("coap").unwrap()]);
        // 預設的設定同時含 TLS 與 DTLS 的版本
        let settings = TlsSettings::default().with_protocols(protocols.unwrap());
        let (mut client, mut server) = connect(
            &client_params()
                .with_settings(settings.clone())
                .with_credentials(identity.clone()),
            &server_params(key)
                .with_settings(settings)
                .with_required_client_certificate(CA.verifier()),
        );
        assert_eq!(client.protocol_version(), DTLS);
        assert_eq!(server.peer_certificates(), identity.chain());
        assert_eq!(client.peer_certificates().len(), 1);
        assert_eq!(server.server_name(), Some(HOST));
        assert_eq!(client.application_protocol(), server.application_protocol());
        assert!(client.application_protocol().is_some());
        assert_eq!(
            *client.export_keying_material("test", None, 32).unwrap(),
            *server.export_keying_material("test", None, 32).unwrap()
        );
        converse(&mut client, &mut server);
        client.close().unwrap();
        let mut buffer = [0; 1];
        assert_eq!(server.receive(&mut buffer, LONG).unwrap(), None);
        assert_eq!(client.receive(&mut buffer, LONG).unwrap(), None);
        let error = server.send(b"late").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    }
}

#[test]
fn every_tls12_cipher_suite_and_group_works_over_datagrams() {
    type S = CipherSuite;
    let keys = vec![PreSharedKey::new("device", [0x5A; 32])];
    for (suite, group) in [
        (
            S::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            NamedGroup::X25519,
        ),
        (
            S::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            NamedGroup::SECP256R1,
        ),
        (
            S::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            NamedGroup::X448,
        ),
        (S::TLS_ECDHE_ECDSA_WITH_AES_128_CCM, NamedGroup::SECP384R1),
        (S::TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8, NamedGroup::SECP521R1),
        (S::TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256, NamedGroup::X25519),
        (
            S::TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256,
            NamedGroup::X25519,
        ),
    ] {
        let settings = only(DTLS)
            .with_cipher_suites(vec![suite])
            .with_groups(vec![group, NamedGroup::SECP256R1]);
        let (mut client, mut server) = connect(
            &client_params()
                .with_settings(settings.clone())
                .with_pre_shared_keys(keys.clone()),
            &server_params(P256)
                .with_settings(settings)
                .with_pre_shared_keys(Arc::new(keys.clone())),
        );
        assert_eq!(client.cipher_suite(), suite);
        assert_eq!(server.named_group(), Some(group));
        assert_eq!(server.psk_identity(), client.psk_identity());
        converse(&mut client, &mut server);
    }
}

#[test]
fn losing_any_one_datagram_only_delays_the_handshake() {
    // 小的資料包讓每則訊息都要分段；大的則把好幾則合併在一起
    for max_len in [150, 1200] {
        for resumed in [false, true] {
            let (client, server) = mutual(&quick());
            let client = client.with_sessions(Arc::new(TlsClientSessions::new(1)));
            let server = server.with_sessions(Arc::new(TlsServerSessions::new(
                9,
                Duration::from_secs(600),
            )));
            let links = || {
                let (left, right) = Link::pair();
                (left.max_len(max_len), right.max_len(max_len))
            };
            let (left, right) = links();
            let counters = [left.sent.clone(), right.sent.clone()];
            let (first, _) = handshake((left, right), &client, &server);
            assert!(!first.unwrap().is_resumed());
            let mut sent = counters.map(|sent| sent.lock().unwrap().len());
            if resumed {
                let (left, right) = links();
                let counters = [left.sent.clone(), right.sent.clone()];
                let (second, _) = handshake((left, right), &client, &server);
                assert!(second.unwrap().is_resumed());
                sent = counters.map(|sent| sent.lock().unwrap().len());
            }
            if max_len == 150 && !resumed {
                assert!(sent.iter().all(|&sent| sent > 5), "{sent:?}");
            }

            thread::scope(|scope| {
                for (side, index) in [(0, 0..sent[0]), (1, 0..sent[1])]
                    .into_iter()
                    .flat_map(|(side, range)| range.map(move |index| (side, index)))
                {
                    let (left, right) = links();
                    let links = if side == 0 {
                        (left.losing(index), right)
                    } else {
                        (left, right.losing(index))
                    };
                    // 每條連線用自己的快取，恢復與否才不會互相影響
                    let (client, server) = (&client, &server);
                    let run = move || {
                        if resumed {
                            let (client, server) = echo(links, client, server);
                            assert_eq!(client.is_resumed(), server.is_resumed());
                        } else {
                            let sessions = Arc::new(TlsClientSessions::new(1));
                            let client = client.clone().with_sessions(sessions);
                            assert!(!echo(links, &client, server).0.is_resumed());
                        }
                    };
                    if resumed {
                        run();
                    } else {
                        scope.spawn(run);
                    }
                }
            });
        }
    }
}

#[test]
fn a_network_that_duplicates_and_reorders_everything_is_still_usable() {
    let shuffled = |link: Link| {
        let mut held: Vec<Vec<u8>> = Vec::new();
        link.max_len(200).network(move |datagram| {
            // 兩個一組，倒過來各送兩次；落單的等重送
            held.push(datagram);
            if held.len() < 2 {
                return Vec::new();
            }
            let mut batch = std::mem::take(&mut held);
            batch.reverse();
            batch.extend(batch.clone());
            batch
        })
    };
    let (client, server) = mutual(&quick());
    let (left, right) = Link::pair();
    let (left, right) = (shuffled(left), shuffled(right));
    let mut received = thread::scope(|scope| {
        scope.spawn(|| {
            let mut client = DtlsTransport::connect(left, &client).unwrap();
            for data in [b"1", b"2", b"3", b"4"] {
                client.send(data).unwrap();
            }
        });
        // 伺服器先握完手，要一邊接收才能替用戶端重送最後一趟
        let mut server = DtlsTransport::accept(right, &server).unwrap();
        // 重複的只交付一次，順序照抵達的
        let mut received = receive(&mut server);
        let mut buffer = [0; 10];
        while let Ok(len) = server.receive(&mut buffer, SHORT) {
            received.extend_from_slice(&buffer[..len.unwrap()]);
        }
        received
    });
    received.sort_unstable();
    assert!(received == b"1234" || received == b"123", "{received:?}");
}

#[test]
fn forged_replayed_and_plaintext_records_are_dropped_without_a_trace() {
    let (mut client, mut server) = connect(&client_params(), &server_params(P256));
    let sent = client.get_ref().sent.clone();
    client.send(b"first").unwrap();
    assert_eq!(receive(&mut server), b"first");
    let genuine = sent.lock().unwrap().last().unwrap().clone();

    let deliver = |client: &mut DtlsTransport<Link>, datagram: Vec<u8>| {
        client.get_mut().sender.send(datagram).unwrap();
    };
    deliver(&mut client, genuine.clone());
    // 每個位元組都改過一次，包括標頭
    for index in 0..genuine.len() {
        let mut forged = genuine.clone();
        forged[index] ^= 1;
        deliver(&mut client, forged);
    }
    for len in 0..genuine.len() {
        deliver(&mut client, genuine[..len].to_vec());
    }
    // 明文的致命警示、close_notify、應用資料與 ClientHello
    for (content_type, content) in [
        (21, &[2, 40][..]),
        (21, &[1, 0]),
        (APPLICATION_DATA, b"spoofed"),
        (20, &[1]),
    ] {
        let mut record = vec![content_type, 0xFE, 0xFD, 0, 0, 0, 0, 0, 0, 0, 99, 0];
        record.push(content.len() as u8);
        record.extend_from_slice(content);
        deliver(&mut client, record);
    }
    let hello = sent.lock().unwrap()[0].clone();
    deliver(&mut client, hello);

    let error = server.receive(&mut [0; 100], SHORT).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    // 都不影響之後的資料
    client.send(b"second").unwrap();
    assert_eq!(receive(&mut server), b"second");
    converse(&mut client, &mut server);
}

#[test]
fn sessions_resume_over_datagrams_but_never_across_to_tls() {
    let (client, server) =
        mutual(&TlsSettings::default().with_versions(vec![ProtocolVersion::TLS_1_2, DTLS]));
    let client = client.with_sessions(Arc::new(TlsClientSessions::new(4)));
    let server = server.with_sessions(Arc::new(TlsServerSessions::new(
        9,
        Duration::from_secs(600),
    )));
    for round in 0..3 {
        let (mut datagrams, mut accepted) = connect(&client, &server);
        assert_eq!(datagrams.is_resumed(), round > 0);
        assert_eq!(accepted.is_resumed(), round > 0);
        assert_eq!(accepted.peer_certificates().len(), 1);
        converse(&mut datagrams, &mut accepted);

        let (mut stream, mut accepted) = connected(&client, &server);
        assert_eq!(stream.is_resumed(), round > 0);
        exchange(&mut stream, &mut accepted);
    }
}

// 伺服器在一個 socket 上等到通過驗證的 ClientHello，用戶端照常連線
fn verified(
    verifier: &DtlsVerifier,
    link: &mut Link,
    mut inspect: impl FnMut(&[u8], &DtlsVerification),
) -> DtlsRequest {
    let mut buffer = [0; 65535];
    loop {
        let len = link.receive(&mut buffer, LONG).unwrap().unwrap();
        let verification = verifier.verify(b"client", &buffer[..len]).unwrap();
        inspect(&buffer[..len], &verification);
        match verification {
            DtlsVerification::Verified(request) => return request,
            DtlsVerification::Reply(reply) => link.send(&reply).unwrap(),
            DtlsVerification::Ignored => panic!("ignored a ClientHello"),
        }
    }
}

#[test]
fn a_server_with_cookies_keeps_no_state_until_the_address_is_confirmed() {
    let verifier = DtlsVerifier::new(&CA.crypto).unwrap();
    let sessions = Arc::new(TlsClientSessions::new(1));
    let client = client_params().with_sessions(sessions);
    let server =
        server_params(P256).with_sessions(Arc::new(TlsServerSessions::new(9, LONG.unwrap())));
    for round in 0..2 {
        let (left, mut right) = Link::pair();
        thread::scope(|scope| {
            let client = scope.spawn(|| DtlsTransport::connect(left, &client));
            let mut replies = 0;
            let request = verified(&verifier, &mut right, |datagram, verification| {
                match verification {
                    DtlsVerification::Reply(reply) => {
                        replies += 1;
                        assert!(reply.len() < datagram.len());
                    }
                    // 換了位址、換了伺服器的金鑰或改了內容，cookie 就不算數
                    _ => {
                        let mut changed = datagram.to_vec();
                        *changed.last_mut().unwrap() ^= 1;
                        let other = DtlsVerifier::new(&CA.crypto).unwrap();
                        for refused in [
                            verifier.verify(b"other", datagram),
                            verifier.verify(b"client", &changed),
                            other.verify(b"client", datagram),
                        ] {
                            assert!(matches!(refused, Ok(DtlsVerification::Reply(_))));
                        }
                        // 編號大到握手接不下去的
                        let mut distant = datagram.to_vec();
                        distant[17..19].fill(0xFF);
                        let refused = verifier.verify(b"client", &distant);
                        assert!(matches!(refused, Ok(DtlsVerification::Ignored)));
                        for len in 0..datagram.len() {
                            assert!(matches!(
                                verifier.verify(b"client", &datagram[..len]),
                                Ok(DtlsVerification::Ignored)
                            ));
                        }
                    }
                }
            });
            assert_eq!(replies, 1);
            let mut server = DtlsTransport::accept_verified(right, &server, request).unwrap();
            let mut client = client.join().unwrap().unwrap();
            assert_eq!(client.is_resumed(), round > 0);
            converse(&mut client, &mut server);
        });
    }
}

#[test]
fn a_server_that_never_accepts_the_cookie_is_given_up_on() {
    let (left, mut right) = Link::pair();
    let replies = AtomicUsize::new(0);
    thread::scope(|scope| {
        scope.spawn(|| {
            let mut buffer = [0; 65535];
            while replies.load(Ordering::Relaxed) < 4 {
                let len = right.receive(&mut buffer, LONG).unwrap().unwrap();
                // 每次都用新的金鑰，cookie 就永遠是錯的；訊息的序號要跟著往前
                let verifier = DtlsVerifier::new(&CA.crypto).unwrap();
                let verification = verifier.verify(b"client", &buffer[..len]).unwrap();
                if let DtlsVerification::Reply(mut reply) = verification {
                    let sequence = replies.fetch_add(1, Ordering::Relaxed);
                    reply[13 + 5] = sequence as u8;
                    right.send(&reply).unwrap();
                }
            }
        });
        let client = DtlsTransport::connect(left, &client_params());
        assert_eq!(sent_alert(client), AlertDescription::UNEXPECTED_MESSAGE);
    });
}

#[test]
fn a_silent_peer_ends_the_handshake_after_the_timeout_and_a_few_resends() {
    let (left, _right) = Link::pair();
    let sent = left.sent.clone();
    let settings = quick().with_dtls_handshake_timeout(Some(RESEND * 10));
    let start = Instant::now();
    let error = DtlsTransport::connect(left, &client_params().with_settings(settings.clone()));
    assert!(
        matches!(error.err(), Some(TlsError::Io(error)) if error.kind() == io::ErrorKind::TimedOut)
    );
    assert!(start.elapsed() >= RESEND * 10);
    // 40、120、280 毫秒時重送
    let sent = sent.lock().unwrap();
    assert!((2..=4).contains(&sent.len()), "{}", sent.len());
    // 內容相同，記錄的序號不同
    assert!(sent.iter().all(|datagram| datagram[13..] == sent[0][13..]));
    assert_ne!(sent[0][..13], sent[1][..13]);

    let (_left, right) = Link::pair();
    let server = server_params(P256).with_settings(settings);
    assert!(matches!(
        DtlsTransport::accept(right, &server).err(),
        Some(TlsError::Io(_))
    ));
}

#[test]
fn the_longest_resend_timeout_still_lets_the_handshake_finish() {
    let settings = TlsSettings::default().with_dtls_resend_timeout(Duration::MAX);
    let client = client_params().with_settings(settings.clone());
    let server = server_params(P256).with_settings(settings);
    let (client, server) = handshake(Link::pair(), &client, &server);
    converse(&mut client.unwrap(), &mut server.unwrap());
}

#[test]
fn failures_reach_the_other_side_as_alerts() {
    // 沒有共同的 cipher suite
    let suites = |suite| only(DTLS).with_cipher_suites(vec![suite]);
    let (client, server) = handshake(
        Link::pair(),
        &client_params()
            .with_settings(suites(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)),
        &server_params(P256)
            .with_settings(suites(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384)),
    );
    assert_eq!(sent_alert(server), AlertDescription::HANDSHAKE_FAILURE);
    assert_eq!(received_alert(client), AlertDescription::HANDSHAKE_FAILURE);

    // 用戶端不信任伺服器的憑證
    let stranger = crate::support::Ca::new();
    let client = TlsClientParams::new(HOST, stranger.verifier());
    let (client, server) = handshake(Link::pair(), &client, &server_params(P256));
    let alert = sent_alert(client);
    assert_eq!(received_alert(server), alert);
}

#[test]
fn the_versions_in_the_settings_apply_to_the_matching_transport_only() {
    let refused = |settings: TlsSettings| {
        let (left, _right) = Link::pair();
        let error = DtlsTransport::connect(left, &client_params().with_settings(settings)).err();
        matches!(error, Some(TlsError::Io(error)) if error.kind() == io::ErrorKind::InvalidInput)
    };
    assert!(refused(only(ProtocolVersion::TLS_1_3)));
    assert!(refused(only(ProtocolVersion::DTLS_1_3)));
    assert!(refused(only(DTLS).with_groups(vec![NamedGroup::MLKEM768])));
    assert!(refused(only(DTLS).with_dtls_resend_timeout(Duration::ZERO)));

    let (client, _) = crate::support::handshake(
        &client_params().with_settings(only(DTLS)),
        &server_params(P256),
    );
    assert!(matches!(client.err(), Some(TlsError::Io(_))));
}

#[test]
fn data_that_does_not_fit_is_refused_and_can_be_received_again() {
    let (mut client, mut server) = connect(&client_params(), &server_params(P256));
    let max = client.max_send_len();
    // 標頭 13、明寫的 nonce 8、標籤 16
    assert_eq!(max, 1200 - 13 - 8 - 16);
    let error = client.send(&vec![0; max + 1]).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    client.send(&vec![7; max]).unwrap();
    let error = server.receive(&mut [0; 10], LONG).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(receive(&mut server), vec![7; max]);

    // 資料包短到放不下握手
    let (left, _right) = Link::pair();
    let error = DtlsTransport::connect(left.max_len(25), &client_params());
    assert!(matches!(error.err(), Some(TlsError::Io(_))));
}

#[test]
fn connected_udp_sockets_work_as_they_are() {
    let local = "127.0.0.1:0";
    let (left, right) = (
        UdpSocket::bind(local).unwrap(),
        UdpSocket::bind(local).unwrap(),
    );
    left.connect(right.local_addr().unwrap()).unwrap();
    right.connect(left.local_addr().unwrap()).unwrap();
    let (client, server) = mutual(&only(DTLS));
    thread::scope(|scope| {
        let server = scope.spawn(|| DtlsTransport::accept(right, &server).unwrap());
        let mut client = DtlsTransport::connect(left, &client).unwrap();
        let mut server = server.join().unwrap();
        converse(&mut client, &mut server);
        let error = client
            .receive(&mut [0; 1], Some(Duration::ZERO))
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    });
}
