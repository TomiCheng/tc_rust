use std::io;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread;
use std::time::Duration;

use tc_tls::{DatagramTransport, DtlsTransport, DtlsVerification, DtlsVerifier, TlsError};

use crate::{Case, DTLS_CASES, IDENTITIES, reset_random};

// 依序交出輸入裡的資料包，每個前面有 16 位元的長度；長度是零代表這次等到逾時，用完之後是錯誤
pub struct Datagrams<'a>(&'a [u8]);

impl<'a> Datagrams<'a> {
    pub fn new(input: &'a [u8]) -> Self {
        Self(input)
    }

    fn next(&mut self) -> Option<&'a [u8]> {
        let (len, rest) = self.0.split_first_chunk()?;
        let len = usize::from(u16::from_be_bytes(*len)).min(rest.len());
        let (datagram, rest) = rest.split_at(len);
        self.0 = rest;
        Some(datagram)
    }
}

impl DatagramTransport for Datagrams<'_> {
    fn receive(&mut self, buffer: &mut [u8], _: Option<Duration>) -> io::Result<Option<usize>> {
        let datagram = self.next().ok_or(io::ErrorKind::UnexpectedEof)?;
        buffer[..datagram.len()].copy_from_slice(datagram);
        Ok(Some(datagram.len()).filter(|&len| len != 0))
    }

    fn send(&mut self, _: &[u8]) -> io::Result<()> {
        Ok(())
    }
}

fn drain(result: Result<DtlsTransport<Datagrams<'_>>, TlsError>) -> bool {
    let Ok(mut transport) = result else {
        return false;
    };
    let mut buffer = [0; 1 << 14];
    // 失敗的連線不會再取用輸入，所以次數要有上限
    for _ in 0..1000 {
        match transport.receive(&mut buffer, Some(Duration::ZERO)) {
            Ok(None) => break,
            Err(_) if transport.get_ref().0.is_empty() => break,
            _ => {
                let _ = transport.send(b"data");
            }
        }
    }
    let _ = transport.close();
    true
}

// 以下三個各讓一端收到這些資料包；回傳握手有沒有完成

pub fn accept(case: &Case, input: &[u8]) -> bool {
    reset_random(4);
    drain(DtlsTransport::accept(Datagrams::new(input), &case.server))
}

pub fn connect(case: &Case, input: &[u8]) -> bool {
    reset_random(5);
    drain(DtlsTransport::connect(Datagrams::new(input), &case.client))
}

pub fn verify(case: &Case, input: &[u8]) -> bool {
    reset_random(6);
    let verifier = DtlsVerifier::new(&IDENTITIES.crypto).unwrap();
    let mut datagrams = Datagrams::new(input);
    while let Some(datagram) = datagrams.next() {
        if let Ok(DtlsVerification::Verified(request)) = verifier.verify(b"client", datagram) {
            return drain(DtlsTransport::accept_verified(
                datagrams,
                &case.server,
                request,
            ));
        }
    }
    false
}

struct Recorder {
    sender: Sender<Vec<u8>>,
    receiver: Receiver<Vec<u8>>,
    received: Vec<u8>,
}

impl DatagramTransport for &mut Recorder {
    fn receive(&mut self, buffer: &mut [u8], _: Option<Duration>) -> io::Result<Option<usize>> {
        let datagram = self
            .receiver
            .recv()
            .map_err(|_| io::ErrorKind::UnexpectedEof)?;
        buffer[..datagram.len()].copy_from_slice(&datagram);
        put(&mut self.received, &datagram);
        Ok(Some(datagram.len()))
    }

    fn send(&mut self, datagram: &[u8]) -> io::Result<()> {
        let _ = self.sender.send(datagram.to_vec());
        Ok(())
    }
}

fn put(out: &mut Vec<u8>, datagram: &[u8]) {
    out.extend((datagram.len() as u16).to_be_bytes());
    out.extend_from_slice(datagram);
}

// 一次真實的握手裡，兩邊各自收到的資料包：(伺服器收的, 用戶端收的)
pub fn record_datagrams(index: usize, verified: bool) -> (Vec<u8>, Vec<u8>) {
    let (left, right) = (channel(), channel());
    let recorder = |sender, receiver| Recorder {
        sender,
        receiver,
        received: Vec::new(),
    };
    let mut client = recorder(left.0, right.1);
    let mut server = recorder(right.0, left.1);
    let case = DTLS_CASES[index]();
    thread::scope(|scope| {
        let handle = scope.spawn(|| {
            reset_random(5);
            let mut transport = DtlsTransport::connect(&mut client, &case.client).unwrap();
            transport.send(b"ping").unwrap();
            let mut buffer = [0; 64];
            transport.receive(&mut buffer, None).unwrap();
            transport.close().unwrap();
        });
        let transport = if verified {
            reset_random(6);
            let verifier = DtlsVerifier::new(&IDENTITIES.crypto).unwrap();
            loop {
                let datagram = server.receiver.recv().unwrap();
                put(&mut server.received, &datagram);
                match verifier.verify(b"client", &datagram).unwrap() {
                    DtlsVerification::Verified(request) => {
                        break DtlsTransport::accept_verified(&mut server, &case.server, request);
                    }
                    DtlsVerification::Reply(reply) => server.sender.send(reply).unwrap(),
                    DtlsVerification::Ignored => panic!("the verifier ignored a ClientHello"),
                }
            }
        } else {
            reset_random(4);
            DtlsTransport::accept(&mut server, &case.server)
        };
        let mut transport = transport.unwrap();
        let mut buffer = [0; 64];
        transport.receive(&mut buffer, None).unwrap();
        transport.send(b"pong").unwrap();
        transport.close().unwrap();
        let _ = transport.receive(&mut buffer, None);
        drop(transport);
        handle.join().unwrap();
    });
    (server.received, client.received)
}
