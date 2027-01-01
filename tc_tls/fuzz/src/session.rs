use std::io::{Read, Write};

use tc_tls::{TlsBuffer, TlsError, TlsHandshake, TlsStream};

use crate::{Case, Random, reset_random};

type Stream = TlsStream<TlsBuffer>;
type Attempt = Result<Stream, TlsError>;

// 依序對送出的內容做的改動，由模糊測試的輸入決定
pub struct Operations<'a>(&'a [u8]);

impl<'a> Operations<'a> {
    pub fn new(input: &'a [u8]) -> Self {
        Self(input)
    }

    pub fn remaining(&self) -> usize {
        self.0.len()
    }

    fn take(&mut self, len: usize) -> &'a [u8] {
        let (head, tail) = self.0.split_at(len.min(self.0.len()));
        self.0 = tail;
        head
    }

    fn byte(&mut self) -> u8 {
        self.take(1).first().copied().unwrap_or(0)
    }

    fn number(&mut self) -> usize {
        usize::from(self.byte()) << 8 | usize::from(self.byte())
    }

    // 改動一項；輸入用完之後什麼都不改
    pub fn apply(&mut self, code: &mut u8, content: &mut Vec<u8>) {
        let operation = self.byte();
        let position = |this: &mut Self, len: usize| this.number() % (len + 1);
        match operation {
            1 => {
                let at = position(self, content.len());
                let bytes = self.byte().into();
                for (target, source) in content[at..].iter_mut().zip(self.take(bytes)) {
                    *target = *source;
                }
            }
            2 => {
                let at = position(self, content.len());
                let bytes = self.byte().into();
                content.splice(at..at, self.take(bytes).iter().copied());
            }
            3 => {
                let at = position(self, content.len());
                let end = (at + usize::from(self.byte())).min(content.len());
                content.drain(at..end);
            }
            4 => content.truncate(self.number()),
            5 => {
                let len = self.number();
                *content = self.take(len).to_vec();
            }
            6 => *code = self.byte(),
            7 => {
                let times = self.byte() % 8;
                let whole = content.clone();
                (0..times).for_each(|_| content.extend_from_slice(&whole));
            }
            8 => {
                let at = position(self, content.len().saturating_sub(1));
                if let Some(byte) = content.get_mut(at) {
                    *byte ^= 1 << (self.byte() % 8);
                }
            }
            _ => {}
        }
    }
}

fn step(handshake: &mut TlsHandshake, result: &mut Option<Attempt>) {
    if result.is_none() {
        *result = handshake.advance().transpose();
    }
}

// 搬到兩邊都沒有東西要送為止；沒有結果的一方當作傳輸斷了。回傳兩邊，並交出線上的位元組
fn handshake(
    case: &Case,
    seeds: [u64; 2],
    mut wire: impl FnMut(bool, &mut Vec<u8>),
) -> (Attempt, Attempt) {
    let mut client = TlsHandshake::connect_with_early_data(&case.client, case.early_data);
    let mut server = TlsHandshake::accept(&case.server);
    let [mut left_random, mut right_random] = seeds.map(Random::new);
    let (mut left, mut right) = (None, None);
    left_random.scope(|| step(&mut client, &mut left));
    loop {
        let mut moved = false;
        let mut bytes = client.buffer().take_output();
        if !bytes.is_empty() {
            moved = true;
            wire(true, &mut bytes);
            server.buffer().push_input(&bytes);
            right_random.scope(|| step(&mut server, &mut right));
        }
        let mut bytes = server.buffer().take_output();
        if !bytes.is_empty() {
            moved = true;
            wire(false, &mut bytes);
            client.buffer().push_input(&bytes);
            left_random.scope(|| step(&mut client, &mut left));
        }
        if !moved {
            break;
        }
    }
    for (handshake, result) in [(&mut client, &mut left), (&mut server, &mut right)] {
        handshake.buffer().close_input();
        step(handshake, result);
    }
    (left.unwrap(), right.unwrap())
}

const SEEDS: [u64; 2] = [Random::CLIENT, Random::SERVER];

// 讓兩邊的快取裡有一個 session
pub fn prepare(case: &Case) {
    let (client, server) = handshake(case, [11, 12], |_, _| {});
    transfer(&mut server.unwrap(), &mut client.unwrap());
}

// 一邊的線上位元組，含握手後的一些往來：(用戶端送的, 伺服器送的)
pub fn record_streams(case: &Case) -> (Vec<u8>, Vec<u8>) {
    let (mut sent, mut received) = (Vec::new(), Vec::new());
    let (client, server) = handshake(case, SEEDS, |from_client, bytes| {
        let target = if from_client {
            &mut sent
        } else {
            &mut received
        };
        target.extend_from_slice(bytes);
    });
    let (mut client, mut server) = (client.unwrap(), server.unwrap());
    client.write_all(b"ping").unwrap();
    server.write_all(b"pong").unwrap();
    client.close().unwrap();
    server.close().unwrap();
    sent.extend(client.get_mut().take_output());
    received.extend(server.get_mut().take_output());
    (sent, received)
}

// 讀到沒有東西或失敗為止
fn drain(stream: &mut Stream) -> Vec<u8> {
    let mut data = Vec::new();
    let mut buffer = [0; 4096];
    while let Ok(len @ 1..) = stream.read(&mut buffer) {
        data.extend_from_slice(&buffer[..len]);
    }
    data
}

pub fn transfer(from: &mut Stream, to: &mut Stream) -> Vec<u8> {
    let bytes = from.get_mut().take_output();
    to.get_mut().push_input(&bytes);
    drain(to)
}

// 握手之後兩邊輪流做事，直到其中一邊放棄
fn exchange(client: &mut Stream, server: &mut Stream) {
    let _ = server.request_client_certificate();
    for round in 0..3 {
        let _ = server.write_all(b"from the server");
        let _ = client.write_all(b"from the client");
        if round == 1 {
            let _ = client.update_keys();
            let _ = server.update_keys();
        }
        transfer(server, client);
        transfer(client, server);
    }
    let _ = client.close();
    transfer(client, server);
    let _ = server.close();
    transfer(server, client);
}

// 一次完整的連線：送出之前的內容與線上的位元組都可能被改
pub fn run(case: &Case, wire: &[u8]) {
    let mut wire = Operations::new(wire);
    let (client, server) = handshake(case, SEEDS, |_, bytes| wire.apply(&mut 0, bytes));
    let (Ok(mut client), Ok(mut server)) = (client, server) else {
        return;
    };
    // 兩邊都完成握手，看法就一定相同
    let export = |stream: &Stream| {
        let secret = stream.export_keying_material("fuzz", None, 32);
        secret.ok().map(|secret| secret.to_vec())
    };
    assert_eq!(export(&client), export(&server));
    assert_eq!(client.protocol_version(), server.protocol_version());
    assert_eq!(client.cipher_suite(), server.cipher_suite());
    assert_eq!(client.application_protocol(), server.application_protocol());
    assert_eq!(client.is_resumed(), server.is_resumed());
    reset_random(3);
    exchange(&mut client, &mut server);
}

fn replay(mut handshake: TlsHandshake, seed: u64, wire: &[u8]) -> bool {
    handshake.buffer().push_input(wire);
    handshake.buffer().close_input();
    Random::new(seed).scope(|| match handshake.advance() {
        Ok(Some(mut stream)) => {
            drain(&mut stream);
            true
        }
        _ => false,
    })
}

// 伺服器收到這些位元組；回傳握手有沒有完成
pub fn serve_tls(case: &Case, wire: &[u8]) -> bool {
    replay(TlsHandshake::accept(&case.server), Random::SERVER, wire)
}

// 用戶端收到這些位元組；回傳握手有沒有完成
pub fn connect_tls(case: &Case, wire: &[u8]) -> bool {
    let handshake = TlsHandshake::connect_with_early_data(&case.client, case.early_data);
    replay(handshake, Random::CLIENT, wire)
}
