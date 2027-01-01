// 對方能讓這邊做多少事、等多久，都要有上限

use std::io::{ErrorKind, Read, Write};

use tc_asn1_x509::ext::KeyPurposeId;
use tc_tls::protocol::AlertDescription;
use tc_tls::{
    ProtocolVersion, TlsCredentials, TlsError, TlsHandshake, TlsServerParams, TlsSettings,
};

use crate::support::{
    Ca, HOST, Key, client_params, connected, handshake, only, sent_alert, server_params,
};

type A = AlertDescription;
const P256: Key = Key::Ec("secp256r1");

// 一則 ClientHello 的記錄，超過一筆就分段
fn records(body: &[u8]) -> Vec<u8> {
    let mut message = vec![1];
    message.extend(&(body.len() as u32).to_be_bytes()[1..]);
    message.extend(body);
    message
        .chunks(1 << 14)
        .flat_map(|chunk| {
            let mut record = vec![22, 3, 1];
            record.extend((chunk.len() as u16).to_be_bytes());
            record.extend(chunk);
            record
        })
        .collect()
}

fn hello(extensions: &[u8]) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend([7; 32]);
    body.extend([0, 0, 2, 0x13, 1, 1, 0]);
    body.extend((extensions.len() as u16).to_be_bytes());
    body.extend(extensions);
    body
}

fn extension(out: &mut Vec<u8>, kind: u16, data: &[u8]) {
    out.extend(kind.to_be_bytes());
    out.extend((data.len() as u16).to_be_bytes());
    out.extend(data);
}

fn list(data: &[u8]) -> Vec<u8> {
    let mut out = (data.len() as u16).to_be_bytes().to_vec();
    out.extend(data);
    out
}

fn refusal(extensions: &[u8]) -> TlsError {
    let mut handshake = TlsHandshake::accept(&server_params(P256));
    handshake.buffer().push_input(&records(&hello(extensions)));
    handshake.advance().err().unwrap()
}

#[test]
fn duplicates_are_found_in_a_client_hello_full_of_extensions() {
    let mut extensions = Vec::new();
    for kind in 0x4000..0x4000 + 16_000 {
        extension(&mut extensions, kind, &[]);
    }
    let refused = refusal(&extensions);
    assert_eq!(sent_alert(Err::<(), _>(refused)), A::HANDSHAKE_FAILURE);
    extension(&mut extensions, 0x4000, &[]);
    let refused = refusal(&extensions);
    assert_eq!(sent_alert(Err::<(), _>(refused)), A::ILLEGAL_PARAMETER);
}

#[test]
fn inconsistent_key_shares_are_found_among_thousands() {
    let share = |group: u16| {
        let mut entry = group.to_be_bytes().to_vec();
        entry.extend([0, 1, 9]);
        entry
    };
    let groups = 0x4000..0x4000 + 6_000;
    let list_of_groups: Vec<u8> = groups.clone().flat_map(u16::to_be_bytes).collect();
    let refused = |last: &[u8]| {
        let mut extensions = Vec::new();
        extension(&mut extensions, 43, &[2, 3, 4]);
        extension(&mut extensions, 10, &list(&list_of_groups));
        extension(&mut extensions, 13, &list(&[4, 3]));
        let mut shares: Vec<u8> = groups.clone().flat_map(share).collect();
        shares.extend(last);
        extension(&mut extensions, 51, &list(&shares));
        sent_alert(Err::<(), _>(refusal(&extensions)))
    };
    // 都沒有問題，只是一個也不認得
    assert_eq!(refused(&[]), A::HANDSHAKE_FAILURE);
    assert_eq!(refused(&share(0x4000)), A::ILLEGAL_PARAMETER);
    assert_eq!(refused(&share(0x3FFF)), A::ILLEGAL_PARAMETER);
}

// 每一張都自稱是信任的那個 CA，所以哪一張都可能是上一張的簽發者
fn impostors(count: usize) -> TlsServerParams {
    let (leaf, key) = Ca::new().issue_with_key(HOST, KeyPurposeId::SERVER_AUTH.into());
    let impostors = (1..count).map(|_| Ca::new().certificate);
    let chain = std::iter::once(leaf).chain(impostors).collect();
    TlsServerParams::new(vec![TlsCredentials::new(chain, key)])
}

#[test]
fn a_chain_of_certificates_that_all_claim_the_same_name_is_given_up_on_early() {
    // 試遍所有的排列要幾十萬次驗章
    let (client, _) = handshake(&client_params(), &impostors(10));
    let Err(TlsError::FatalAlert {
        description: A::CERTIFICATE_UNKNOWN,
        source: Some(source),
        ..
    }) = client
    else {
        panic!("the chain was accepted");
    };
    assert!(source.to_string().contains("node limit"), "{source}");
}

#[test]
fn a_certificate_chain_longer_than_the_limit_is_refused_unread() {
    for version in [ProtocolVersion::TLS_1_3, ProtocolVersion::TLS_1_2] {
        let client = client_params().with_settings(only(version));
        let (client, _) = handshake(&client, &impostors(11));
        assert_eq!(sent_alert(client), A::BAD_CERTIFICATE);
    }
    let limit = |length| TlsSettings::default().with_max_certificate_chain_length(length);
    let server = server_params(P256);
    let (client, _) = handshake(&client_params().with_settings(limit(0)), &server);
    assert_eq!(sent_alert(client), A::BAD_CERTIFICATE);
    connected(&client_params().with_settings(limit(1)), &server);
}

#[test]
fn records_without_content_are_only_tolerated_for_a_while() {
    // user_canceled 是警告，可以忽略
    const ALERT: [u8; 7] = [21, 3, 3, 0, 2, 1, 90];
    let mut client = TlsHandshake::connect(&client_params());
    assert!(client.advance().unwrap().is_none());
    let hello = client.buffer().take_output();
    for (count, tolerated) in [(32, true), (33, false)] {
        let mut server = TlsHandshake::accept(&server_params(P256));
        server.buffer().push_input(&ALERT.repeat(count));
        server.buffer().push_input(&hello);
        let result = server.advance();
        if tolerated {
            assert!(result.unwrap().is_none());
        } else {
            assert_eq!(sent_alert(result), A::UNEXPECTED_MESSAGE);
        }
    }
}

#[test]
fn messages_after_the_handshake_are_only_tolerated_for_a_while_without_data() {
    let (mut client, mut server) = connected(&client_params(), &server_params(P256));
    let mut buffer = [0; 4];
    for _ in 0..2 {
        for _ in 0..64 {
            client.update_keys().unwrap();
        }
        client.write_all(b"data").unwrap();
        server.read_exact(&mut buffer).unwrap();
    }
    for _ in 0..65 {
        client.update_keys().unwrap();
    }
    let error = server.read(&mut buffer).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidData);
}

// 明文的握手記錄併在一起，再切成每筆 len 個位元組
fn recut(flight: &[u8], len: usize) -> Vec<u8> {
    let mut rest = flight;
    let mut messages = Vec::new();
    while let [kind, _, _, a, b, tail @ ..] = rest {
        assert_eq!(*kind, 22);
        let (body, tail) = tail.split_at(u16::from_be_bytes([*a, *b]).into());
        messages.extend_from_slice(body);
        rest = tail;
    }
    let chunks = messages.chunks(len).flat_map(|chunk| {
        let mut record = vec![22, 3, 3];
        record.extend((chunk.len() as u16).to_be_bytes());
        record.extend(chunk);
        record
    });
    chunks.collect()
}

#[test]
fn messages_may_share_a_record_or_straddle_several() {
    let settings = only(ProtocolVersion::TLS_1_2);
    for len in [1, 50, 1 << 14] {
        let mut client = TlsHandshake::connect(&client_params().with_settings(settings.clone()));
        let mut server = TlsHandshake::accept(&server_params(P256));
        assert!(client.advance().unwrap().is_none());
        server.buffer().push_input(&client.buffer().take_output());
        assert!(server.advance().unwrap().is_none());
        let flight = recut(&server.buffer().take_output(), len);
        client.buffer().push_input(&flight);
        assert!(client.advance().unwrap().is_none());
        server.buffer().push_input(&client.buffer().take_output());
        assert!(server.advance().unwrap().is_some());
        client.buffer().push_input(&server.buffer().take_output());
        assert!(client.advance().unwrap().is_some());
    }
}
