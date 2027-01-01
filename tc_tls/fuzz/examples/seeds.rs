//! 由真實的握手產生起始的語料，寫進 `corpus`。

use std::fs;
use std::io::Result;
use std::path::Path;

use tc_asn1::{Encode, EncodingOptions};
use tc_tls_fuzz::{
    CASES, DTLS_CASES, IDENTITIES, accept, connect, connect_tls, record_datagrams, record_streams,
    serve_tls, verify,
};

fn write(target: &str, name: &str, header: &[u8], content: &[u8]) -> Result<()> {
    let directory = Path::new("corpus").join(target);
    fs::create_dir_all(&directory)?;
    fs::write(directory.join(name), [header, content].concat())
}

fn main() -> Result<()> {
    let identities = &*IDENTITIES;
    for (index, case) in CASES.iter().enumerate() {
        let name = format!("case{index}");
        let index = index as u8;
        let (sent, received) = record_streams(&case());
        // 重播要真的走得完，否則變異只會停在開頭
        assert!(serve_tls(&case(), &sent), "the client's {name}");
        assert!(connect_tls(&case(), &received), "the server's {name}");
        write("tls_server", &name, &[index], &sent)?;
        // ClientHello 沒有記錄與訊息的標頭
        write("client_hello", &name, &[], &sent[9..])?;
        write("tls_client", &name, &[index], &received)?;
        // 第幾份送出的東西，做哪一種改動
        for (position, operation) in (0..12).flat_map(|i| (1..9).map(move |j| (i, j))) {
            let mut operations = vec![0; position];
            operations.extend([operation, 0, position as u8, 1, 2, 3]);
            let name = format!("{name}-{position}-{operation}");
            write("tls_session", &name, &[index, 0], &operations)?;
        }
    }
    for (index, case) in DTLS_CASES.iter().enumerate() {
        let (server, client) = record_datagrams(index, false);
        assert!(accept(&case(), &server), "datagrams to server {index}");
        assert!(connect(&case(), &client), "datagrams to client {index}");
        write(
            "dtls",
            &format!("accept{index}"),
            &[index as u8, 0],
            &server,
        )?;
        write(
            "dtls",
            &format!("connect{index}"),
            &[index as u8, 1],
            &client,
        )?;
        let (server, _) = record_datagrams(index, true);
        assert!(verify(&case(), &server), "datagrams to verifier {index}");
        write(
            "dtls",
            &format!("verify{index}"),
            &[index as u8, 2],
            &server,
        )?;
    }
    let chains = [&identities.ed25519, &identities.p256, &identities.rsa];
    for (index, credentials) in chains.into_iter().enumerate() {
        let certificate = &credentials.chain()[0];
        write(
            "certificates",
            &format!("leaf{index}"),
            &[0],
            &certificate.encode()?,
        )?;
        let spki = certificate.subject_public_key_info();
        let spki = spki.encode_to_vec(&EncodingOptions::DER)?;
        write("certificates", &format!("key{index}"), &[3], &spki)?;
    }
    write("certificates", "ca", &[0], &identities.ca.encode()?)
}
