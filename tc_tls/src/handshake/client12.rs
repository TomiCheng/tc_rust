use std::io::{Read, Write};

use super::certificates::{check_finished, queue_certificate_verify, select_scheme, verify_signed};
use super::client::ClientState;
use super::client13::{expect, read_protocol};
use super::handshake_layer::HandshakeLayer;
use super::messages::{
    ServerHello, ServerKeyExchange, decode_certificates, decode_schemes, encode_certificates,
};
use super::session::Session;
use crate::codec::{Reader, put_vec8};
use crate::crypto::{
    CipherSuiteInfo, EphemeralKey, Exporter, KeyBlock, KeyKind, SuiteAuthentication,
    finished_verify_data_12, master_secret,
};
use crate::protocol::{AlertDescription, ExtensionType, HandshakeType, SignatureScheme};
use crate::{ProtocolVersion, TlsError};

pub(super) fn connect12<S: Read + Write>(
    layer: &mut HandshakeLayer<S>,
    state: ClientState<'_>,
    hello: &ServerHello,
    suite: &'static CipherSuiteInfo,
) -> Result<Session, TlsError> {
    let settings = state.params.settings();
    let crypto = settings.crypto();
    let hash = suite.hash;
    let client_random = state.hello.random;
    let server_random = hello.random;
    let extended_master_secret = read_extensions(&state, hello)?;
    let protocol = read_protocol(&hello.extensions, settings)?;

    // 伺服器的憑證與金鑰交換
    let message = layer.expect_message(HandshakeType::CERTIFICATE, false)?;
    let chain = decode_certificates(message.body(), false)?;
    let certificate = chain
        .first()
        .ok_or(TlsError::decode("the server sent no certificate"))?;
    let kind = KeyKind::of(certificate.subject_public_key_info());
    if !kind.is_some_and(|kind| suits(kind, suite.authentication)) {
        return Err(TlsError::fatal(
            AlertDescription::UNSUPPORTED_CERTIFICATE,
            "the server's key does not fit the cipher suite",
        ));
    }
    state
        .params
        .verifier()
        .verify_server_certificate(&chain, state.params.server_name())?;
    layer.record_message(&message);

    let message = layer.expect_message(HandshakeType::SERVER_KEY_EXCHANGE, false)?;
    let exchange = ServerKeyExchange::decode(message.body())?;
    let content = [
        &client_random[..],
        &server_random[..],
        exchange.params.as_slice(),
    ]
    .concat();
    verify_signed(settings, certificate, &exchange.signed, false, &content)?;
    if !settings.groups().contains(&exchange.group) {
        return Err(TlsError::illegal(
            "the server chose a group that was not offered",
        ));
    }
    layer.record_message(&message);

    let mut message = layer.next_message(false)?;
    let mut requested = None;
    if message.kind() == HandshakeType::CERTIFICATE_REQUEST {
        requested = Some(read_certificate_request(message.body())?);
        layer.record_message(&message);
        message = layer.next_message(false)?;
    }
    expect(&message, HandshakeType::SERVER_HELLO_DONE)?;
    if !message.body().is_empty() {
        return Err(TlsError::decode("ServerHelloDone is not empty"));
    }
    layer.record_message(&message);

    // 用戶端的憑證與金鑰交換
    let mut signer = None;
    if let Some(accepted) = requested {
        signer = state.params.credentials().and_then(|credentials| {
            select_scheme(credentials, settings, &accepted, false)
                .map(|scheme| (credentials, scheme))
        });
        let chain = signer.map_or(&[][..], |(credentials, _)| credentials.chain());
        let body = encode_certificates(chain, false)?;
        layer.queue_message(HandshakeType::CERTIFICATE, &body)?;
    }
    let key = EphemeralKey::generate(crypto, exchange.group)?;
    let mut body = Vec::new();
    put_vec8(&mut body, key.public())?;
    layer.queue_message(HandshakeType::CLIENT_KEY_EXCHANGE, &body)?;
    let pre_master_secret = key.agree(crypto, &exchange.public)?;
    let session_hash = layer.transcript_hash(crypto, hash)?;
    let master_secret = master_secret(
        crypto,
        hash,
        &pre_master_secret,
        extended_master_secret.then_some(session_hash.as_slice()),
        &client_random,
        &server_random,
    )?;
    if let Some((credentials, scheme)) = signer {
        let content = layer.transcript().to_vec();
        queue_certificate_verify(layer, crypto, credentials, scheme, &content)?;
    }

    // 換上金鑰，互換 Finished
    let keys = KeyBlock::derive(
        crypto,
        suite,
        &master_secret,
        &client_random,
        &server_random,
    )?;
    layer.queue_change_cipher_spec()?;
    layer.records_mut().set_write_cipher(keys.client_write);
    let transcript_hash = layer.transcript_hash(crypto, hash)?;
    let verify_data =
        finished_verify_data_12(crypto, hash, &master_secret, true, &transcript_hash)?;
    layer.queue_message(HandshakeType::FINISHED, &verify_data)?;
    layer.flush()?;

    layer.expect_change_cipher_spec()?;
    layer.set_read_cipher(keys.server_write)?;
    let message = layer.expect_message(HandshakeType::FINISHED, false)?;
    let transcript_hash = layer.transcript_hash(crypto, hash)?;
    let expected = finished_verify_data_12(crypto, hash, &master_secret, false, &transcript_hash)?;
    check_finished(&message, &expected)?;
    layer.clear_transcript();

    Ok(Session {
        version: ProtocolVersion::TLS_1_2,
        suite,
        group: exchange.group,
        protocol,
        server_name: None,
        peer_certificates: chain,
        exporter: Exporter::Tls12 {
            master_secret,
            client_random,
            server_random,
            extended_master_secret,
        },
        traffic: None,
        is_client: true,
    })
}

pub(super) fn suits(kind: KeyKind, authentication: SuiteAuthentication) -> bool {
    match authentication {
        SuiteAuthentication::Any => true,
        SuiteAuthentication::Rsa => kind.is_rsa(),
        SuiteAuthentication::Ecdsa => !kind.is_rsa(),
    }
}

// 回傳是否協商了 extended master secret
fn read_extensions(state: &ClientState<'_>, hello: &ServerHello) -> Result<bool, TlsError> {
    hello.extensions.check(
        &state.offered_extensions(),
        &[
            ExtensionType::SERVER_NAME,
            ExtensionType::EC_POINT_FORMATS,
            ExtensionType::EXTENDED_MASTER_SECRET,
            ExtensionType::APPLICATION_LAYER_PROTOCOL_NEGOTIATION,
            ExtensionType::RENEGOTIATION_INFO,
        ],
    )?;
    // 不支援 RFC 5746 的伺服器可能被人接上另一條連線；用戶端看不出來，所以拒絕，
    // 和 Bouncy Castle 的預設相同
    match hello.extensions.get(ExtensionType::RENEGOTIATION_INFO) {
        Some([0]) => {}
        _ => {
            return Err(TlsError::failure(
                "the server does not support secure renegotiation",
            ));
        }
    }
    if let Some(data) = hello.extensions.get(ExtensionType::EC_POINT_FORMATS) {
        let mut reader = Reader::new(data);
        let formats = reader.vec8()?;
        reader.finish()?;
        if !formats.contains(&0) {
            return Err(TlsError::illegal(
                "the server does not take uncompressed points",
            ));
        }
    }
    match hello.extensions.get(ExtensionType::EXTENDED_MASTER_SECRET) {
        None => Ok(false),
        Some([]) => Ok(true),
        Some(_) => Err(TlsError::decode("extended_master_secret is not empty")),
    }
}

// RFC 5246 第 7.4.4 節；憑證種類與 CA 名稱只是提示，能不能用由簽章演算法決定
fn read_certificate_request(body: &[u8]) -> Result<Vec<SignatureScheme>, TlsError> {
    let mut reader = Reader::new(body);
    reader.vec8()?;
    let schemes = decode_schemes(&mut reader)?;
    reader.vec16()?;
    reader.finish()?;
    Ok(schemes)
}
