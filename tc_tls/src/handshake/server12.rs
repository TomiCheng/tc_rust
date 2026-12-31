use std::io::{Read, Write};

use super::certificates::{check_finished, verify_signed};
use super::extensions::Extensions;
use super::handshake_layer::HandshakeLayer;
use super::messages::{
    DOWNGRADE_TO_TLS12, ServerHello, ServerKeyExchange, SignedData, decode_certificates,
    encode_certificates, encode_schemes, encode_selected_protocol,
};
use super::server::{Offer, Selection};
use super::session::Session;
use crate::codec::{Reader, put_vec16};
use crate::crypto::{
    EphemeralKey, Exporter, KeyBlock, finished_verify_data_12, master_secret, sign,
};
use crate::protocol::{ClientHelloExtension, ExtensionType, HandshakeType, NamedGroup};
use crate::{CipherSuite, ClientHello, ProtocolVersion, TlsError, TlsServerParams};

// CertificateRequest 的憑證種類：ecdsa_sign（也代表 EdDSA）與 rsa_sign
const CLIENT_CERTIFICATE_TYPES: [u8; 3] = [2, 64, 1];

pub(super) fn accept12<S: Read + Write>(
    layer: &mut HandshakeLayer<S>,
    params: &TlsServerParams,
    hello: &ClientHello,
) -> Result<Session, TlsError> {
    let settings = params.settings();
    let crypto = settings.crypto();
    let offer = Offer::new(hello);
    if !hello.legacy_compression_methods.contains(&0) {
        return Err(TlsError::illegal(
            "the client does not offer null compression",
        ));
    }
    check_renegotiation_info(hello)?;
    let formats = offer.find(|extension| match extension {
        ClientHelloExtension::EcPointFormats(formats) => Some(formats),
        _ => None,
    });
    if formats.is_some_and(|formats| !formats.contains(&0)) {
        return Err(TlsError::illegal(
            "the client does not take uncompressed points",
        ));
    }
    let server_name = offer.server_name()?;
    let group = select_group(params, offer)?;
    let Selection {
        suite,
        credentials,
        scheme,
    } = offer.select_suite(params, server_name.as_deref(), false)?;
    let hash = suite.hash;
    let protocol = offer.select_protocol(params)?;
    let extended_master_secret = offer.has(ExtensionType::EXTENDED_MASTER_SECRET);

    // ServerHello
    let client_random = hello.random;
    let mut server_random = crypto.random()?;
    if settings.allows(ProtocolVersion::TLS_1_3) {
        server_random[24..].copy_from_slice(&DOWNGRADE_TO_TLS12);
    }
    let mut extensions = Extensions::default();
    extensions.push(ExtensionType::RENEGOTIATION_INFO, vec![0]);
    if extended_master_secret {
        extensions.push(ExtensionType::EXTENDED_MASTER_SECRET, Vec::new());
    }
    if formats.is_some() {
        extensions.push(ExtensionType::EC_POINT_FORMATS, vec![1, 0]);
    }
    if server_name.is_some() {
        extensions.push(ExtensionType::SERVER_NAME, Vec::new());
    }
    if let Some(protocol) = &protocol {
        extensions.push(
            ExtensionType::APPLICATION_LAYER_PROTOCOL_NEGOTIATION,
            encode_selected_protocol(protocol)?,
        );
    }
    let answer = ServerHello {
        legacy_version: ProtocolVersion::TLS_1_2,
        random: server_random,
        // 不提供 session 恢復
        session_id: Vec::new(),
        cipher_suite: suite.suite,
        extensions,
    };
    layer.queue_message(HandshakeType::SERVER_HELLO, &answer.encode()?)?;
    let body = encode_certificates(credentials.chain(), false)?;
    layer.queue_message(HandshakeType::CERTIFICATE, &body)?;

    // 簽過的 ECDHE 參數
    let key = EphemeralKey::generate(crypto, group)?;
    let mut body = ServerKeyExchange::encode_params(group, key.public())?;
    let content = [&client_random[..], &server_random[..], &body].concat();
    let signature = sign(crypto, scheme, credentials.private_key(), &content)?;
    SignedData { scheme, signature }.encode(&mut body)?;
    layer.queue_message(HandshakeType::SERVER_KEY_EXCHANGE, &body)?;
    if params.client_verifier().is_some() {
        let mut body = CLIENT_CERTIFICATE_TYPES.to_vec();
        body.extend(encode_schemes(settings.signature_schemes())?);
        put_vec16(&mut body, &[])?;
        layer.queue_message(HandshakeType::CERTIFICATE_REQUEST, &body)?;
    }
    layer.queue_message(HandshakeType::SERVER_HELLO_DONE, &[])?;
    layer.flush()?;

    // 用戶端的憑證與金鑰交換
    let mut peer_certificates = Vec::new();
    if let Some(verifier) = params.client_verifier() {
        let message = layer.expect_message(HandshakeType::CERTIFICATE, false)?;
        peer_certificates = decode_certificates(message.body(), false)?;
        if !peer_certificates.is_empty() {
            verifier.verify_client_certificate(&peer_certificates)?;
        } else if params.is_client_certificate_required() {
            return Err(TlsError::failure("the client sent no certificate"));
        }
        layer.record_message(&message);
    }
    let message = layer.expect_message(HandshakeType::CLIENT_KEY_EXCHANGE, false)?;
    let mut reader = Reader::new(message.body());
    let peer = reader.vec8()?;
    reader.finish()?;
    let pre_master_secret = key.agree(crypto, peer)?;
    layer.record_message(&message);
    let session_hash = layer.transcript_hash(crypto, hash)?;
    let master_secret = master_secret(
        crypto,
        hash,
        &pre_master_secret,
        extended_master_secret.then_some(session_hash.as_slice()),
        &client_random,
        &server_random,
    )?;
    if let Some(certificate) = peer_certificates.first() {
        let message = layer.expect_message(HandshakeType::CERTIFICATE_VERIFY, false)?;
        let signed = SignedData::decode(message.body())?;
        verify_signed(settings, certificate, &signed, false, layer.transcript())?;
        layer.record_message(&message);
    }

    // 換上金鑰，互換 Finished
    let keys = KeyBlock::derive(
        crypto,
        suite,
        &master_secret,
        &client_random,
        &server_random,
    )?;
    layer.expect_change_cipher_spec()?;
    layer.set_read_cipher(keys.client_write)?;
    let message = layer.expect_message(HandshakeType::FINISHED, false)?;
    let transcript_hash = layer.transcript_hash(crypto, hash)?;
    let expected = finished_verify_data_12(crypto, hash, &master_secret, true, &transcript_hash)?;
    check_finished(&message, &expected)?;
    layer.record_message(&message);

    layer.queue_change_cipher_spec()?;
    layer.records_mut().set_write_cipher(keys.server_write);
    let transcript_hash = layer.transcript_hash(crypto, hash)?;
    let verify_data =
        finished_verify_data_12(crypto, hash, &master_secret, false, &transcript_hash)?;
    layer.queue_message(HandshakeType::FINISHED, &verify_data)?;
    layer.flush()?;
    layer.clear_transcript();

    Ok(Session {
        version: ProtocolVersion::TLS_1_2,
        suite,
        group,
        protocol,
        server_name,
        peer_certificates,
        exporter: Exporter::Tls12 {
            master_secret,
            client_random,
            server_random,
            extended_master_secret,
        },
        traffic: None,
        is_client: false,
    })
}

// 用戶端以擴充或 SCSV 表示支援 RFC 5746；兩者皆無就拒絕，和 Bouncy Castle 的預設相同
fn check_renegotiation_info(hello: &ClientHello) -> Result<(), TlsError> {
    let info = Offer::new(hello).find(|extension| match extension {
        ClientHelloExtension::RenegotiationInfo(data) => Some(data),
        _ => None,
    });
    let scsv = CipherSuite::TLS_EMPTY_RENEGOTIATION_INFO_SCSV;
    match info {
        Some(data) if data.is_empty() => Ok(()),
        None if hello.cipher_suites.contains(&scsv) => Ok(()),
        _ => Err(TlsError::failure(
            "the client does not support secure renegotiation",
        )),
    }
}

// 沒有 supported_groups 時可以任選（RFC 8422 第 4 節），選實務上都支援的 P-256
fn select_group(params: &TlsServerParams, offer: Offer<'_>) -> Result<NamedGroup, TlsError> {
    let offered = offer.groups().unwrap_or(&[NamedGroup::SECP256R1]);
    params
        .settings()
        .groups()
        .iter()
        .copied()
        .find(|group| offered.contains(group))
        .ok_or(TlsError::failure("no common key exchange group"))
}
