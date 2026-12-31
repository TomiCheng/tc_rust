use std::io::{Read, Write};

use tc_x509::cert::X509Certificate;

use super::certificates::{check_finished, queue_authentication_13, verify_signed};
use super::extensions::Extensions;
use super::handshake_layer::HandshakeLayer;
use super::messages::{
    HELLO_RETRY_REQUEST_RANDOM, ServerHello, SignedData, decode_certificates, encode_schemes,
    encode_selected_protocol,
};
use super::server::{Offer, Selection, read_client_hello};
use super::session::{Session, TrafficSecrets};
use crate::codec::{put_vec8, put_vec16};
use crate::crypto::{
    EphemeralKey, Exporter, KeySchedule, SignedBy, TlsHash, certificate_verify_content,
    finished_verify_data, traffic_cipher,
};
use crate::protocol::{
    AlertDescription, ClientHelloExtension, ExtensionType, HandshakeType, KeyShareEntry, NamedGroup,
};
use crate::{CipherSuite, ClientHello, ProtocolVersion, TlsError, TlsServerParams};

const MISSING_EXTENSION: TlsError = TlsError::fatal(
    AlertDescription::MISSING_EXTENSION,
    "the ClientHello lacks a mandatory extension",
);

pub(super) fn accept13<S: Read + Write>(
    layer: &mut HandshakeLayer<S>,
    params: &TlsServerParams,
    mut hello: ClientHello,
) -> Result<Session, TlsError> {
    let settings = params.settings();
    let crypto = settings.crypto();
    layer.records_mut().set_ignore_change_cipher_spec(true);
    if hello.legacy_compression_methods != [0] {
        return Err(TlsError::illegal("the client offered compression"));
    }

    let offer = Offer::new(&hello);
    if offer.schemes().is_none() {
        return Err(MISSING_EXTENSION);
    }
    let server_name = offer.server_name()?;
    let Selection {
        suite,
        credentials,
        scheme,
    } = offer.select_suite(params, server_name.as_deref(), true)?;
    let hash = suite.hash;
    let compatible = !hello.legacy_session_id.is_empty();

    // 選群組；沒有合用的公鑰就以 HelloRetryRequest 要一把
    let share = match select_share(params, offer)? {
        Share::Entry(entry) => entry,
        Share::Retry(group) => {
            layer.replace_with_message_hash(crypto, hash)?;
            let retry = server_hello(
                &hello,
                HELLO_RETRY_REQUEST_RANDOM,
                suite.suite,
                group.to_be_bytes().to_vec(),
            );
            layer.queue_message(HandshakeType::SERVER_HELLO, &retry.encode()?)?;
            if compatible {
                layer.queue_change_cipher_spec()?;
            }
            layer.flush()?;

            let message = layer.expect_message(HandshakeType::CLIENT_HELLO, true)?;
            let second = read_client_hello(message.body())?;
            if stable_part(&second) != stable_part(&hello) {
                return Err(TlsError::illegal(
                    "the client changed its ClientHello after HelloRetryRequest",
                ));
            }
            hello = second;
            layer.record_message(&message);
            match select_share(params, Offer::new(&hello))? {
                Share::Entry(entry) if entry.group == group => entry,
                _ => {
                    return Err(TlsError::illegal(
                        "the client did not send the requested key share",
                    ));
                }
            }
        }
    };
    let retried = layer.transcript()[0] == HandshakeType::MESSAGE_HASH.as_u8();
    let protocol = Offer::new(&hello).select_protocol(params)?;

    // ServerHello 與握手金鑰
    let key = EphemeralKey::generate(crypto, share.group)?;
    let mut data = share.group.to_be_bytes().to_vec();
    put_vec16(&mut data, key.public())?;
    let shared_secret = key.agree(crypto, &share.key_exchange)?;
    let answer = server_hello(&hello, crypto.random()?, suite.suite, data);
    layer.queue_message(HandshakeType::SERVER_HELLO, &answer.encode()?)?;
    if compatible && !retried {
        layer.queue_change_cipher_spec()?;
    }
    let schedule = KeySchedule::early(crypto, hash)?.into_handshake(&shared_secret)?;
    let transcript_hash = layer.transcript_hash(crypto, hash)?;
    let client_secret = schedule.derive(b"c hs traffic", &transcript_hash)?;
    let server_secret = schedule.derive(b"s hs traffic", &transcript_hash)?;
    layer.set_read_cipher(traffic_cipher(crypto, suite, &client_secret)?)?;
    layer
        .records_mut()
        .set_write_cipher(traffic_cipher(crypto, suite, &server_secret)?);

    // 伺服器的其餘訊息
    let mut extensions = Extensions::default();
    if server_name.is_some() {
        extensions.push(ExtensionType::SERVER_NAME, Vec::new());
    }
    if let Some(protocol) = &protocol {
        extensions.push(
            ExtensionType::APPLICATION_LAYER_PROTOCOL_NEGOTIATION,
            encode_selected_protocol(protocol)?,
        );
    }
    let mut body = Vec::new();
    extensions.encode(&mut body)?;
    layer.queue_message(HandshakeType::ENCRYPTED_EXTENSIONS, &body)?;
    if params.client_verifier().is_some() {
        let mut extensions = Extensions::default();
        extensions.push(
            ExtensionType::SIGNATURE_ALGORITHMS,
            encode_schemes(settings.signature_schemes())?,
        );
        let mut body = Vec::new();
        put_vec8(&mut body, &[])?;
        extensions.encode(&mut body)?;
        layer.queue_message(HandshakeType::CERTIFICATE_REQUEST, &body)?;
    }
    queue_authentication_13(layer, crypto, hash, SignedBy::Server, credentials, scheme)?;
    let transcript_hash = layer.transcript_hash(crypto, hash)?;
    let verify_data = finished_verify_data(crypto, hash, &server_secret, &transcript_hash)?;
    layer.queue_message(HandshakeType::FINISHED, &verify_data)?;
    layer.flush()?;

    // 應用資料的金鑰只涵蓋到伺服器的 Finished
    let schedule = schedule.into_master()?;
    let transcript_hash = layer.transcript_hash(crypto, hash)?;
    let read = schedule.derive(b"c ap traffic", &transcript_hash)?;
    let write = schedule.derive(b"s ap traffic", &transcript_hash)?;
    let exporter = schedule.derive(b"exp master", &transcript_hash)?;
    layer
        .records_mut()
        .set_write_cipher(traffic_cipher(crypto, suite, &write)?);

    // 用戶端的訊息
    let peer_certificates = read_client_authentication(layer, params, hash)?;
    let message = layer.expect_message(HandshakeType::FINISHED, true)?;
    let transcript_hash = layer.transcript_hash(crypto, hash)?;
    let expected = finished_verify_data(crypto, hash, &client_secret, &transcript_hash)?;
    check_finished(&message, &expected)?;
    layer.set_read_cipher(traffic_cipher(crypto, suite, &read)?)?;
    layer.records_mut().set_ignore_change_cipher_spec(false);
    layer.clear_transcript();

    Ok(Session {
        version: ProtocolVersion::TLS_1_3,
        suite,
        group: share.group,
        protocol,
        server_name,
        peer_certificates,
        exporter: Exporter::Tls13(exporter),
        traffic: Some(TrafficSecrets { read, write }),
        is_client: false,
    })
}

fn server_hello(
    hello: &ClientHello,
    random: [u8; 32],
    cipher_suite: CipherSuite,
    key_share: Vec<u8>,
) -> ServerHello {
    let mut extensions = Extensions::default();
    extensions.push(
        ExtensionType::SUPPORTED_VERSIONS,
        ProtocolVersion::TLS_1_3.to_be_bytes().to_vec(),
    );
    extensions.push(ExtensionType::KEY_SHARE, key_share);
    ServerHello {
        legacy_version: ProtocolVersion::TLS_1_2,
        random,
        session_id: hello.legacy_session_id.clone(),
        cipher_suite,
        extensions,
    }
}

enum Share {
    Entry(KeyShareEntry),
    Retry(NamedGroup),
}

// 已經有公鑰的群組優先，省一次往返；都沒有才要求共同群組裡伺服器最偏好的
fn select_share(params: &TlsServerParams, offer: Offer<'_>) -> Result<Share, TlsError> {
    let groups = offer.groups().ok_or(MISSING_EXTENSION)?;
    let entries = offer
        .find(|extension| match extension {
            ClientHelloExtension::KeyShare(entries) => Some(entries.as_slice()),
            _ => None,
        })
        .ok_or(MISSING_EXTENSION)?;
    // 每個公鑰都要對應提過的群組，而且不重複（RFC 8446 第 4.2.8 節）
    for (index, entry) in entries.iter().enumerate() {
        if !groups.contains(&entry.group)
            || entries[..index]
                .iter()
                .any(|other| other.group == entry.group)
        {
            return Err(TlsError::illegal("inconsistent key shares"));
        }
    }
    let supported = params.settings().groups();
    if let Some(entry) = supported
        .iter()
        .find_map(|&group| entries.iter().find(|entry| entry.group == group))
    {
        return Ok(Share::Entry(entry.clone()));
    }
    supported
        .iter()
        .find(|group| groups.contains(group))
        .map(|&group| Share::Retry(group))
        .ok_or(TlsError::failure("no common key exchange group"))
}

// HelloRetryRequest 之後不准變動的部分（RFC 8446 第 4.1.2 節）
fn stable_part(hello: &ClientHello) -> ClientHello {
    const MAY_CHANGE: [ExtensionType; 5] = [
        ExtensionType::KEY_SHARE,
        ExtensionType::COOKIE,
        ExtensionType::PADDING,
        ExtensionType::EARLY_DATA,
        ExtensionType::PRE_SHARED_KEY,
    ];
    let mut hello = hello.clone();
    if let Some(extensions) = &mut hello.extensions {
        extensions.retain(|extension| !MAY_CHANGE.contains(&extension.extension_type()));
    }
    hello
}

fn read_client_authentication<S: Read>(
    layer: &mut HandshakeLayer<S>,
    params: &TlsServerParams,
    hash: TlsHash,
) -> Result<Vec<X509Certificate>, TlsError> {
    let Some(verifier) = params.client_verifier() else {
        return Ok(Vec::new());
    };
    let settings = params.settings();
    let message = layer.expect_message(HandshakeType::CERTIFICATE, true)?;
    let chain = decode_certificates(message.body(), true)?;
    layer.record_message(&message);
    let Some(certificate) = chain.first() else {
        if params.is_client_certificate_required() {
            return Err(TlsError::fatal(
                AlertDescription::CERTIFICATE_REQUIRED,
                "the client sent no certificate",
            ));
        }
        return Ok(chain);
    };
    verifier.verify_client_certificate(&chain)?;

    let message = layer.expect_message(HandshakeType::CERTIFICATE_VERIFY, true)?;
    let transcript_hash = layer.transcript_hash(settings.crypto(), hash)?;
    let content = certificate_verify_content(SignedBy::Client, &transcript_hash);
    let signed = SignedData::decode(message.body())?;
    verify_signed(settings, certificate, &signed, true, &content)?;
    layer.record_message(&message);
    Ok(chain)
}
