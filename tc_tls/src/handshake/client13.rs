use std::io::{Read, Write};

use tc_x509::cert::X509Certificate;

use super::certificates::{check_finished, queue_authentication_13, select_scheme, verify_signed};
use super::client::{ClientPsk, ClientState};
use super::extensions::Extensions;
use super::handshake_layer::{HandshakeLayer, Message};
use super::messages::{
    ServerHello, SignedData, decode_certificates, decode_schemes, decode_selected_protocol,
    encode_certificates,
};
use super::session::{Peer, Session, TicketReceiver, TrafficSecrets};
use crate::codec::Reader;
use crate::crypto::{
    CipherSuiteInfo, Exporter, KeySchedule, SignedBy, TlsHash, certificate_verify_content,
    finished_verify_data, traffic_cipher,
};
use crate::protocol::{
    AlertDescription, ExtensionType, HandshakeType, NamedGroup, ProtocolName, SignatureScheme,
};
use crate::{ProtocolVersion, TlsClientParams, TlsError, TlsSettings};

pub(super) fn connect13<S: Read + Write>(
    layer: &mut HandshakeLayer<S>,
    state: ClientState<'_>,
    hello: &ServerHello,
    suite: &'static CipherSuiteInfo,
    change_cipher_spec_sent: bool,
) -> Result<Session, TlsError> {
    let settings = state.params.settings();
    let crypto = settings.crypto();
    let hash = suite.hash;
    let offered = state.offered_extensions();
    hello.extensions.check(
        &offered,
        &[
            ExtensionType::SUPPORTED_VERSIONS,
            ExtensionType::KEY_SHARE,
            ExtensionType::PRE_SHARED_KEY,
        ],
    )?;
    let psk = selected_psk(&state.psks, hello, suite)?;
    if psk.is_none() && state.params.verifier().is_none() {
        return Err(TlsError::failure(
            "the server did not accept any pre-shared key",
        ));
    }

    // 協商金鑰，換上握手金鑰
    let share = hello
        .extensions
        .get(ExtensionType::KEY_SHARE)
        .ok_or(TlsError::fatal(
            AlertDescription::MISSING_EXTENSION,
            "ServerHello without a key share",
        ))?;
    let mut reader = Reader::new(share);
    let group = NamedGroup::from_be_bytes(reader.array()?);
    let peer = reader.vec16()?;
    reader.finish()?;
    let key = state
        .key_shares
        .into_iter()
        .find(|key| key.group() == group)
        .ok_or(TlsError::illegal(
            "the server chose a group without a key share",
        ))?;
    let shared_secret = key.agree(crypto, peer)?;
    let schedule = KeySchedule::early(crypto, hash, psk.map(ClientPsk::secret))?
        .into_handshake(&shared_secret)?;
    let transcript_hash = layer.transcript_hash(crypto, hash)?;
    let client_secret = schedule.derive(b"c hs traffic", &transcript_hash)?;
    let server_secret = schedule.derive(b"s hs traffic", &transcript_hash)?;
    layer.set_read_cipher(traffic_cipher(crypto, suite, &server_secret)?)?;
    if !change_cipher_spec_sent && !state.hello.legacy_session_id.is_empty() {
        layer.queue_change_cipher_spec()?;
    }
    layer
        .records_mut()
        .set_write_cipher(traffic_cipher(crypto, suite, &client_secret)?);

    // 伺服器的訊息
    let message = layer.expect_message(HandshakeType::ENCRYPTED_EXTENSIONS, true)?;
    let protocol = read_encrypted_extensions(message.body(), &offered, settings)?;
    layer.record_message(&message);

    let (peer, requested) = match psk {
        // PSK 本身就證明了身分，後面直接是 Finished
        Some(ClientPsk::External(key)) => (
            Peer {
                psk_identity: Some(key.identity().to_vec()),
                ..Peer::default()
            },
            None,
        ),
        Some(ClientPsk::Ticket(session)) => (
            Peer {
                certificates: session.peer_certificates.clone(),
                psk_identity: session.psk_identity.clone(),
                resumed: true,
            },
            None,
        ),
        None => {
            let (certificates, requested) = read_server_authentication(layer, state.params, hash)?;
            let peer = Peer {
                certificates,
                ..Peer::default()
            };
            (peer, requested)
        }
    };

    let message = layer.expect_message(HandshakeType::FINISHED, true)?;
    let transcript_hash = layer.transcript_hash(crypto, hash)?;
    let expected = finished_verify_data(crypto, hash, &server_secret, &transcript_hash)?;
    check_finished(&message, &expected)?;
    layer.record_message(&message);

    // 應用資料的金鑰只涵蓋到伺服器的 Finished
    let schedule = schedule.into_master()?;
    let transcript_hash = layer.transcript_hash(crypto, hash)?;
    let read = schedule.derive(b"s ap traffic", &transcript_hash)?;
    let write = schedule.derive(b"c ap traffic", &transcript_hash)?;
    let exporter = schedule.derive(b"exp master", &transcript_hash)?;
    layer.set_read_cipher(traffic_cipher(crypto, suite, &read)?)?;
    layer.records_mut().set_ignore_change_cipher_spec(false);

    // 用戶端的訊息
    if let Some(accepted) = requested {
        let usable = state.params.credentials().and_then(|credentials| {
            select_scheme(credentials, settings, &accepted, true)
                .map(|scheme| (credentials, scheme))
        });
        match usable {
            Some((credentials, scheme)) => {
                queue_authentication_13(layer, crypto, hash, SignedBy::Client, credentials, scheme)?
            }
            None => {
                let body = encode_certificates(&[], true)?;
                layer.queue_message(HandshakeType::CERTIFICATE, &body)?;
            }
        }
    }
    let transcript_hash = layer.transcript_hash(crypto, hash)?;
    let verify_data = finished_verify_data(crypto, hash, &client_secret, &transcript_hash)?;
    layer.queue_message(HandshakeType::FINISHED, &verify_data)?;
    layer.flush()?;
    let mut tickets = None;
    if let Some(sessions) = state.params.sessions() {
        let transcript_hash = layer.transcript_hash(crypto, hash)?;
        tickets = Some(TicketReceiver {
            sessions: sessions.clone(),
            key: state.session_key,
            resumption_master_secret: schedule.derive(b"res master", &transcript_hash)?,
        });
    }
    layer
        .records_mut()
        .set_write_cipher(traffic_cipher(crypto, suite, &write)?);
    layer.clear_transcript();

    Ok(Session {
        version: ProtocolVersion::TLS_1_3,
        suite,
        group: Some(group),
        protocol,
        server_name: None,
        peer,
        exporter: Exporter::Tls13(exporter),
        traffic: Some(TrafficSecrets { read, write }),
        tickets,
        cached: None,
        is_client: true,
    })
}

// 伺服器選的 PSK；沒有這個擴充就是改用憑證
fn selected_psk<'a>(
    psks: &'a [ClientPsk],
    hello: &ServerHello,
    suite: &CipherSuiteInfo,
) -> Result<Option<&'a ClientPsk>, TlsError> {
    let Some(data) = hello.extensions.get(ExtensionType::PRE_SHARED_KEY) else {
        return Ok(None);
    };
    let mut reader = Reader::new(data);
    let index = reader.u16()?;
    reader.finish()?;
    psks.get(usize::from(index))
        .filter(|psk| psk.hash() == suite.hash)
        .map(Some)
        .ok_or(TlsError::illegal(
            "the server chose an unsuitable pre-shared key",
        ))
}

// 伺服器的憑證鏈，與它要求用戶端憑證時接受的簽章演算法
type ServerAuthentication = (Vec<X509Certificate>, Option<Vec<SignatureScheme>>);

fn read_server_authentication<S: Read>(
    layer: &mut HandshakeLayer<S>,
    params: &TlsClientParams,
    hash: TlsHash,
) -> Result<ServerAuthentication, TlsError> {
    let settings = params.settings();
    let verifier = params
        .verifier()
        .ok_or(TlsError::internal("no certificate verifier"))?;
    let mut message = layer.next_message(true)?;
    let mut requested = None;
    if message.kind() == HandshakeType::CERTIFICATE_REQUEST {
        requested = Some(read_certificate_request(message.body())?);
        layer.record_message(&message);
        message = layer.next_message(true)?;
    }
    expect(&message, HandshakeType::CERTIFICATE)?;
    let chain = decode_certificates(message.body(), true)?;
    // 伺服器的憑證鏈不可以是空的（RFC 8446 第 4.4.2.4 節）
    let certificate = chain
        .first()
        .ok_or(TlsError::decode("the server sent no certificate"))?;
    verifier.verify_server_certificate(&chain, params.server_name())?;
    layer.record_message(&message);

    let message = layer.expect_message(HandshakeType::CERTIFICATE_VERIFY, true)?;
    let content = certificate_verify_content(
        SignedBy::Server,
        &layer.transcript_hash(settings.crypto(), hash)?,
    );
    let signed = SignedData::decode(message.body())?;
    verify_signed(settings, certificate, &signed, true, &content)?;
    layer.record_message(&message);
    Ok((chain, requested))
}

pub(super) fn expect(message: &Message, kind: HandshakeType) -> Result<(), TlsError> {
    if message.kind() == kind {
        Ok(())
    } else {
        Err(TlsError::unexpected("handshake message out of order"))
    }
}

fn read_encrypted_extensions(
    body: &[u8],
    offered: &[ExtensionType],
    settings: &TlsSettings,
) -> Result<Option<ProtocolName>, TlsError> {
    let mut reader = Reader::new(body);
    let extensions = Extensions::decode(&mut reader)?;
    reader.finish()?;
    extensions.check(
        offered,
        &[
            ExtensionType::SERVER_NAME,
            ExtensionType::SUPPORTED_GROUPS,
            ExtensionType::APPLICATION_LAYER_PROTOCOL_NEGOTIATION,
        ],
    )?;
    read_protocol(&extensions, settings)
}

// 兩個版本共用：伺服器選的協定必須是提過的
pub(super) fn read_protocol(
    extensions: &Extensions,
    settings: &TlsSettings,
) -> Result<Option<ProtocolName>, TlsError> {
    let Some(data) = extensions.get(ExtensionType::APPLICATION_LAYER_PROTOCOL_NEGOTIATION) else {
        return Ok(None);
    };
    let name = decode_selected_protocol(data)?;
    let offered = settings
        .protocols()
        .is_some_and(|protocols| protocols.names().contains(&name));
    if !offered {
        return Err(TlsError::illegal(
            "the server chose a protocol that was not offered",
        ));
    }
    Ok(Some(name))
}

fn read_certificate_request(body: &[u8]) -> Result<Vec<SignatureScheme>, TlsError> {
    let mut reader = Reader::new(body);
    // context 只在握手後的驗證才有內容
    if !reader.vec8()?.is_empty() {
        return Err(TlsError::illegal("unexpected certificate request context"));
    }
    let extensions = Extensions::decode(&mut reader)?;
    reader.finish()?;
    let data = extensions
        .get(ExtensionType::SIGNATURE_ALGORITHMS)
        .ok_or(TlsError::fatal(
            AlertDescription::MISSING_EXTENSION,
            "CertificateRequest without signature algorithms",
        ))?;
    let mut reader = Reader::new(data);
    let schemes = decode_schemes(&mut reader)?;
    reader.finish()?;
    Ok(schemes)
}
