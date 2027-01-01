use std::io::{Read, Write};
use std::sync::Arc;

use super::certificate_types::CertificateTypes;
use super::certificates::{
    check_finished, queue_client_authentication_13, read_certificate_verify_13,
};
use super::client::{ClientPsk, ClientState};
use super::extensions::Extensions;
use super::handshake_layer::{HandshakeLayer, Message};
use super::messages::{
    CertificateRequest13, Certificates13, ServerHello, decode_selected_protocol,
};
use super::post_handshake::{ClientAuthentication, PostHandshake};
use super::session::{Peer, Session, TicketReceiver, TrafficSecrets};
use crate::codec::Reader;
use crate::crypto::{
    CipherSuiteInfo, Exporter, KeySchedule, SignedBy, TlsHash, finished_verify_data, traffic_cipher,
};
use crate::protocol::{
    AlertDescription, CertificateType, ExtensionType, HandshakeType, NamedGroup, ProtocolName,
};
use crate::{ClientHello, ProtocolVersion, TlsClientParams, TlsError, TlsSettings};

const UNEXPECTED_CONTEXT: TlsError = TlsError::illegal("unexpected certificate request context");

pub(super) async fn connect13<S: Read + Write>(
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
    let ocsp_requested = state.requested_ocsp();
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
    // 送了早期資料就先留著早期的金鑰，看伺服器收不收再換
    let mut handshake_cipher = Some(traffic_cipher(crypto, suite, &client_secret)?);
    if state.early_data.is_none()
        && let Some(cipher) = handshake_cipher.take()
    {
        layer.records_mut().set_write_cipher(cipher);
    }

    // 伺服器的訊息
    let message = layer
        .expect_message(HandshakeType::ENCRYPTED_EXTENSIONS, true)
        .await?;
    let (protocol, types, early_data_accepted) =
        read_encrypted_extensions(message.body(), &offered, &state.hello, settings)?;
    layer.record_message(&message);
    // 接受時，以早期的金鑰寫到 EndOfEarlyData 為止；否則那些資料作廢，現在就換
    if early_data_accepted {
        let consistent = match (&state.early_data, psk) {
            (Some(early), Some(ClientPsk::Ticket(session))) => {
                Arc::ptr_eq(&early.session, session)
                    && session.suite.suite == suite.suite
                    && session.protocol == protocol
            }
            _ => false,
        };
        if !consistent {
            return Err(TlsError::illegal(
                "the server accepted early data under other parameters",
            ));
        }
    } else if let Some(cipher) = handshake_cipher.take() {
        layer.records_mut().set_write_cipher(cipher);
    }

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
                identity: session.peer_identity.clone(),
                ocsp_response: session.ocsp_response.clone(),
                psk_identity: session.psk_identity.clone(),
                #[cfg(feature = "legacy")]
                srp_identity: None,
                resumed: true,
            },
            None,
        ),
        None => {
            let kind = types.server;
            read_server_authentication(layer, state.params, hash, kind, ocsp_requested).await?
        }
    };

    let message = layer.expect_message(HandshakeType::FINISHED, true).await?;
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
    if let Some(cipher) = handshake_cipher {
        layer.queue_message(HandshakeType::END_OF_EARLY_DATA, &[])?;
        layer.records_mut().set_write_cipher(cipher);
    }
    if let Some(request) = requested {
        let credentials = state.params.credentials_of(types.client);
        queue_client_authentication_13(layer, settings, hash, credentials, &request)?;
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
    let transcript = layer.take_transcript();
    let post_handshake = state
        .params
        .allows_post_handshake_authentication()
        .then(|| {
            PostHandshake::Client(ClientAuthentication {
                settings: settings.clone(),
                credentials: state.params.credentials_of(types.client).cloned(),
                transcript,
            })
        });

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
        post_handshake,
        early_data_accepted,
        own_certificate: None,
        first_finished: None,
        srtp_profile: None,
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

// 伺服器的身分，與它對用戶端憑證的要求
async fn read_server_authentication<S: Read>(
    layer: &mut HandshakeLayer<S>,
    params: &TlsClientParams,
    hash: TlsHash,
    certificate_type: CertificateType,
    ocsp_requested: bool,
) -> Result<(Peer, Option<CertificateRequest13>), TlsError> {
    let verifier = params
        .verifier()
        .ok_or(TlsError::internal("no certificate verifier"))?;
    let mut message = layer.next_message(true).await?;
    let mut requested = None;
    if message.kind() == HandshakeType::CERTIFICATE_REQUEST {
        let request = CertificateRequest13::decode(message.body())?;
        // context 只在握手後的驗證才有內容
        if !request.context.is_empty() {
            return Err(UNEXPECTED_CONTEXT);
        }
        requested = Some(request);
        layer.record_message(&message);
        message = layer.next_message(true).await?;
    }
    expect(&message, HandshakeType::CERTIFICATE)?;
    let certificates = Certificates13::decode(
        message.body(),
        certificate_type,
        ocsp_requested,
        params.settings(),
    )?;
    if !certificates.context.is_empty() {
        return Err(UNEXPECTED_CONTEXT);
    }
    // 伺服器的憑證鏈不可以是空的（RFC 8446 第 4.4.2.4 節）
    let identity = certificates.identity;
    let public_key = identity
        .public_key()
        .ok_or(TlsError::decode("the server sent no certificate"))?;
    identity.verify_server(
        verifier,
        params.server_name(),
        certificates.ocsp_response.as_deref(),
    )?;
    layer.record_message(&message);

    let message = layer
        .expect_message(HandshakeType::CERTIFICATE_VERIFY, true)
        .await?;
    let settings = params.settings();
    read_certificate_verify_13(
        layer,
        settings,
        hash,
        SignedBy::Server,
        public_key,
        &message,
    )?;
    let peer = Peer {
        identity,
        ocsp_response: certificates.ocsp_response,
        ..Peer::default()
    };
    Ok((peer, requested))
}

pub(super) fn expect(message: &Message, kind: HandshakeType) -> Result<(), TlsError> {
    if message.kind() == kind {
        Ok(())
    } else {
        Err(TlsError::unexpected("handshake message out of order"))
    }
}

// 回傳選定的應用協定與憑證種類，與伺服器是否接受早期資料
fn read_encrypted_extensions(
    body: &[u8],
    offered: &[ExtensionType],
    hello: &ClientHello,
    settings: &TlsSettings,
) -> Result<(Option<ProtocolName>, CertificateTypes, bool), TlsError> {
    let mut reader = Reader::new(body);
    let extensions = Extensions::decode(&mut reader)?;
    reader.finish()?;
    extensions.check(
        offered,
        &[
            ExtensionType::SERVER_NAME,
            ExtensionType::SUPPORTED_GROUPS,
            ExtensionType::APPLICATION_LAYER_PROTOCOL_NEGOTIATION,
            ExtensionType::EARLY_DATA,
            ExtensionType::CLIENT_CERTIFICATE_TYPE,
            ExtensionType::SERVER_CERTIFICATE_TYPE,
        ],
    )?;
    let early_data = extensions.get(ExtensionType::EARLY_DATA);
    if early_data.is_some_and(|data| !data.is_empty()) {
        return Err(TlsError::decode("early_data is not empty"));
    }
    let protocol = read_protocol(&extensions, settings)?;
    let types = CertificateTypes::read(&extensions, hello)?;
    Ok((protocol, types, early_data.is_some()))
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
