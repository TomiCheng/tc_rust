use std::sync::Arc;
use std::time::{Duration, Instant};

use super::certificate_types::CertificateTypes;
use super::certificates::{encode_certificate_verify, select_scheme, verify_signed};
use super::channel::Channel;
use super::client::ClientState;
use super::client13::{expect, read_protocol};
use super::dtls_extensions::read_dtls_extensions;
use super::handshake_layer::Message;
use super::messages::{
    ServerHello, ServerKeyExchange, decode_certificates, decode_ocsp_response, decode_schemes,
    encode_certificates,
};
use super::secrets12::Secrets12;
use super::session::{Peer, Session};
use crate::codec::{Reader, put_vec8, put_vec16};
use crate::crypto::{
    CipherSuiteInfo, EphemeralKey, KeyKind, Secret, SuiteAuthentication, is_tls12_group,
    master_secret, psk_pre_master_secret,
};
use crate::identity::Identity;
use crate::protocol::{
    AlertDescription, CertificateType, ExtensionType, HandshakeType, SignatureScheme,
};
use crate::sessions::{CachedSession, StoredSession};
use crate::{PreSharedKey, TlsClientParams, TlsError};

// 伺服器沒有說期限時用這個；RFC 5246 附錄 F.1.4 建議以一天為上限
const DEFAULT_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);
const MAX_LIFETIME: Duration = Duration::from_secs(7 * 24 * 60 * 60);

pub(super) async fn connect12(
    layer: &mut impl Channel,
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
    let types = CertificateTypes::read(&hello.extensions, &state.hello)?;
    let srtp_profile = read_dtls_extensions(layer, &state, &hello.extensions)?;
    // TLS 1.2 沒有辦法提出好幾把，只用第一把
    let psk = match suite.authentication {
        SuiteAuthentication::Psk => Some(state.params.pre_shared_keys().first().ok_or(
            TlsError::internal("a PSK cipher suite without a pre-shared key"),
        )?),
        _ => None,
    };

    // 伺服器的憑證與金鑰交換；PSK 的 suite 沒有憑證，參數也不簽章
    let (identity, ocsp_response, message) = match psk {
        Some(_) => (Identity::default(), None, layer.next_message().await?),
        None => read_server_certificate(layer, state.params, hello, suite, types.server).await?,
    };
    expect(&message, HandshakeType::SERVER_KEY_EXCHANGE)?;
    let exchange = ServerKeyExchange::decode(message.body(), psk.is_some())?;
    if let (Some(signed), Some(public_key)) = (&exchange.signed, identity.public_key()) {
        let content = [
            &client_random[..],
            &server_random[..],
            exchange.params.as_slice(),
        ]
        .concat();
        verify_signed(settings, public_key, signed, false, &content)?;
    }
    if !is_tls12_group(exchange.group) || !settings.groups().contains(&exchange.group) {
        return Err(TlsError::illegal(
            "the server chose a group that was not offered",
        ));
    }
    layer.record_message(&message);

    let mut message = layer.next_message().await?;
    let mut requested = None;
    if message.kind() == HandshakeType::CERTIFICATE_REQUEST && psk.is_none() {
        requested = Some(read_certificate_request(message.body())?);
        layer.record_message(&message);
        message = layer.next_message().await?;
    }
    expect(&message, HandshakeType::SERVER_HELLO_DONE)?;
    if !message.body().is_empty() {
        return Err(TlsError::decode("ServerHelloDone is not empty"));
    }
    layer.record_message(&message);

    // 用戶端的憑證與金鑰交換
    let mut signer = None;
    if let Some(accepted) = requested {
        let credentials = state.params.credentials_of(types.client);
        signer = credentials.and_then(|credentials| {
            select_scheme(credentials, settings, &accepted, false)
                .map(|scheme| (credentials, scheme))
        });
        let none = Identity::default();
        let identity = signer.map_or(&none, |(credentials, _)| credentials.identity());
        let body = encode_certificates(identity)?;
        layer.queue_message(HandshakeType::CERTIFICATE, &body)?;
    }
    let key = EphemeralKey::generate(crypto, exchange.group)?;
    let mut body = Vec::new();
    if let Some(psk) = psk {
        put_vec16(&mut body, psk.identity())?;
    }
    put_vec8(&mut body, key.public())?;
    layer.queue_message(HandshakeType::CLIENT_KEY_EXCHANGE, &body)?;
    let mut pre_master_secret = key.agree(crypto, &exchange.public)?;
    if let Some(psk) = psk {
        pre_master_secret = psk_pre_master_secret(&pre_master_secret, psk.key())?;
    }
    let session_hash = layer.transcript_hash(crypto, hash)?;
    let secrets = Secrets12 {
        crypto,
        suite,
        master_secret: master_secret(
            crypto,
            hash,
            &pre_master_secret,
            extended_master_secret.then_some(session_hash.as_slice()),
            &client_random,
            &server_random,
        )?,
        client_random,
        server_random,
    };
    if let Some((credentials, scheme)) = signer {
        let body = encode_certificate_verify(crypto, credentials, scheme, layer.transcript())?;
        layer.queue_message(HandshakeType::CERTIFICATE_VERIFY, &body)?;
    }

    // 換上金鑰，互換 Finished
    let keys = secrets.keys()?;
    let first_finished = secrets.send_finished(layer, true, keys.client_write)?;
    let ticket = read_ticket(layer, hello).await?;
    secrets
        .read_finished(layer, false, keys.server_write)
        .await?;
    layer.clear_transcript();

    let peer = Peer {
        identity,
        ocsp_response,
        psk_identity: psk.map(|psk: &PreSharedKey| psk.identity().to_vec()),
        resumed: false,
    };
    // 沒有 extended master secret 的 session 不恢復（RFC 7627 第 5.3 節）
    let mut cached = None;
    if extended_master_secret && let Some(sessions) = state.params.sessions() {
        let (id, is_ticket, lifetime) = match ticket {
            Some((ticket, lifetime)) => (ticket, true, lifetime),
            None => (hello.session_id.clone(), false, DEFAULT_LIFETIME),
        };
        if !id.is_empty() {
            let session = StoredSession {
                version: layer.version(),
                suite,
                secret: secrets.copy_master_secret(),
                id,
                is_ticket,
                age_add: 0,
                max_early_data: 0,
                protocol: None,
                server_name: None,
                peer_identity: peer.identity.clone(),
                own_certificate: None,
                ocsp_response: peer.ocsp_response.clone(),
                psk_identity: peer.psk_identity.clone(),
                created: Instant::now(),
                lifetime,
            };
            sessions.put_tls12(&state.session_key, Arc::new(session));
            cached = Some(CachedSession::Client(sessions.clone(), state.session_key));
        }
    }
    Ok(Session {
        version: layer.version(),
        suite,
        group: Some(exchange.group),
        protocol,
        server_name: None,
        peer,
        exporter: secrets.into_exporter(extended_master_secret),
        traffic: None,
        tickets: None,
        cached,
        post_handshake: None,
        early_data_accepted: false,
        own_certificate: None,
        first_finished: Some(first_finished),
        srtp_profile,
        is_client: true,
    })
}

// 恢復 session：直接由原本的 master secret 換上金鑰，伺服器先送 Finished（RFC 5246 第 7.3 節）
pub(super) async fn resume12(
    layer: &mut impl Channel,
    mut state: ClientState<'_>,
    hello: &ServerHello,
    suite: &'static CipherSuiteInfo,
) -> Result<Session, TlsError> {
    let settings = state.params.settings();
    // 沒有 session 可以恢復時，那個 ID 只是相容模式的亂數
    let session = state
        .session12
        .take()
        .filter(|session| session.suite.suite == suite.suite)
        .ok_or(TlsError::illegal(
            "the server resumed a session that does not exist",
        ))?;
    let extended_master_secret = read_extensions(&state, hello)?;
    if !extended_master_secret {
        return Err(TlsError::failure(
            "the resumed session lost its extended master secret",
        ));
    }
    let protocol = read_protocol(&hello.extensions, settings)?;
    let srtp_profile = read_dtls_extensions(layer, &state, &hello.extensions)?;

    let secrets = Secrets12 {
        crypto: settings.crypto(),
        suite,
        master_secret: Secret::new(session.secret.to_vec()),
        client_random: state.hello.random,
        server_random: hello.random,
    };
    let keys = secrets.keys()?;
    let ticket = read_ticket(layer, hello).await?;
    let first_finished = secrets
        .read_finished(layer, false, keys.server_write)
        .await?;
    secrets.send_finished(layer, true, keys.client_write)?;
    layer.clear_transcript();

    // 伺服器可以順便換一張 ticket；沒有換就繼續用原來的
    let peer = Peer {
        identity: session.peer_identity.clone(),
        ocsp_response: session.ocsp_response.clone(),
        psk_identity: session.psk_identity.clone(),
        resumed: true,
    };
    let session = match ticket {
        Some((id, lifetime)) => Arc::new(StoredSession {
            version: layer.version(),
            suite,
            secret: secrets.copy_master_secret(),
            id,
            is_ticket: true,
            age_add: 0,
            max_early_data: 0,
            protocol: None,
            server_name: None,
            peer_identity: peer.identity.clone(),
            own_certificate: None,
            ocsp_response: peer.ocsp_response.clone(),
            psk_identity: peer.psk_identity.clone(),
            created: Instant::now(),
            lifetime,
        }),
        None => session,
    };
    let mut cached = None;
    if let Some(sessions) = state.params.sessions() {
        sessions.put_tls12(&state.session_key, session);
        cached = Some(CachedSession::Client(sessions.clone(), state.session_key));
    }
    Ok(Session {
        version: layer.version(),
        suite,
        group: None,
        protocol,
        server_name: None,
        peer,
        exporter: secrets.into_exporter(extended_master_secret),
        traffic: None,
        tickets: None,
        cached,
        post_handshake: None,
        early_data_accepted: false,
        own_certificate: None,
        first_finished: Some(first_finished),
        srtp_profile,
        is_client: true,
    })
}

// 伺服器的身分與 OCSP 回應，以及緊接在後的 ServerKeyExchange
type ServerCertificate = (Identity, Option<Vec<u8>>, Message);

async fn read_server_certificate(
    layer: &mut impl Channel,
    params: &TlsClientParams,
    hello: &ServerHello,
    suite: &CipherSuiteInfo,
    certificate_type: CertificateType,
) -> Result<ServerCertificate, TlsError> {
    let message = layer.expect_message(HandshakeType::CERTIFICATE).await?;
    let identity = decode_certificates(message.body(), certificate_type)?;
    let public_key = identity
        .public_key()
        .ok_or(TlsError::decode("the server sent no certificate"))?;
    let kind = KeyKind::of(public_key);
    if !kind.is_some_and(|kind| suits(kind, suite.authentication)) {
        return Err(TlsError::fatal(
            AlertDescription::UNSUPPORTED_CERTIFICATE,
            "the server's key does not fit the cipher suite",
        ));
    }
    layer.record_message(&message);
    // 伺服器在 ServerHello 說會附上之後，還是可以不附（RFC 6066 第 8 節）
    let mut message = layer.next_message().await?;
    let mut ocsp_response = None;
    let promised = hello.extensions.get(ExtensionType::STATUS_REQUEST);
    if promised.is_some() && message.kind() == HandshakeType::CERTIFICATE_STATUS {
        ocsp_response = Some(decode_ocsp_response(message.body())?);
        layer.record_message(&message);
        message = layer.next_message().await?;
    }
    let verifier = params
        .verifier()
        .ok_or(TlsError::internal("no certificate verifier"))?;
    identity.verify_server(verifier, params.server_name(), ocsp_response.as_deref())?;
    Ok((identity, ocsp_response, message))
}

// 伺服器在 ServerHello 說會給 ticket 時，它在 change_cipher_spec 之前；空的表示改變主意
// （RFC 5077 第 3.3 節）
async fn read_ticket(
    layer: &mut impl Channel,
    hello: &ServerHello,
) -> Result<Option<(Vec<u8>, Duration)>, TlsError> {
    if hello
        .extensions
        .get(ExtensionType::SESSION_TICKET)
        .is_none()
    {
        return Ok(None);
    }
    let message = layer
        .expect_message(HandshakeType::NEW_SESSION_TICKET)
        .await?;
    let mut reader = Reader::new(message.body());
    let lifetime = match reader.u32()? {
        0 => DEFAULT_LIFETIME,
        seconds => Duration::from_secs(seconds.into()).min(MAX_LIFETIME),
    };
    let ticket = reader.vec16()?.to_vec();
    reader.finish()?;
    layer.record_message(&message);
    Ok((!ticket.is_empty()).then_some((ticket, lifetime)))
}

pub(super) fn suits(kind: KeyKind, authentication: SuiteAuthentication) -> bool {
    match authentication {
        SuiteAuthentication::Any => true,
        SuiteAuthentication::Rsa => kind.is_rsa(),
        SuiteAuthentication::Ecdsa => kind.is_ecdsa(),
        SuiteAuthentication::Psk => false,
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
            ExtensionType::SESSION_TICKET,
            ExtensionType::STATUS_REQUEST,
            ExtensionType::CLIENT_CERTIFICATE_TYPE,
            ExtensionType::SERVER_CERTIFICATE_TYPE,
            ExtensionType::USE_SRTP,
            ExtensionType::CONNECTION_ID,
        ],
    )?;
    let status_request = hello.extensions.get(ExtensionType::STATUS_REQUEST);
    if status_request.is_some_and(|data| !data.is_empty()) {
        return Err(TlsError::decode("status_request is not empty"));
    }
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
