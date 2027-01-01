use std::sync::Arc;
use std::time::{Duration, Instant};

use tc_asn1_x509::ext::KeyUsage;

use super::certificate_types::CertificateTypes;
use super::certificates::{encode_certificate_verify, select_scheme};
use super::channel::Channel;
use super::client::ClientState;
use super::client13::{expect, read_protocol};
use super::dtls_extensions::read_dtls_extensions;
use super::handshake_layer::Message;
use super::key_exchange12::{ServerParams, has_server_params};
use super::messages::{
    ServerHello, decode_certificates, decode_ocsp_response, decode_schemes, encode_certificates,
};
use super::secrets12::Secrets12;
use super::session::{Peer, Session};
use crate::codec::{Reader, put_vec16};
#[cfg(feature = "legacy")]
use crate::crypto::IMPLIED_SCHEMES;
#[cfg(feature = "legacy")]
use crate::crypto::KeyExchange;
use crate::crypto::{
    CipherSuiteInfo, KeyKind, Protection, Secret, SuiteAuthentication, master_secret,
    psk_pre_master_secret,
};
use crate::identity::Identity;
use crate::protocol::{
    AlertDescription, CertificateType, ExtensionType, HandshakeType, SignatureScheme,
};
use crate::sessions::{CachedSession, StoredSession};
use crate::verifier::key_usage;
use crate::{PreSharedKey, ProtocolVersion, TlsClientParams, TlsError};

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
    let version = layer.version();
    let client_random = state.hello.random;
    let server_random = hello.random;
    let (extended_master_secret, protection) = read_extensions(&state, hello, suite, version)?;
    let hash = protection.hash();
    let protocol = read_protocol(&hello.extensions, settings)?;
    let types = CertificateTypes::read(&hello.extensions, &state.hello)?;
    let srtp_profile = read_dtls_extensions(layer, &state, &hello.extensions)?;
    // TLS 1.2 沒有辦法提出好幾把，只用第一把
    let psk = if suite.uses_psk() {
        Some(
            state
                .params
                .pre_shared_keys()
                .first()
                .ok_or(TlsError::internal(
                    "a PSK cipher suite without a pre-shared key",
                ))?,
        )
    } else {
        None
    };

    // 伺服器的憑證與金鑰交換；有些 suite 沒有憑證，參數也就不簽章
    let (identity, ocsp_response, mut message) = if suite.needs_certificate() {
        read_server_certificate(layer, state.params, hello, suite, types.server).await?
    } else {
        (Identity::default(), None, layer.next_message().await?)
    };
    let has_params = has_server_params(suite);
    let sent = message.kind() == HandshakeType::SERVER_KEY_EXCHANGE;
    let server_params = if has_params || (sent && suite.uses_psk()) {
        expect(&message, HandshakeType::SERVER_KEY_EXCHANGE)?;
        let randoms = [client_random, server_random].concat();
        let body = message.body();
        let params = ServerParams::read(body, settings, suite, version, &randoms, &identity)?;
        layer.record_message(&message);
        message = layer.next_message().await?;
        params
    } else {
        ServerParams::absent()?
    };

    let mut requested = None;
    if message.kind() == HandshakeType::CERTIFICATE_REQUEST && suite.can_request_certificate() {
        requested = Some(read_certificate_request(message.body(), version)?);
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
            select_scheme(credentials, settings, &accepted, version)
                .map(|scheme| (credentials, scheme))
        });
        let none = Identity::default();
        let identity = signer.map_or(&none, |(credentials, _)| credentials.identity());
        let body = encode_certificates(identity)?;
        layer.queue_message(HandshakeType::CERTIFICATE, &body)?;
    }
    let mut body = Vec::new();
    if let Some(psk) = psk {
        put_vec16(&mut body, psk.identity())?;
    }
    let (group, secret) = server_params.respond(
        &state,
        #[cfg(feature = "legacy")]
        suite,
        #[cfg(feature = "legacy")]
        &identity,
        &mut body,
    )?;
    layer.queue_message(HandshakeType::CLIENT_KEY_EXCHANGE, &body)?;
    let pre_master_secret = pre_master_secret(secret, psk.map(|psk| psk.key().as_slice()))?;
    let session_hash = layer.transcript_hash(crypto, hash)?;
    let secrets = Secrets12 {
        crypto,
        protection,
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
        let transcript = layer.transcript();
        let body = encode_certificate_verify(crypto, credentials, scheme, version, transcript)?;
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
        #[cfg(feature = "legacy")]
        srp_identity: state
            .params
            .srp_credentials()
            .filter(|_| suite.uses_srp())
            .map(|credentials| credentials.identity().to_vec()),
        resumed: false,
    };
    // 沒有 extended master secret 的 session 不恢復（RFC 7627 第 5.3 節）
    let mut cached = None;
    if extended_master_secret
        && suite.is_resumable()
        && let Some(sessions) = state.params.sessions()
    {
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
        group,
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
        .filter(|session| session.suite.suite == suite.suite && session.version == layer.version())
        .ok_or(TlsError::illegal(
            "the server resumed a session that does not exist",
        ))?;
    let (extended_master_secret, protection) =
        read_extensions(&state, hello, suite, layer.version())?;
    if !extended_master_secret {
        return Err(TlsError::failure(
            "the resumed session lost its extended master secret",
        ));
    }
    let protocol = read_protocol(&hello.extensions, settings)?;
    let srtp_profile = read_dtls_extensions(layer, &state, &hello.extensions)?;

    let secrets = Secrets12 {
        crypto: settings.crypto(),
        protection,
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
        #[cfg(feature = "legacy")]
        srp_identity: None,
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
    let identity = decode_certificates(message.body(), certificate_type, params.settings())?;
    let public_key = identity
        .public_key()
        .ok_or(TlsError::decode("the server sent no certificate"))?;
    let kind = KeyKind::of(public_key);
    if !kind.is_some_and(|kind| suits(kind, suite)) {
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
    check_key_usage(&identity, suite)?;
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

// 憑證的金鑰能不能用在這個 suite
pub(super) fn suits(kind: KeyKind, suite: &CipherSuiteInfo) -> bool {
    // 靜態的金鑰交換只看金鑰的種類，和憑證由誰簽發無關
    #[cfg(feature = "legacy")]
    match suite.key_exchange {
        KeyExchange::Rsa => return kind == KeyKind::Rsa,
        KeyExchange::Ecdh => {
            return matches!(kind, KeyKind::Ec(Some(curve)) if curve.group(false).is_some());
        }
        _ => {}
    }
    match suite.authentication {
        SuiteAuthentication::Any => true,
        SuiteAuthentication::Rsa => kind.is_rsa(),
        SuiteAuthentication::Ecdsa => kind.is_ecdsa(),
        SuiteAuthentication::Psk => false,
        #[cfg(feature = "legacy")]
        SuiteAuthentication::Dss => kind == KeyKind::Dsa,
        #[cfg(feature = "legacy")]
        SuiteAuthentication::Anonymous => false,
    }
}

// 憑證有列出金鑰用途時，要包含這個 suite 的用法（RFC 5246 第 7.4.2 節）
fn check_key_usage(identity: &Identity, suite: &CipherSuiteInfo) -> Result<(), TlsError> {
    let needed = match suite.key_exchange {
        #[cfg(feature = "legacy")]
        KeyExchange::Rsa => KeyUsage::KEY_ENCIPHERMENT,
        #[cfg(feature = "legacy")]
        KeyExchange::Ecdh => KeyUsage::KEY_AGREEMENT,
        _ => KeyUsage::DIGITAL_SIGNATURE,
    };
    let usage = identity.chain().first().map(key_usage).transpose()?;
    if usage.flatten().is_some_and(|usage| !usage.contains(needed)) {
        return Err(TlsError::fatal(
            AlertDescription::UNSUPPORTED_CERTIFICATE,
            "the server's certificate is not for this key exchange",
        ));
    }
    Ok(())
}

// RFC 4279 第 2 節：另一個秘密與 PSK 合成一個，沒有另一個就是等長的零
pub(super) fn pre_master_secret(
    secret: Option<Secret>,
    psk: Option<&[u8]>,
) -> Result<Secret, TlsError> {
    match (secret, psk) {
        (Some(secret), None) => Ok(secret),
        (Some(secret), Some(psk)) => psk_pre_master_secret(&secret, psk),
        (None, Some(psk)) => psk_pre_master_secret(&vec![0; psk.len()], psk),
        (None, None) => Err(TlsError::internal("a key exchange without any secret")),
    }
}

// 回傳是否協商了 extended master secret，與記錄怎麼保護
fn read_extensions(
    state: &ClientState<'_>,
    hello: &ServerHello,
    suite: &'static CipherSuiteInfo,
    version: ProtocolVersion,
) -> Result<(bool, Protection), TlsError> {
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
            ExtensionType::ENCRYPT_THEN_MAC,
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
    let extended_master_secret = match hello.extensions.get(ExtensionType::EXTENDED_MASTER_SECRET) {
        None => false,
        Some([]) => true,
        Some(_) => return Err(TlsError::decode("extended_master_secret is not empty")),
    };
    let encrypt_then_mac = match hello.extensions.get(ExtensionType::ENCRYPT_THEN_MAC) {
        None => false,
        Some([]) if suite.uses_cbc() => true,
        Some([]) => {
            return Err(TlsError::illegal(
                "encrypt-then-MAC with a cipher suite that has no MAC",
            ));
        }
        Some(_) => return Err(TlsError::decode("encrypt_then_mac is not empty")),
    };
    let protection = Protection::new(version, suite, encrypt_then_mac);
    Ok((extended_master_secret, protection))
}

// RFC 5246 第 7.4.4 節；憑證種類與 CA 名稱只是提示，能不能用由簽章演算法決定
fn read_certificate_request(
    body: &[u8],
    version: ProtocolVersion,
) -> Result<Vec<SignatureScheme>, TlsError> {
    let mut reader = Reader::new(body);
    let types = reader.vec8()?;
    let schemes = if version.is_below_tls12() {
        implied_schemes(types)
    } else {
        decode_schemes(&mut reader)?
    };
    reader.vec16()?;
    reader.finish()?;
    Ok(schemes)
}

// TLS 1.2 以前只列憑證種類：rsa_sign、dss_sign 與 ecdsa_sign
#[cfg(feature = "legacy")]
fn implied_schemes(types: &[u8]) -> Vec<SignatureScheme> {
    [1, 2, 64]
        .into_iter()
        .zip(IMPLIED_SCHEMES)
        .filter_map(|(kind, scheme)| types.contains(&kind).then_some(scheme))
        .collect()
}

#[cfg(not(feature = "legacy"))]
fn implied_schemes(_types: &[u8]) -> Vec<SignatureScheme> {
    Vec::new()
}
