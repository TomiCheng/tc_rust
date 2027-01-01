use std::sync::Arc;
use std::time::Instant;

use super::certificates::verify_signed;
use super::channel::Channel;
use super::dtls_extensions::answer_dtls_extensions;
use super::extensions::Extensions;
use super::messages::{
    DOWNGRADE_TO_TLS12, ServerHello, ServerKeyExchange, SignedData, decode_certificates,
    encode_certificates, encode_ocsp_response, encode_schemes, encode_selected_protocol,
};
use super::secrets12::Secrets12;
use super::server::{Offer, still_trusted};
use super::session::{Peer, Session};
use crate::codec::{Reader, put_vec16};
use crate::crypto::{
    CipherSuiteInfo, EphemeralKey, Secret, SuiteAuthentication, is_tls12_group, master_secret,
    psk_pre_master_secret, sign,
};
use crate::identity::Identity;
use crate::protocol::{
    ClientHelloExtension, ExtensionType, HandshakeType, NamedGroup, SignatureScheme,
};
use crate::sessions::{CachedSession, StoredSession};
use crate::{
    CipherSuite, ClientHello, PreSharedKey, PreSharedKeyStore, ProtocolVersion, TlsCredentials,
    TlsError, TlsServerParams, TlsServerSessions,
};

// CertificateRequest 的憑證種類：ecdsa_sign（也代表 EdDSA）與 rsa_sign
const CLIENT_CERTIFICATE_TYPES: [u8; 3] = [2, 64, 1];

pub(super) async fn accept12(
    layer: &mut impl Channel,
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
    let protocol = offer.select_protocol(params)?;
    let extended_master_secret = offer.has(ExtensionType::EXTENDED_MASTER_SECRET);
    let resumed = find_session(params, hello, server_name.as_deref(), layer.version());
    // 原本的 session 有 extended master secret，用戶端現在卻不提，必須中止（RFC 7627 第 5.3 節）
    if resumed.is_some() && !extended_master_secret {
        return Err(TlsError::failure(
            "the resumed session lost its extended master secret",
        ));
    }
    let (suite, authentication) = match &resumed {
        Some(session) => (session.suite, None),
        None => {
            let (suite, authentication) = select_suite(params, offer, server_name.as_deref())?;
            (suite, Some((authentication, select_group(params, offer)?)))
        }
    };
    let hash = suite.hash;
    let session_id = match (&resumed, params.sessions()) {
        (Some(session), _) => session.id.clone(),
        // 沒有 extended master secret 的 session 不恢復
        (None, Some(_)) if extended_master_secret => crypto.random()?.to_vec(),
        _ => Vec::new(),
    };

    // ServerHello
    let client_random = hello.random;
    let mut server_random = crypto.random()?;
    // DTLS 1.2 已經是這裡最高的版本，沒有降版可言
    if layer.version() == ProtocolVersion::TLS_1_2 && settings.allows(ProtocolVersion::TLS_1_3) {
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
    // 用戶端要求，選中的身分也有，才附上 OCSP 回應；ServerHello 裡先說一聲（RFC 6066 第 8 節）
    let ocsp_response = match &authentication {
        Some((Authentication::Certificate(credentials, _), _)) => credentials
            .stapled_response()
            .filter(|_| offer.wants_ocsp_response()),
        _ => None,
    };
    if ocsp_response.is_some() {
        extensions.push(ExtensionType::STATUS_REQUEST, Vec::new());
    }
    // 以 PSK 驗證或恢復時都不交換憑證（RFC 4279 第 2 節）
    let own_identity = match &authentication {
        Some((Authentication::Certificate(credentials, _), _)) => Some(credentials.identity()),
        _ => None,
    };
    let verifier = params.client_verifier().filter(|_| own_identity.is_some());
    let client_type = match verifier {
        Some(verifier) => offer
            .select_client_certificate_type(verifier, params.is_client_certificate_required())?,
        None => None,
    };
    offer.answer_certificate_types(
        client_type,
        own_identity.map(Identity::certificate_type),
        &mut extensions,
    );
    let srtp_profile = answer_dtls_extensions(layer, settings, offer, &mut extensions)?;
    let answer = ServerHello {
        legacy_version: layer.version(),
        random: server_random,
        session_id: session_id.clone(),
        cipher_suite: suite.suite,
        extensions,
    };
    layer.queue_message(HandshakeType::SERVER_HELLO, &answer.encode()?)?;
    let cached = |sessions: &Arc<TlsServerSessions>| {
        CachedSession::Server(sessions.clone(), session_id.clone())
    };

    let Some((authentication, group)) = authentication else {
        // 恢復：直接由原本的 master secret 換上金鑰，伺服器先送 Finished
        let session = resumed.ok_or(TlsError::internal("no session to resume"))?;
        let secrets = Secrets12 {
            crypto,
            suite,
            master_secret: Secret::new(session.secret.to_vec()),
            client_random,
            server_random,
        };
        let keys = secrets.keys()?;
        let first_finished = secrets.send_finished(layer, false, keys.server_write)?;
        secrets
            .read_finished(layer, true, keys.client_write)
            .await?;
        layer.clear_transcript();
        return Ok(Session {
            version: layer.version(),
            suite,
            group: None,
            protocol,
            server_name,
            peer: Peer {
                identity: session.peer_identity.clone(),
                psk_identity: session.psk_identity.clone(),
                resumed: true,
                ..Peer::default()
            },
            exporter: secrets.into_exporter(extended_master_secret),
            traffic: None,
            tickets: None,
            cached: params.sessions().map(cached),
            post_handshake: None,
            early_data_accepted: false,
            own_certificate: session.own_certificate.clone(),
            first_finished: Some(first_finished),
            srtp_profile,
            is_client: false,
        });
    };

    // 簽過的 ECDHE 參數；PSK 的 suite 不簽，前面多一個空的提示
    let key = EphemeralKey::generate(crypto, group)?;
    let exchange = ServerKeyExchange::encode_params(group, key.public())?;
    let mut body = Vec::new();
    match authentication {
        Authentication::Certificate(credentials, scheme) => {
            let chain = encode_certificates(credentials.identity())?;
            layer.queue_message(HandshakeType::CERTIFICATE, &chain)?;
            if let Some(response) = ocsp_response {
                let status = encode_ocsp_response(response)?;
                layer.queue_message(HandshakeType::CERTIFICATE_STATUS, &status)?;
            }
            let content = [&client_random[..], &server_random[..], &exchange].concat();
            let signature = sign(crypto, scheme, credentials.private_key(), &content)?;
            body.extend(exchange);
            SignedData { scheme, signature }.encode(&mut body)?;
        }
        Authentication::PreSharedKey(_) => {
            put_vec16(&mut body, &[])?;
            body.extend(exchange);
        }
    }
    layer.queue_message(HandshakeType::SERVER_KEY_EXCHANGE, &body)?;
    if client_type.is_some() {
        let mut body = CLIENT_CERTIFICATE_TYPES.to_vec();
        body.extend(encode_schemes(&settings.tls12_signature_schemes())?);
        put_vec16(&mut body, &[])?;
        layer.queue_message(HandshakeType::CERTIFICATE_REQUEST, &body)?;
    }
    layer.queue_message(HandshakeType::SERVER_HELLO_DONE, &[])?;
    layer.flush()?;

    // 用戶端的憑證與金鑰交換
    let mut peer = Peer::default();
    if let (Some(verifier), Some(client_type)) = (verifier, client_type) {
        let message = layer.expect_message(HandshakeType::CERTIFICATE).await?;
        peer.identity = decode_certificates(message.body(), client_type)?;
        if !peer.identity.is_empty() {
            peer.identity.verify_client(verifier)?;
        } else if params.is_client_certificate_required() {
            return Err(TlsError::failure("the client sent no certificate"));
        }
        layer.record_message(&message);
    }
    let message = layer
        .expect_message(HandshakeType::CLIENT_KEY_EXCHANGE)
        .await?;
    let mut reader = Reader::new(message.body());
    let identity = match authentication {
        Authentication::Certificate(..) => None,
        Authentication::PreSharedKey(_) => Some(reader.vec16()?),
    };
    let public = reader.vec8()?;
    reader.finish()?;
    let mut pre_master_secret = key.agree(crypto, public)?;
    if let (Authentication::PreSharedKey(keys), Some(identity)) = (authentication, identity) {
        // 不認得的名稱用一把亂數金鑰繼續，讓它和金鑰錯誤一樣敗在 Finished，
        // 對方就試不出有哪些名稱（RFC 4279 第 2 節）
        let random = Secret::new(crypto.random()?.to_vec());
        let known = keys.find(identity).filter(PreSharedKey::is_usable);
        let psk = known.as_ref().map_or(&random, |known| known.key());
        pre_master_secret = psk_pre_master_secret(&pre_master_secret, psk)?;
        peer.psk_identity = Some(identity.to_vec());
    }
    layer.record_message(&message);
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
    if let Some(public_key) = peer.identity.public_key() {
        let message = layer
            .expect_message(HandshakeType::CERTIFICATE_VERIFY)
            .await?;
        let signed = SignedData::decode(message.body())?;
        verify_signed(settings, public_key, &signed, false, layer.transcript())?;
        layer.record_message(&message);
    }

    // 換上金鑰，互換 Finished
    let keys = secrets.keys()?;
    let first_finished = secrets
        .read_finished(layer, true, keys.client_write)
        .await?;
    let own_certificate = own_identity.and_then(|identity| identity.chain().first().cloned());
    let sessions = params.sessions().filter(|_| !session_id.is_empty());
    // 用戶端一收到 Finished 就可能再連進來，所以先存
    if let Some(sessions) = sessions {
        sessions.put(StoredSession {
            version: layer.version(),
            suite,
            secret: secrets.copy_master_secret(),
            id: session_id.clone(),
            is_ticket: false,
            age_add: 0,
            max_early_data: 0,
            protocol: None,
            server_name: server_name.clone(),
            peer_identity: peer.identity.clone(),
            own_certificate: own_certificate.clone(),
            ocsp_response: None,
            psk_identity: peer.psk_identity.clone(),
            created: Instant::now(),
            lifetime: sessions.lifetime(),
        });
    }
    secrets.send_finished(layer, false, keys.server_write)?;
    layer.clear_transcript();

    Ok(Session {
        version: layer.version(),
        suite,
        group: Some(group),
        protocol,
        server_name,
        peer,
        exporter: secrets.into_exporter(extended_master_secret),
        traffic: None,
        tickets: None,
        cached: sessions.map(cached),
        post_handshake: None,
        early_data_accepted: false,
        own_certificate,
        first_finished: Some(first_finished),
        srtp_profile,
        is_client: false,
    })
}

// 用戶端的 session ID 對應的 session，而且這次的條件也容許恢復；否則做完整的握手
fn find_session(
    params: &TlsServerParams,
    hello: &ClientHello,
    server_name: Option<&str>,
    version: ProtocolVersion,
) -> Option<Arc<StoredSession>> {
    params
        .sessions()?
        .get(&hello.legacy_session_id)
        .filter(|session| {
            session.version == version
                && session.server_name.as_deref() == server_name
                && Offer::new(hello)
                    .common_suites(params, false)
                    .iter()
                    .any(|suite| suite.suite == session.suite.suite)
                && still_trusted(params, session)
        })
}

// 伺服器證明身分的方式，由 cipher suite 決定
#[derive(Clone, Copy)]
enum Authentication<'p> {
    Certificate(&'p TlsCredentials, SignatureScheme),
    PreSharedKey(&'p dyn PreSharedKeyStore),
}

fn select_suite<'p>(
    params: &'p TlsServerParams,
    offer: Offer<'_>,
    server_name: Option<&str>,
) -> Result<(&'static CipherSuiteInfo, Authentication<'p>), TlsError> {
    offer
        .common_suites(params, false)
        .into_iter()
        .find_map(|suite| {
            let authentication = if suite.authentication == SuiteAuthentication::Psk {
                Authentication::PreSharedKey(params.pre_shared_keys()?)
            } else {
                let (credentials, scheme) = offer.select_credentials(params, server_name, suite)?;
                Authentication::Certificate(credentials, scheme)
            };
            Some((suite, authentication))
        })
        .ok_or_else(|| offer.no_credentials(params))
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
        .find(|&group| is_tls12_group(group) && offered.contains(&group))
        .ok_or(TlsError::failure("no common key exchange group"))
}
