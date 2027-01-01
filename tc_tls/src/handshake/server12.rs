use std::sync::Arc;
use std::time::Instant;

use super::certificates::{encode_certificate_verify, verify_signed};
use super::channel::Channel;
use super::client12::pre_master_secret;
use super::dtls_extensions::answer_dtls_extensions;
use super::extensions::Extensions;
#[cfg(feature = "legacy")]
use super::key_exchange12::StaticKey;
use super::key_exchange12::{KeyExchangePlan, ServerKey};
use super::messages::{
    DOWNGRADE_BELOW_TLS12, DOWNGRADE_TO_TLS12, ServerHello, SignedData, decode_certificates,
    encode_certificates, encode_ocsp_response, encode_schemes, encode_selected_protocol,
};
use super::secrets12::Secrets12;
use super::server::{Offer, still_trusted};
use super::session::{Peer, Session};
use crate::codec::{Reader, put_vec8, put_vec16};
use crate::crypto::{
    CipherSuiteInfo, KeyExchange, Protection, Secret, is_tls12_group, master_secret,
};
#[cfg(feature = "legacy")]
use crate::crypto::{DEFAULT_DH_GROUP, TlsCrypto, is_dh_group};
use crate::identity::Identity;
use crate::protocol::{
    ClientHelloExtension, ExtensionType, HandshakeType, NamedGroup, SignatureScheme,
};
use crate::sessions::{CachedSession, StoredSession};
use crate::{
    CipherSuite, ClientHello, PreSharedKey, PreSharedKeyStore, ProtocolVersion, TlsCredentials,
    TlsError, TlsServerParams, TlsServerSessions, TlsSettings,
};
#[cfg(feature = "legacy")]
use crate::{SrpVerifier, tls_server_params::SrpServer};

pub(super) async fn accept12(
    layer: &mut impl Channel,
    params: &TlsServerParams,
    hello: &ClientHello,
) -> Result<Session, TlsError> {
    let settings = params.settings();
    let crypto = settings.crypto();
    let offer = Offer::new(hello);
    let version = layer.version();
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
    let resumed = find_session(params, hello, server_name.as_deref(), version);
    // 原本的 session 有 extended master secret，用戶端現在卻不提，必須中止（RFC 7627 第 5.3 節）
    if resumed.is_some() && !extended_master_secret {
        return Err(TlsError::failure(
            "the resumed session lost its extended master secret",
        ));
    }
    let (suite, selected) = match &resumed {
        Some(session) => (session.suite, None),
        None => {
            let selected = select_suite(params, offer, server_name.as_deref(), version)?;
            (selected.suite, Some(selected))
        }
    };
    let encrypt_then_mac = offer.has(ExtensionType::ENCRYPT_THEN_MAC) && suite.uses_cbc();
    let protection = Protection::new(version, suite, encrypt_then_mac);
    let hash = protection.hash();
    let session_id = match (&resumed, params.sessions()) {
        (Some(session), _) => session.id.clone(),
        // 沒有 extended master secret 的 session 不恢復
        (None, Some(_)) if extended_master_secret && suite.is_resumable() => {
            crypto.random()?.to_vec()
        }
        _ => Vec::new(),
    };

    // ServerHello
    let client_random = hello.random;
    let mut server_random = crypto.random()?;
    // 談到的不是自己最新的版本就說出來，用戶端才看得出有人從中降版
    let allows = |version| settings.allows(version);
    if version.is_below_tls12() {
        let newer = match version.is_dtls() {
            true => allows(ProtocolVersion::DTLS_1_2),
            false => allows(ProtocolVersion::TLS_1_2) || allows(ProtocolVersion::TLS_1_3),
        };
        if newer {
            server_random[24..].copy_from_slice(&DOWNGRADE_BELOW_TLS12);
        }
    } else if version == ProtocolVersion::TLS_1_2 && allows(ProtocolVersion::TLS_1_3) {
        server_random[24..].copy_from_slice(&DOWNGRADE_TO_TLS12);
    }
    let mut extensions = Extensions::default();
    extensions.push(ExtensionType::RENEGOTIATION_INFO, vec![0]);
    if extended_master_secret {
        extensions.push(ExtensionType::EXTENDED_MASTER_SECRET, Vec::new());
    }
    if encrypt_then_mac {
        extensions.push(ExtensionType::ENCRYPT_THEN_MAC, Vec::new());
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
    let credentials = selected
        .as_ref()
        .and_then(|selected| selected.certificate.map(|(credentials, _)| credentials));
    let ocsp_response = credentials
        .and_then(TlsCredentials::stapled_response)
        .filter(|_| offer.wants_ocsp_response());
    if ocsp_response.is_some() {
        extensions.push(ExtensionType::STATUS_REQUEST, Vec::new());
    }
    // 以 PSK 驗證或恢復時都不要求用戶端的憑證（RFC 4279 第 2 節）
    let own_identity = credentials.map(TlsCredentials::identity);
    let verifier = params
        .client_verifier()
        .filter(|_| own_identity.is_some() && suite.can_request_certificate());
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
        legacy_version: version,
        random: server_random,
        session_id: session_id.clone(),
        cipher_suite: suite.suite,
        extensions,
    };
    layer.queue_message(HandshakeType::SERVER_HELLO, &answer.encode()?)?;
    let cached = |sessions: &Arc<TlsServerSessions>| {
        CachedSession::Server(sessions.clone(), session_id.clone())
    };

    let Some(selected) = selected else {
        // 恢復：直接由原本的 master secret 換上金鑰，伺服器先送 Finished
        let session = resumed.ok_or(TlsError::internal("no session to resume"))?;
        let secrets = Secrets12 {
            crypto,
            protection,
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
            version,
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

    // 憑證與簽過的參數；有些 suite 沒有憑證，也就不簽
    if let Some((credentials, _)) = selected.certificate {
        let chain = encode_certificates(credentials.identity())?;
        layer.queue_message(HandshakeType::CERTIFICATE, &chain)?;
    }
    if let Some(response) = ocsp_response {
        let status = encode_ocsp_response(response)?;
        layer.queue_message(HandshakeType::CERTIFICATE_STATUS, &status)?;
    }
    let key = ServerKey::generate(crypto, selected.plan)?;
    let group = key.group();
    // 只有預先共享金鑰而又沒有提示時，不送 ServerKeyExchange（RFC 4279 第 2 節）
    if let Some(exchange) = key.encode_params()? {
        let mut body = Vec::new();
        if suite.uses_psk() {
            put_vec16(&mut body, &[])?;
        }
        body.extend_from_slice(&exchange);
        if let Some((credentials, Some(scheme))) = selected.certificate {
            let content = [&client_random[..], &server_random[..], &exchange].concat();
            body.extend(encode_certificate_verify(
                crypto,
                credentials,
                scheme,
                version,
                &content,
            )?);
        }
        layer.queue_message(HandshakeType::SERVER_KEY_EXCHANGE, &body)?;
    }
    if client_type.is_some() {
        let body = encode_certificate_request(settings, version)?;
        layer.queue_message(HandshakeType::CERTIFICATE_REQUEST, &body)?;
    }
    layer.queue_message(HandshakeType::SERVER_HELLO_DONE, &[])?;
    layer.flush()?;

    // 用戶端的憑證與金鑰交換
    let mut peer = Peer::default();
    if let (Some(verifier), Some(client_type)) = (verifier, client_type) {
        let message = layer.expect_message(HandshakeType::CERTIFICATE).await?;
        peer.identity = decode_certificates(message.body(), client_type, settings)?;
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
    let identity = match suite.uses_psk() {
        true => Some(reader.vec16()?),
        false => None,
    };
    let secret = key.agree(
        crypto,
        &mut reader,
        #[cfg(feature = "legacy")]
        StaticKey {
            suite,
            credentials,
            client_version: hello.legacy_version,
        },
    )?;
    reader.finish()?;
    let pre_master_secret = if let (Some(keys), Some(identity)) = (selected.psk, identity) {
        // 不認得的名稱用一把亂數金鑰繼續，讓它和金鑰錯誤一樣敗在 Finished，
        // 對方就試不出有哪些名稱（RFC 4279 第 2 節）
        let random = Secret::new(crypto.random()?.to_vec());
        let known = keys.find(identity).filter(PreSharedKey::is_usable);
        let psk = known.as_ref().map_or(&random, |known| known.key());
        peer.psk_identity = Some(identity.to_vec());
        pre_master_secret(secret, Some(psk))?
    } else {
        pre_master_secret(secret, None)?
    };
    #[cfg(feature = "legacy")]
    {
        peer.srp_identity = selected.srp_identity;
    }
    layer.record_message(&message);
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
    if let Some(public_key) = peer.identity.public_key() {
        let message = layer
            .expect_message(HandshakeType::CERTIFICATE_VERIFY)
            .await?;
        let signed = SignedData::decode(message.body(), version)?;
        verify_signed(settings, public_key, &signed, version, layer.transcript())?;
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
            version,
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
        version,
        suite,
        group,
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
                    .common_suites(params, version)
                    .iter()
                    .any(|suite| suite.suite == session.suite.suite)
                && still_trusted(params, session)
        })
}

// 完整的握手要用的 cipher suite，與它需要的東西
struct Selected<'p> {
    suite: &'static CipherSuiteInfo,
    plan: KeyExchangePlan,
    // 不簽章的金鑰交換沒有簽章演算法
    certificate: Option<(&'p TlsCredentials, Option<SignatureScheme>)>,
    psk: Option<&'p dyn PreSharedKeyStore>,
    #[cfg(feature = "legacy")]
    srp_identity: Option<Vec<u8>>,
}

fn select_suite<'p>(
    params: &'p TlsServerParams,
    offer: Offer<'_>,
    server_name: Option<&str>,
    version: ProtocolVersion,
) -> Result<Selected<'p>, TlsError> {
    for suite in offer.common_suites(params, version) {
        let certificate = offer.select_credentials(params, server_name, suite, version);
        if suite.needs_certificate() && certificate.is_none() {
            continue;
        }
        let Some(plan) = plan_key_exchange(params, offer, suite)? else {
            continue;
        };
        return Ok(Selected {
            suite,
            #[cfg(feature = "legacy")]
            srp_identity: match &plan {
                KeyExchangePlan::Srp(verifier) => Some(verifier.identity().to_vec()),
                _ => None,
            },
            plan,
            certificate,
            psk: params.pre_shared_keys().filter(|_| suite.uses_psk()),
        });
    }
    Err(offer.no_credentials(params))
}

// None 是這個 suite 的金鑰交換沒有共同的群組，或用戶端沒有給帳號
fn plan_key_exchange(
    params: &TlsServerParams,
    offer: Offer<'_>,
    suite: &CipherSuiteInfo,
) -> Result<Option<KeyExchangePlan>, TlsError> {
    Ok(match suite.key_exchange {
        KeyExchange::Tls13 => None,
        KeyExchange::Ecdhe => select_group(params, offer).map(KeyExchangePlan::Ecdhe),
        #[cfg(feature = "legacy")]
        KeyExchange::Dhe => select_dh_group(params, offer).map(KeyExchangePlan::Dhe),
        #[cfg(feature = "legacy")]
        KeyExchange::Srp => match (params.srp(), offer.srp_identity()?) {
            (Some(srp), Some(identity)) => Some(KeyExchangePlan::Srp(find_srp(
                params.settings().crypto(),
                srp,
                identity,
            )?)),
            _ => None,
        },
        #[cfg(feature = "legacy")]
        KeyExchange::Rsa | KeyExchange::Ecdh | KeyExchange::Psk => Some(KeyExchangePlan::Static),
    })
}

// 帳號不存在也照樣回應
#[cfg(feature = "legacy")]
fn find_srp(crypto: &TlsCrypto, srp: &SrpServer, identity: &[u8]) -> Result<SrpVerifier, TlsError> {
    let found = srp.store.find(identity);
    match found.filter(SrpVerifier::is_usable) {
        Some(verifier) => Ok(verifier),
        None => SrpVerifier::decoy(crypto, srp.decoy_group, &srp.decoy_seed, identity),
    }
}

// 憑證種類是 ecdsa_sign（也代表 EdDSA）、rsa_sign 與 dss_sign
fn encode_certificate_request(
    settings: &TlsSettings,
    version: ProtocolVersion,
) -> Result<Vec<u8>, TlsError> {
    let schemes = settings.tls12_signature_schemes();
    #[cfg(feature = "legacy")]
    let signs_with_dsa = version.is_below_tls12()
        || schemes.contains(&SignatureScheme::DSA_SHA256)
        || schemes.contains(&SignatureScheme::DSA_SHA1);
    #[cfg(not(feature = "legacy"))]
    let signs_with_dsa = false;
    let types: &[u8] = if signs_with_dsa {
        &[64, 1, 2]
    } else {
        &[64, 1]
    };
    let mut body = Vec::new();
    put_vec8(&mut body, types)?;
    if !version.is_below_tls12() {
        body.extend(encode_schemes(&schemes)?);
    }
    put_vec16(&mut body, &[])?;
    Ok(body)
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
fn select_group(params: &TlsServerParams, offer: Offer<'_>) -> Option<NamedGroup> {
    let offered = offer.groups().unwrap_or(&[NamedGroup::SECP256R1]);
    let groups = params.settings().groups().iter().copied();
    groups
        .into_iter()
        .find(|&group| is_tls12_group(group) && offered.contains(&group))
}

// 用戶端提了 FFDHE 的群組就只能從中選，沒有提則可以任選（RFC 7919 第 4 節）
#[cfg(feature = "legacy")]
fn select_dh_group(params: &TlsServerParams, offer: Offer<'_>) -> Option<NamedGroup> {
    let groups = params.settings().groups().iter().copied();
    let mut own: Vec<_> = groups.filter(|&group| is_dh_group(group)).collect();
    if own.is_empty() {
        own.push(DEFAULT_DH_GROUP);
    }
    let offered = offer.groups().unwrap_or_default();
    // 0x01XX 整段都保留給 FFDHE
    let restricted = offered.iter().any(|group| group.to_be_bytes()[0] == 1);
    own.into_iter()
        .find(|group| !restricted || offered.contains(group))
}

#[cfg(feature = "legacy")]
impl<'a> Offer<'a> {
    // 用戶端給的 SRP 帳號（RFC 5054 第 2.8.1 節）
    fn srp_identity(self) -> Result<Option<&'a [u8]>, TlsError> {
        let data = self.find(|extension| match extension {
            ClientHelloExtension::Raw {
                extension_type: ExtensionType::SRP,
                data,
            } => Some(data.as_slice()),
            _ => None,
        });
        let Some(data) = data else {
            return Ok(None);
        };
        let mut reader = Reader::new(data);
        let identity = reader.vec8()?;
        reader.finish()?;
        if identity.is_empty() {
            return Err(TlsError::decode("empty SRP identity"));
        }
        Ok(Some(identity))
    }
}
