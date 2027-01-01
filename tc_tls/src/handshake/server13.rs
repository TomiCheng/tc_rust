use std::collections::HashSet;
use std::io::{Read, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::certificates::{queue_certificate_verify_13, read_certificate_verify_13};
use super::extensions::Extensions;
use super::handshake_layer::HandshakeLayer;
use super::messages::{
    CertificateRequest13, Certificates13, HELLO_RETRY_REQUEST_RANDOM, NewSessionTicket, PSK_DHE_KE,
    ServerHello, encode_certificates_13, encode_selected_protocol,
};
use super::server::{Offer, read_client_hello, still_trusted};
use super::session::{Peer, Session, TrafficSecrets};
use super::unfinished::{EarlyData, Unfinished};
use crate::codec::{has_duplicates, put_vec16};
use crate::crypto::{
    CipherSuiteInfo, Exporter, KeySchedule, SignedBy, TlsCrypto, TlsHash, finished_verify_data,
    is_tls13_group, psk_binder, respond, resumption_psk, traffic_cipher,
};
use crate::identity::Identity;
use crate::protocol::{
    AlertDescription, CertificateType, ClientHelloExtension, ExtensionType, HandshakeType,
    KeyShareEntry, NamedGroup, ProtocolName, SignatureScheme,
};
use crate::sessions::StoredSession;
use crate::{
    CipherSuite, ClientHello, PreSharedKey, ProtocolVersion, TlsCredentials, TlsError,
    TlsServerParams,
};

// 只看用戶端的前幾把 PSK，不讓它叫我們一直查詢與驗證憑證
const MAX_IDENTITIES: usize = 8;

const MISSING_EXTENSION: TlsError = TlsError::fatal(
    AlertDescription::MISSING_EXTENSION,
    "the ClientHello lacks a mandatory extension",
);

// 被拒絕的早期資料至少願意略過這麼多；ticket 可能來自以前較寬的設定
const MIN_SKIPPED: usize = 1 << 17;
// 用戶端說的 ticket 年齡可以差多少：網路延遲加時鐘的誤差（RFC 8446 第 8.3 節建議 10 秒）
const MAX_AGE_ERROR: Duration = Duration::from_secs(10);

// 做到伺服器的 Finished 為止；用戶端的部分留給 Unfinished
pub(super) async fn accept13<S: Read + Write>(
    layer: &mut HandshakeLayer<S>,
    params: &TlsServerParams,
    mut hello: ClientHello,
) -> Result<(Session, Unfinished), TlsError> {
    let settings = params.settings();
    let crypto = settings.crypto();
    layer.records_mut().set_ignore_change_cipher_spec(true);
    if hello.legacy_compression_methods != [0] {
        return Err(TlsError::illegal("the client offered compression"));
    }

    let offer = Offer::new(&hello);
    let server_name = offer.server_name()?;
    let suites = offer.common_suites(params, ProtocolVersion::TLS_1_3);
    let (suite, mut authentication) = select(params, offer, server_name.as_deref(), &suites)?;
    let hash = suite.hash;
    let compatible = !hello.legacy_session_id.is_empty();
    let max_early_data = usize::try_from(params.max_early_data()).unwrap_or(usize::MAX);
    let skippable = MIN_SKIPPED.max(max_early_data);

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

            // HelloRetryRequest 等於拒絕早期資料
            if offer.has(ExtensionType::EARLY_DATA) {
                layer.records_mut().set_skippable(skippable);
            }
            let message = layer
                .expect_message(HandshakeType::CLIENT_HELLO, true)
                .await?;
            layer.records_mut().set_skippable(0);
            let second = read_client_hello(message.body())?;
            if Offer::new(&second).has(ExtensionType::EARLY_DATA) {
                return Err(TlsError::illegal(
                    "the client offered early data after HelloRetryRequest",
                ));
            }
            if stable_part(&second) != stable_part(&hello) {
                return Err(TlsError::illegal(
                    "the client changed its ClientHello after HelloRetryRequest",
                ));
            }
            hello = second;
            layer.record_message(&message);
            // suite 已經定了；PSK 的清單可能變短，重選一次
            let offer = Offer::new(&hello);
            authentication = select(params, offer, server_name.as_deref(), &[suite])?.1;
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
    let psk = match &authentication {
        Authentication::PreSharedKey(psk) => Some(psk),
        Authentication::Certificate(..) => None,
    };
    if let Some(psk) = psk {
        check_binder(crypto, layer.transcript(), &hello, psk)?;
    }
    let schedule = KeySchedule::early(crypto, hash, psk.map(|psk| psk.source.secret()))?;
    let early_secret = match psk {
        Some(psk) if takes_early_data(params, Offer::new(&hello), psk, suite, &protocol) => {
            let transcript_hash = layer.transcript_hash(crypto, hash)?;
            Some(schedule.derive(b"c e traffic", &transcript_hash)?)
        }
        _ => None,
    };

    // ServerHello 與握手金鑰
    let (public, shared_secret) = respond(crypto, share.group, &share.key_exchange)?;
    let mut data = share.group.to_be_bytes().to_vec();
    put_vec16(&mut data, &public)?;
    let mut answer = server_hello(&hello, crypto.random()?, suite.suite, data);
    if let Some(psk) = psk {
        let index = psk.index.to_be_bytes().to_vec();
        answer.extensions.push(ExtensionType::PRE_SHARED_KEY, index);
    }
    layer.queue_message(HandshakeType::SERVER_HELLO, &answer.encode()?)?;
    if compatible && !retried {
        layer.queue_change_cipher_spec()?;
    }
    let schedule = schedule.into_handshake(&shared_secret)?;
    let transcript_hash = layer.transcript_hash(crypto, hash)?;
    let client_secret = schedule.derive(b"c hs traffic", &transcript_hash)?;
    let server_secret = schedule.derive(b"s hs traffic", &transcript_hash)?;
    let handshake_cipher = traffic_cipher(crypto, suite, &client_secret)?;
    let early_data = match &early_secret {
        Some(secret) => {
            layer.set_read_cipher(traffic_cipher(crypto, suite, secret)?)?;
            Some(EarlyData {
                remaining: max_early_data,
                handshake_cipher,
            })
        }
        None => {
            layer.set_read_cipher(handshake_cipher)?;
            if Offer::new(&hello).has(ExtensionType::EARLY_DATA) {
                layer.records_mut().set_skippable(skippable);
            }
            None
        }
    };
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
    if early_data.is_some() {
        extensions.push(ExtensionType::EARLY_DATA, Vec::new());
    }
    // 以 PSK 驗證時不送憑證，也不能要求憑證（RFC 8446 第 4.3.2 節），但握手之後可以
    let offer = Offer::new(&hello);
    let requested_type = match params.client_verifier() {
        Some(verifier) if psk.is_none() => offer
            .select_client_certificate_type(verifier, params.is_client_certificate_required())?,
        _ => None,
    };
    let client_type = match params.post_handshake_verifier() {
        Some(verifier)
            if requested_type.is_none() && offer.has(ExtensionType::POST_HANDSHAKE_AUTH) =>
        {
            offer.select_client_certificate_type(&**verifier, false)?
        }
        _ => requested_type,
    };
    let own_identity = match &authentication {
        Authentication::Certificate(credentials, _) => Some(credentials.identity()),
        Authentication::PreSharedKey(_) => None,
    };
    let server_type = own_identity.map(Identity::certificate_type);
    offer.answer_certificate_types(client_type, server_type, &mut extensions);
    let mut body = Vec::new();
    extensions.encode(&mut body)?;
    layer.queue_message(HandshakeType::ENCRYPTED_EXTENSIONS, &body)?;
    if let Authentication::Certificate(credentials, scheme) = &authentication {
        if requested_type.is_some() {
            let body = CertificateRequest13::encode(&[], settings.signature_schemes())?;
            layer.queue_message(HandshakeType::CERTIFICATE_REQUEST, &body)?;
        }
        let ocsp_response = credentials
            .stapled_response()
            .filter(|_| offer.wants_ocsp_response());
        let body = encode_certificates_13(&[], credentials.identity(), ocsp_response)?;
        layer.queue_message(HandshakeType::CERTIFICATE, &body)?;
        queue_certificate_verify_13(layer, crypto, hash, SignedBy::Server, credentials, *scheme)?;
    }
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

    // PSK 證明的身分現在就知道，憑證要等用戶端送來
    let peer = match psk.map(|psk| &psk.source) {
        None => Peer::default(),
        Some(PskSource::External(key)) => Peer {
            psk_identity: Some(key.identity().to_vec()),
            ..Peer::default()
        },
        Some(PskSource::Ticket(session)) => Peer {
            identity: session.peer_identity.clone(),
            psk_identity: session.psk_identity.clone(),
            resumed: true,
            ..Peer::default()
        },
    };
    let own_certificate = match psk.map(|psk| &psk.source) {
        Some(PskSource::Ticket(session)) => session.own_certificate.clone(),
        _ => own_identity.and_then(|identity| identity.chain().first().cloned()),
    };
    let unfinished = Unfinished {
        client_secret,
        schedule,
        requested_type,
        client_type,
        used_ticket: psk.and_then(|psk| match &psk.source {
            PskSource::Ticket(session) => Some(session.id.clone()),
            PskSource::External(_) => None,
        }),
        takes_tickets: accepts_psk(offer),
        allows_post_handshake: offer.has(ExtensionType::POST_HANDSHAKE_AUTH),
        early_data,
    };
    let session = Session {
        version: ProtocolVersion::TLS_1_3,
        suite,
        group: Some(share.group),
        protocol,
        server_name,
        peer,
        exporter: Exporter::Tls13(exporter),
        traffic: Some(TrafficSecrets { read, write }),
        tickets: None,
        cached: None,
        post_handshake: None,
        early_data_accepted: early_secret.is_some(),
        own_certificate,
        first_finished: None,
        srtp_profile: None,
        is_client: false,
    };
    Ok((session, unfinished))
}

// RFC 8446 第 4.2.10 與第 8 節：早期資料必須屬於第一把 PSK，沿用它原本的 suite 與應用協定，而且夠新。
// 最後把 ticket 從快取拿走，同一份 ClientHello 重送時就拿不到，只能做一般的握手
fn takes_early_data(
    params: &TlsServerParams,
    offer: Offer<'_>,
    psk: &SelectedPsk,
    suite: &CipherSuiteInfo,
    protocol: &Option<ProtocolName>,
) -> bool {
    let PskSource::Ticket(session) = &psk.source else {
        return false;
    };
    let first = offer.psks().and_then(|psks| psks.identities.first());
    offer.has(ExtensionType::EARLY_DATA)
        && psk.index == 0
        && session.max_early_data > 0
        && session.max_early_data <= params.max_early_data()
        && session.suite.suite == suite.suite
        && session.protocol == *protocol
        && first
            .is_some_and(|first| session.age_error(first.obfuscated_ticket_age) <= MAX_AGE_ERROR)
        && params
            .sessions()
            .is_some_and(|sessions| sessions.take(&session.id).is_some())
}

// 伺服器證明身分的方式
enum Authentication<'p> {
    Certificate(&'p TlsCredentials, SignatureScheme),
    PreSharedKey(SelectedPsk),
}

// 選中的 PSK 與它在用戶端清單裡的位置
struct SelectedPsk {
    index: u16,
    source: PskSource,
}

enum PskSource {
    External(PreSharedKey),
    Ticket(Arc<StoredSession>),
}

impl PskSource {
    fn hash(&self) -> TlsHash {
        match self {
            Self::External(key) => key.hash(),
            Self::Ticket(session) => session.suite.hash,
        }
    }

    fn secret(&self) -> &[u8] {
        match self {
            Self::External(key) => key.key(),
            Self::Ticket(session) => &session.secret,
        }
    }
}

fn accepts_psk(offer: Offer<'_>) -> bool {
    offer
        .psk_modes()
        .is_some_and(|modes| modes.contains(&PSK_DHE_KE))
}

// 有認得的 PSK 就用，省下憑證；沒有才選憑證
fn select<'p>(
    params: &'p TlsServerParams,
    offer: Offer<'_>,
    server_name: Option<&str>,
    suites: &[&'static CipherSuiteInfo],
) -> Result<(&'static CipherSuiteInfo, Authentication<'p>), TlsError> {
    if offer.psks().is_some() && offer.psk_modes().is_none() {
        return Err(MISSING_EXTENSION);
    }
    if accepts_psk(offer)
        && let Some(psk) = find_psk(params, offer, server_name, suites)
        && let Some(suite) = suites.iter().find(|suite| suite.hash == psk.source.hash())
    {
        return Ok((suite, Authentication::PreSharedKey(psk)));
    }
    if !params.credentials().is_empty() && offer.schemes().is_none() {
        return Err(MISSING_EXTENSION);
    }
    suites
        .iter()
        .find_map(|suite| {
            let version = ProtocolVersion::TLS_1_3;
            let (credentials, scheme) =
                offer.select_credentials(params, server_name, suite, version)?;
            Some((*suite, Authentication::Certificate(credentials, scheme?)))
        })
        .ok_or_else(|| offer.no_credentials(params))
}

// 用戶端清單裡第一把認得、hash 有 suite 可以搭配的 PSK
fn find_psk(
    params: &TlsServerParams,
    offer: Offer<'_>,
    server_name: Option<&str>,
    suites: &[&'static CipherSuiteInfo],
) -> Option<SelectedPsk> {
    let identities = offer.psks()?.identities.iter().take(MAX_IDENTITIES);
    (0..).zip(identities).find_map(|(index, entry)| {
        let ticket = params
            .sessions()
            .and_then(|sessions| sessions.get(&entry.identity))
            .filter(|session| {
                session.version == ProtocolVersion::TLS_1_3
                    && session.server_name.as_deref() == server_name
                    && still_trusted(params, session)
            });
        let source = match ticket {
            Some(session) => PskSource::Ticket(session),
            None => PskSource::External(
                params
                    .pre_shared_keys()?
                    .find(&entry.identity)
                    .filter(PreSharedKey::is_usable)?,
            ),
        };
        suites
            .iter()
            .any(|suite| suite.hash == source.hash())
            .then_some(SelectedPsk { index, source })
    })
}

// 用戶端以 binder 證明持有 PSK；transcript 的最後一則就是帶著它的 ClientHello
fn check_binder(
    crypto: &TlsCrypto,
    transcript: &[u8],
    hello: &ClientHello,
    psk: &SelectedPsk,
) -> Result<(), TlsError> {
    let offer = Offer::new(hello).psks().ok_or(MISSING_EXTENSION)?;
    let (keys, proofs) = (offer.identities.len(), offer.binders.len());
    if keys != proofs {
        return Err(TlsError::illegal("PSK identities and binders do not match"));
    }
    let hash = psk.source.hash();
    let covered = &transcript[..transcript.len() - offer.binders_len()];
    let expected = psk_binder(
        crypto,
        hash,
        psk.source.secret(),
        matches!(psk.source, PskSource::External(_)),
        &hash.digest(crypto, covered)?,
    )?;
    if tc_constant_time::fixed_time_eq(&offer.binders[usize::from(psk.index)], &expected) {
        Ok(())
    } else {
        Err(TlsError::fatal(
            AlertDescription::DECRYPT_ERROR,
            "the client's PSK binder does not verify",
        ))
    }
}

// 排進佇列而不送出：用戶端可能送完資料就關閉，這時候多送只會引來 TCP 重設，害還沒讀的資料不見。
// 下一次寫入時會一起送
pub(super) fn queue_ticket<S: Write>(
    layer: &mut HandshakeLayer<S>,
    params: &TlsServerParams,
    resumption_master_secret: &[u8],
    session: &Session,
) -> Result<(), TlsError> {
    let Some(sessions) = params.sessions() else {
        return Ok(());
    };
    let crypto = params.settings().crypto();
    let suite = session.suite;
    let [a, b, c, d, ..] = crypto.random()?;
    let ticket = NewSessionTicket {
        lifetime: sessions.lifetime().as_secs() as u32,
        age_add: u32::from_be_bytes([a, b, c, d]),
        // 每條連線只給一張，nonce 不會重複
        nonce: vec![0],
        ticket: crypto.random()?.to_vec(),
        max_early_data: params.max_early_data(),
    };
    let secret = resumption_psk(crypto, suite.hash, resumption_master_secret, &ticket.nonce)?;
    layer.queue_post_handshake(HandshakeType::NEW_SESSION_TICKET, &ticket.encode()?)?;
    sessions.put(StoredSession {
        version: ProtocolVersion::TLS_1_3,
        suite,
        secret,
        id: ticket.ticket,
        is_ticket: true,
        age_add: ticket.age_add,
        max_early_data: ticket.max_early_data,
        protocol: session.protocol.clone(),
        server_name: session.server_name.clone(),
        peer_identity: session.peer.identity.clone(),
        own_certificate: session.own_certificate.clone(),
        ocsp_response: None,
        psk_identity: session.peer.psk_identity.clone(),
        created: Instant::now(),
        lifetime: sessions.lifetime(),
    });
    Ok(())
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
    let offered: HashSet<NamedGroup> = groups.iter().copied().collect();
    let shared = || entries.iter().map(|entry| entry.group);
    if has_duplicates(shared()) || !shared().all(|group| offered.contains(&group)) {
        return Err(TlsError::illegal("inconsistent key shares"));
    }
    let supported = params.settings().groups().iter().copied();
    let mut supported = supported.filter(|&group| is_tls13_group(group));
    if let Some(entry) = supported
        .clone()
        .find_map(|group| entries.iter().find(|entry| entry.group == group))
    {
        return Ok(Share::Entry(entry.clone()));
    }
    supported
        .find(|group| groups.contains(group))
        .map(Share::Retry)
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

pub(super) async fn read_client_authentication<S: Read>(
    layer: &mut HandshakeLayer<S>,
    params: &TlsServerParams,
    hash: TlsHash,
    certificate_type: CertificateType,
) -> Result<Identity, TlsError> {
    let verifier = params
        .client_verifier()
        .ok_or(TlsError::internal("no certificate verifier"))?;
    let message = layer
        .expect_message(HandshakeType::CERTIFICATE, true)
        .await?;
    let certificates =
        Certificates13::decode(message.body(), certificate_type, false, params.settings())?;
    if !certificates.context.is_empty() {
        return Err(TlsError::illegal("unexpected certificate request context"));
    }
    let identity = certificates.identity;
    layer.record_message(&message);
    let Some(public_key) = identity.public_key() else {
        if params.is_client_certificate_required() {
            return Err(TlsError::fatal(
                AlertDescription::CERTIFICATE_REQUIRED,
                "the client sent no certificate",
            ));
        }
        return Ok(identity);
    };
    identity.verify_client(verifier)?;

    let message = layer
        .expect_message(HandshakeType::CERTIFICATE_VERIFY, true)
        .await?;
    let settings = params.settings();
    read_certificate_verify_13(
        layer,
        settings,
        hash,
        SignedBy::Client,
        public_key,
        &message,
    )?;
    Ok(identity)
}
