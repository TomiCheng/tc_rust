use std::io::{Read, Write};
use std::net::IpAddr;
use std::sync::Arc;

use super::channel::Channel;
use super::client12::{connect12, resume12};
use super::client13::{connect13, expect};
use super::dtls_layer::DtlsLayer;
use super::handshake_layer::{HandshakeLayer, Message};
use super::messages::{
    DOWNGRADE_BELOW_TLS12, DOWNGRADE_TO_TLS12, HELLO_RETRY_REQUEST_RANDOM, PSK_DHE_KE, ServerHello,
};
use super::session::Session;
#[cfg(feature = "legacy")]
use crate::SrpCredentials;
#[cfg(feature = "legacy")]
use crate::codec::put_vec8;
use crate::codec::{Reader, put_vec24};
use crate::crypto::{
    CipherSuiteInfo, EphemeralKey, KeySchedule, TlsHash, find_suite, is_classical_group,
    is_tls12_group, is_tls13_group, psk_binder, traffic_cipher,
};
#[cfg(feature = "legacy")]
use crate::crypto::{KeyExchange, is_dh_group};
use crate::protocol::{
    AlertDescription, CertificateType, ClientHelloExtension, ExtensionType, HandshakeType,
    KeyShareEntry, NamedGroup, OcspStatusRequest, OfferedPsks, PskIdentity, ServerName,
    ServerNameList,
};
use crate::sessions::{ClientSessionKey, StoredSession};
use crate::tls_settings::invalid_settings;
use crate::{
    CertificateVerifier, CipherSuite, ClientHello, DatagramTransport, PreSharedKey,
    ProtocolVersion, TlsClientParams, TlsError, TlsSettings, TlsWrite,
};

const MAX_HELLO_VERIFY_REQUESTS: usize = 3;

// 送出 ClientHello 之後的狀態，兩個版本的後續流程共用
pub(super) struct ClientState<'a> {
    pub(super) params: &'a TlsClientParams,
    pub(super) hello: ClientHello,
    pub(super) key_shares: Vec<EphemeralKey>,
    pub(super) session_key: ClientSessionKey,
    // 依序是 pre_shared_key 擴充裡的每一把
    pub(super) psks: Vec<ClientPsk>,
    // ClientHello 提出要恢復的 TLS 1.2 session
    pub(super) session12: Option<Arc<StoredSession>>,
    // 跟著 ClientHello 送出的早期資料；HelloRetryRequest 之後就沒有了
    pub(super) early_data: Option<EarlyData<'a>>,
}

// 早期資料與它所屬的 session，也就是第一把 PSK
pub(super) struct EarlyData<'a> {
    data: &'a [u8],
    pub(super) session: Arc<StoredSession>,
}

// 用戶端在 TLS 1.3 提出的一把 PSK
pub(super) enum ClientPsk {
    External(PreSharedKey),
    Ticket(Arc<StoredSession>),
}

impl ClientPsk {
    pub(super) fn hash(&self) -> TlsHash {
        match self {
            Self::External(key) => key.hash(),
            Self::Ticket(session) => session.suite.hash,
        }
    }

    pub(super) fn secret(&self) -> &[u8] {
        match self {
            Self::External(key) => key.key(),
            Self::Ticket(session) => &session.secret,
        }
    }

    fn is_external(&self) -> bool {
        matches!(self, Self::External(_))
    }

    fn identity(&self) -> PskIdentity {
        let (identity, obfuscated_ticket_age) = match self {
            Self::External(key) => (key.identity(), 0),
            Self::Ticket(session) => (session.id.as_slice(), session.obfuscated_age()),
        };
        PskIdentity {
            identity: identity.to_vec(),
            obfuscated_ticket_age,
        }
    }
}

impl ClientState<'_> {
    pub(super) fn requested_ocsp(&self) -> bool {
        self.offered_extensions()
            .contains(&ExtensionType::STATUS_REQUEST)
    }

    pub(super) fn offered_extensions(&self) -> Vec<ExtensionType> {
        self.hello
            .extensions
            .iter()
            .flatten()
            .map(ClientHelloExtension::extension_type)
            .collect()
    }

    // 編碼 ClientHello。有 PSK 時加上 pre_shared_key，它的 binder 涵蓋先前的 transcript 與這則訊息到
    // binder 之前的部分，所以要先以等長的零編碼一次
    fn encode_hello(&mut self, transcript: &[u8]) -> Result<Vec<u8>, TlsError> {
        let crypto = self.params.settings().crypto();
        let extensions = self.hello.extensions.get_or_insert_default();
        extensions.retain(|extension| extension.extension_type() != ExtensionType::PRE_SHARED_KEY);
        let mut body = Vec::new();
        if self.psks.is_empty() {
            self.hello.encode(&mut body)?;
            return Ok(body);
        }

        let mut offer = OfferedPsks {
            identities: self.psks.iter().map(ClientPsk::identity).collect(),
            binders: self
                .psks
                .iter()
                .map(|psk| vec![0; psk.hash().size()])
                .collect(),
        };
        extensions.push(ClientHelloExtension::PreSharedKey(offer.clone()));
        self.hello.encode(&mut body)?;
        let mut covered = transcript.to_vec();
        covered.push(HandshakeType::CLIENT_HELLO.as_u8());
        put_vec24(&mut covered, &body)?;
        covered.truncate(covered.len() - offer.binders_len());
        for (psk, binder) in self.psks.iter().zip(&mut offer.binders) {
            let transcript_hash = psk.hash().digest(crypto, &covered)?;
            *binder = psk_binder(
                crypto,
                psk.hash(),
                psk.secret(),
                psk.is_external(),
                &transcript_hash,
            )?
            .to_vec();
        }
        if let Some(last) = self.hello.extensions.iter_mut().flatten().last() {
            *last = ClientHelloExtension::PreSharedKey(offer);
        }
        body.clear();
        self.hello.encode(&mut body)?;
        Ok(body)
    }

    // 伺服器選的 suite 必須是提過的，而且能用在選定的版本
    fn check_suite(
        &self,
        hello: &ServerHello,
        version: ProtocolVersion,
    ) -> Result<&'static CipherSuiteInfo, TlsError> {
        find_suite(hello.cipher_suite)
            .filter(|info| self.hello.cipher_suites.contains(&info.suite) && info.fits(version))
            .ok_or(TlsError::illegal(
                "the server chose a cipher suite that was not offered",
            ))
    }
}

pub(crate) async fn connect<S: Read + Write>(
    layer: &mut HandshakeLayer<S>,
    params: &TlsClientParams,
    early_data: &[u8],
) -> Result<Session, TlsError> {
    let mut state = start(params, early_data, false)?;
    let body = state.encode_hello(&[])?;
    layer.queue_message(HandshakeType::CLIENT_HELLO, &body)?;
    if let Some(early) = &state.early_data {
        queue_early_data(layer, params, early)?;
    }
    layer.flush()?;

    let message = layer
        .expect_message(HandshakeType::SERVER_HELLO, false)
        .await?;
    let hello = ServerHello::decode(message.body())?;
    let version = selected_version(&state, &hello)?;
    if version != ProtocolVersion::TLS_1_3 {
        // 伺服器看不懂早期資料，這條連線救不回來（RFC 8446 附錄 D.3）；ticket 已經用掉，
        // 所以重新連線就不會再送
        if state.early_data.is_some() {
            return Err(TlsError::fatal(
                AlertDescription::PROTOCOL_VERSION,
                "the server fell back to an older version after early data was sent",
            ));
        }
        return continue12(layer, state, &message, &hello, version).await;
    }

    // 從這裡起，伺服器可能為了相容送 change_cipher_spec
    layer.records_mut().set_ignore_change_cipher_spec(true);
    let suite = state.check_suite(&hello, version)?;
    if hello.random != HELLO_RETRY_REQUEST_RANDOM {
        layer.record_message(&message);
        let change_cipher_spec_sent = state.early_data.is_some();
        return connect13(layer, state, &hello, suite, change_cipher_spec_sent).await;
    }

    layer.replace_with_message_hash(state.params.settings().crypto(), suite.hash)?;
    layer.record_message(&message);
    retry(&mut state, &hello)?;
    let change_cipher_spec_sent = state.early_data.take().is_some();
    layer.records_mut().clear_write_cipher();
    // 選定的 suite 用不到的 PSK 就不再提（RFC 8446 第 4.1.4 節）
    state.psks.retain(|psk| psk.hash() == suite.hash);
    let body = state.encode_hello(layer.transcript())?;
    let compatible = !state.hello.legacy_session_id.is_empty();
    if compatible && !change_cipher_spec_sent {
        layer.queue_change_cipher_spec()?;
    }
    layer.queue_message(HandshakeType::CLIENT_HELLO, &body)?;
    layer.flush()?;

    let message = layer
        .expect_message(HandshakeType::SERVER_HELLO, true)
        .await?;
    let hello = ServerHello::decode(message.body())?;
    if hello.random == HELLO_RETRY_REQUEST_RANDOM {
        return Err(TlsError::unexpected("second HelloRetryRequest"));
    }
    if selected_version(&state, &hello)? != ProtocolVersion::TLS_1_3
        || hello.cipher_suite != suite.suite
    {
        return Err(TlsError::illegal(
            "the server changed its mind after HelloRetryRequest",
        ));
    }
    layer.record_message(&message);
    connect13(layer, state, &hello, suite, compatible).await
}

// 伺服器以送回同樣的 session ID 表示恢復
async fn continue12(
    layer: &mut impl Channel,
    state: ClientState<'_>,
    message: &Message,
    hello: &ServerHello,
    version: ProtocolVersion,
) -> Result<Session, TlsError> {
    layer.set_version(version);
    let suite = state.check_suite(hello, version)?;
    layer.record_message(message);
    if !hello.session_id.is_empty() && hello.session_id == state.hello.legacy_session_id {
        resume12(layer, state, hello, suite).await
    } else {
        connect12(layer, state, hello, suite).await
    }
}

pub(crate) async fn connect_dtls<T: DatagramTransport>(
    layer: &mut DtlsLayer<T>,
    params: &TlsClientParams,
) -> Result<Session, TlsError> {
    let mut state = start(params, &[], true)?;
    // 伺服器加密的記錄可能比它的 ServerHello 先到，所以現在就要會拆
    for extension in state.hello.extensions.iter().flatten() {
        if let ClientHelloExtension::ConnectionId(id) = extension {
            layer.records_mut().set_offered_connection_id(id.clone());
        }
    }
    let mut requests = 0;
    let message = loop {
        let body = state.encode_hello(&[])?;
        layer.queue_message(HandshakeType::CLIENT_HELLO, &body)?;
        layer.flush()?;
        let message = layer.next_message().await?;
        if message.kind() != HandshakeType::HELLO_VERIFY_REQUEST {
            break message;
        }
        // 伺服器可能剛好換了 cookie 的金鑰，所以不只容許一次
        requests += 1;
        if requests > MAX_HELLO_VERIFY_REQUESTS {
            return Err(TlsError::unexpected("too many HelloVerifyRequests"));
        }
        // 它的版本不代表協商的結果（RFC 6347 第 4.2.1 節）；它與之前的 ClientHello 都不進 transcript
        let mut reader = Reader::new(message.body());
        let _: [u8; 2] = reader.array()?;
        state.hello.cookie = reader.vec8()?.to_vec();
        reader.finish()?;
        layer.clear_transcript();
    };
    expect(&message, HandshakeType::SERVER_HELLO)?;
    let hello = ServerHello::decode(message.body())?;
    let version = selected_version(&state, &hello)?;
    continue12(layer, state, &message, &hello, version).await
}

// 相容模式的 change_cipher_spec 移到早期資料之前（RFC 8446 附錄 D.4）
fn queue_early_data<S: Write>(
    layer: &mut HandshakeLayer<S>,
    params: &TlsClientParams,
    early: &EarlyData<'_>,
) -> Result<(), TlsError> {
    let crypto = params.settings().crypto();
    let suite = early.session.suite;
    let transcript_hash = layer.transcript_hash(crypto, suite.hash)?;
    let secret = KeySchedule::early(crypto, suite.hash, Some(&early.session.secret))?
        .derive(b"c e traffic", &transcript_hash)?;
    layer.queue_change_cipher_spec()?;
    layer
        .records_mut()
        .set_write_cipher(traffic_cipher(crypto, suite, &secret)?);
    layer.queue_application_data(early.data)
}

fn start<'a>(
    params: &'a TlsClientParams,
    early_data: &'a [u8],
    dtls: bool,
) -> Result<ClientState<'a>, TlsError> {
    type E = ClientHelloExtension;
    let settings = params.settings();
    settings.validate(dtls)?;
    let crypto = settings.crypto();
    let means = params.means();
    // DTLS 1.2 的 ClientHello 與 TLS 1.2 的相同，只多了 cookie
    let mut versions = settings.versions(dtls);
    // TLS 1.3 只能以憑證或 PSK 驗證伺服器
    if !means.certificates && !means.pre_shared_keys {
        versions.retain(|&version| version != ProtocolVersion::TLS_1_3);
    }
    let tls13 = versions.contains(&ProtocolVersion::TLS_1_3);
    let older = versions.iter().any(|&v| v != ProtocolVersion::TLS_1_3);
    let external = params.pre_shared_keys();
    if !external.iter().all(PreSharedKey::is_usable) {
        return Err(invalid_settings(
            "a pre-shared key has an empty or oversized identity or key",
        ));
    }
    #[cfg(feature = "legacy")]
    if !params
        .srp_credentials()
        .is_none_or(SrpCredentials::is_usable)
    {
        return Err(invalid_settings("the SRP identity is empty or too long"));
    }
    #[cfg(feature = "legacy")]
    let other = means.srp || settings.lists_anonymous_suite();
    #[cfg(not(feature = "legacy"))]
    let other = false;
    if params.verifier().is_none() && external.is_empty() && !other {
        return Err(invalid_settings(
            "the client has no way to authenticate the server",
        ));
    }
    let server_types = params
        .verifier()
        .map(|verifier| verifier.certificate_types());
    if server_types.is_some_and(<[_]>::is_empty) {
        return Err(invalid_settings(
            "the certificate verifier accepts no certificate type",
        ));
    }
    let suites = settings.usable_cipher_suites(&versions, means);
    if suites.is_empty() {
        return Err(invalid_settings(
            "no cipher suite fits the way the server is authenticated",
        ));
    }
    let session_key = session_key(params, dtls)?;
    let mut psks = Vec::new();
    let mut session12 = None;
    if let Some(sessions) = params.sessions() {
        if tls13 {
            let ticket = sessions.take_tls13(&session_key);
            psks.extend(ticket.map(ClientPsk::Ticket));
        }
        if older {
            session12 = sessions.take_tls12(&session_key);
        }
    }
    if tls13 {
        psks.extend(external.iter().cloned().map(ClientPsk::External));
    }
    // 沒有 suite 可以搭配的 PSK 提了也沒用；過去的 session 要以現在的設定來看仍然可信
    psks.retain(|psk| {
        let fits = suites
            .iter()
            .any(|suite| suite.is_tls13() && suite.hash == psk.hash());
        fits && match psk {
            ClientPsk::External(_) => true,
            ClientPsk::Ticket(session) => still_trusted(params, session),
        }
    });
    let cipher_suites: Vec<_> = suites.iter().map(|suite| suite.suite).collect();
    let session12 = session12.filter(|session| {
        cipher_suites.contains(&session.suite.suite)
            && versions.contains(&session.version)
            && still_trusted(params, session)
    });

    let mut extensions = Vec::new();
    let name = params.server_name();
    if name.parse::<IpAddr>().is_err() {
        // SNI 不帶結尾的點（RFC 6066 第 3 節）
        let name = ServerName::with_str(name.strip_suffix('.').unwrap_or(name))
            .map_err(|_| invalid_settings("the server name is not an ASCII DNS name"))?;
        extensions.push(E::ServerName(ServerNameList::new(vec![name])?));
    }
    let curves = suites.iter().any(|suite| suite.uses_curves());
    if older {
        extensions.push(E::ExtendedMasterSecret);
        extensions.push(E::RenegotiationInfo(Vec::new()));
        if curves {
            extensions.push(E::EcPointFormats(vec![0]));
        }
        if suites.iter().any(|suite| suite.uses_cbc()) {
            extensions.push(E::Raw {
                extension_type: ExtensionType::ENCRYPT_THEN_MAC,
                data: Vec::new(),
            });
        }
        #[cfg(feature = "legacy")]
        if let Some(credentials) = params.srp_credentials()
            && suites.iter().any(|suite| suite.uses_srp())
        {
            let mut data = Vec::new();
            put_vec8(&mut data, credentials.identity())?;
            extensions.push(E::Raw {
                extension_type: ExtensionType::SRP,
                data,
            });
        }
        if params.sessions().is_some() {
            let ticket = session12.as_ref().filter(|session| session.is_ticket);
            extensions.push(E::SessionTicket(
                ticket.map(|session| session.id.clone()).unwrap_or_default(),
            ));
        }
    }
    // 不提允許的版本用不到的群組
    let groups: Vec<_> = settings
        .groups()
        .iter()
        .copied()
        .filter(|&group| {
            #[cfg(feature = "legacy")]
            if is_dh_group(group) {
                return suites
                    .iter()
                    .any(|suite| suite.key_exchange == KeyExchange::Dhe);
            }
            curves && ((tls13 && is_tls13_group(group)) || (older && is_tls12_group(group)))
        })
        .collect();
    if !groups.is_empty() {
        extensions.push(E::SupportedGroups(groups.clone()));
    }
    // TLS 1.2 以前的用戶端不能送（RFC 5246 第 7.4.1.4.1 節）
    if !versions.iter().all(|version| version.is_below_tls12()) {
        extensions.push(E::SignatureAlgorithms(if tls13 {
            settings.signature_schemes().to_vec()
        } else {
            settings.tls12_signature_schemes()
        }));
    }
    if params
        .verifier()
        .is_some_and(CertificateVerifier::requests_ocsp_response)
    {
        extensions.push(E::StatusRequest(OcspStatusRequest::default()));
    }
    // 只有 X.509 時不必說（RFC 7250 第 4.1 節）
    let only_x509 = [CertificateType::X509];
    if let Some(types) = server_types.filter(|types| *types != only_x509) {
        extensions.push(E::ServerCertificateTypes(types.to_vec()));
    }
    let client_type = params
        .credentials()
        .map(|credentials| credentials.identity().certificate_type());
    if let Some(client_type) = client_type.filter(|&kind| kind != CertificateType::X509) {
        extensions.push(E::ClientCertificateTypes(vec![client_type]));
    }
    if dtls {
        let profiles = settings.srtp_profiles().to_vec();
        if !profiles.is_empty() {
            let mki = Vec::new();
            extensions.push(E::UseSrtp { profiles, mki });
        }
        if versions.contains(&ProtocolVersion::DTLS_1_2) {
            extensions.extend(settings.new_connection_id()?.map(E::ConnectionId));
        }
    }
    if let Some(protocols) = settings.protocols() {
        extensions.push(E::Alpn(protocols.clone()));
    }
    let mut key_shares = Vec::new();
    if tls13 {
        extensions.push(E::SupportedVersions(versions.clone()));
        // 多數伺服器還不支援後量子的群組，所以多送一把傳統的，不必為此多一次往返
        let mut candidates = groups
            .iter()
            .copied()
            .filter(|&group| is_tls13_group(group));
        let first = candidates.next();
        let classical = match first {
            Some(first) if !is_classical_group(first) => {
                candidates.find(|&group| is_classical_group(group))
            }
            _ => None,
        };
        let shares = [first, classical];
        for group in shares.into_iter().flatten() {
            key_shares.push(EphemeralKey::generate(crypto, group)?);
        }
        extensions.push(E::KeyShare(key_shares.iter().map(entry).collect()));
        // 只做同時有 ECDHE 的 PSK；沒有要用 PSK 就不說，伺服器才不會白送 ticket
        if params.sessions().is_some() || !psks.is_empty() {
            extensions.push(E::PskKeyExchangeModes(vec![PSK_DHE_KE]));
        }
        if params.allows_post_handshake_authentication() {
            extensions.push(E::PostHandshakeAuth);
        }
    }
    let early_data = match psks.first() {
        Some(ClientPsk::Ticket(session))
            if carries_early_data(settings, &cipher_suites, session, early_data) =>
        {
            extensions.push(E::EarlyData);
            Some(EarlyData {
                data: early_data,
                session: session.clone(),
            })
        }
        _ => None,
    };

    let hello = ClientHello {
        // TLS 1.3 也填 TLS 1.2（RFC 8446 第 4.1.2 節）
        legacy_version: if tls13 {
            ProtocolVersion::TLS_1_2
        } else {
            versions[0]
        },
        random: crypto.random()?,
        legacy_session_id: match &session12 {
            Some(session) if !session.is_ticket => session.id.clone(),
            // 以 ticket 恢復時，伺服器送回這個 ID 表示接受（RFC 5077 第 3.4 節）；TLS 1.3 的相容模式
            // 則要看起來像在恢復 TLS 1.2 的 session（RFC 8446 附錄 D.4）
            Some(_) => crypto.random()?.to_vec(),
            None if tls13 => crypto.random()?.to_vec(),
            None => Vec::new(),
        },
        cookie: Vec::new(),
        cipher_suites,
        legacy_compression_methods: vec![0],
        extensions: Some(extensions),
    };
    Ok(ClientState {
        params,
        hello,
        key_shares,
        session_key,
        psks,
        session12,
        early_data,
    })
}

// 放不下就整份不送。協商結果必須和當初相同，伺服器才會接受，所以至少要還提得出來
fn carries_early_data(
    settings: &TlsSettings,
    cipher_suites: &[CipherSuite],
    session: &StoredSession,
    data: &[u8],
) -> bool {
    let limit = usize::try_from(session.max_early_data).unwrap_or(usize::MAX);
    !data.is_empty()
        && data.len() <= limit
        && cipher_suites.contains(&session.suite.suite)
        && session.protocol.as_ref().is_none_or(|protocol| {
            settings
                .protocols()
                .is_some_and(|offered| offered.names().contains(protocol))
        })
}

fn session_key(params: &TlsClientParams, dtls: bool) -> Result<ClientSessionKey, TlsError> {
    let identity = params
        .credentials()
        .map(|credentials| credentials.identity().encode());
    Ok(ClientSessionKey {
        server_name: params.server_name().to_ascii_lowercase(),
        client_identity: identity
            .transpose()
            .map_err(|_| invalid_settings("the client's certificate cannot be encoded"))?
            .flatten(),
        dtls,
    })
}

// 憑證可能過期、信任錨與金鑰可能換過，所以照現在的設定重新判斷
fn still_trusted(params: &TlsClientParams, session: &StoredSession) -> bool {
    let identity = &session.peer_identity;
    let certificate = || {
        params.verifier().is_some_and(|verifier| {
            let response = session.ocsp_response.as_deref();
            identity
                .verify_server(verifier, params.server_name(), response)
                .is_ok()
        })
    };
    match &session.psk_identity {
        // RSA_PSK 的還有憑證
        Some(name) => {
            let mut keys = params.pre_shared_keys().iter();
            keys.any(|key| key.identity() == name) && (identity.is_empty() || certificate())
        }
        None => !identity.is_empty() && certificate(),
    }
}

fn entry(key: &EphemeralKey) -> KeyShareEntry {
    KeyShareEntry {
        group: key.group(),
        key_exchange: key.public().to_vec(),
    }
}

fn selected_version(
    state: &ClientState<'_>,
    hello: &ServerHello,
) -> Result<ProtocolVersion, TlsError> {
    let settings = state.params.settings();
    let mut offered = state.hello.extensions.iter().flatten();
    let offers_tls13 =
        offered.any(|extension| matches!(extension, ClientHelloExtension::SupportedVersions(_)));
    let unsupported = TlsError::fatal(
        AlertDescription::PROTOCOL_VERSION,
        "the server chose an unsupported version",
    );
    if let Some(data) = hello.extensions.get(ExtensionType::SUPPORTED_VERSIONS) {
        let mut reader = Reader::new(data);
        let version = ProtocolVersion::from_be_bytes(reader.array()?);
        reader.finish()?;
        // 只有 TLS 1.3 會用這個擴充回答（RFC 8446 第 4.2.1 節）
        if version != ProtocolVersion::TLS_1_3
            || !offers_tls13
            || hello.legacy_version != ProtocolVersion::TLS_1_2
        {
            return Err(TlsError::illegal("invalid version in supported_versions"));
        }
        if hello.session_id != state.hello.legacy_session_id {
            return Err(TlsError::illegal("the server did not echo the session ID"));
        }
        return Ok(version);
    }

    let version = hello.legacy_version;
    let dtls = state.hello.legacy_version.is_dtls();
    if version == ProtocolVersion::TLS_1_3 || version.is_dtls() != dtls || !settings.allows(version)
    {
        return Err(unsupported);
    }
    // 有沒有提過更新的；看的是提過的而不是設定，因為沒有憑證驗證器也沒有 PSK 時不會提 TLS 1.3
    let newer = offers_tls13 || state.hello.legacy_version.is_newer_than(version);
    let sentinel = &hello.random[24..];
    if newer && (sentinel == DOWNGRADE_TO_TLS12 || sentinel == DOWNGRADE_BELOW_TLS12) {
        return Err(TlsError::illegal("the connection was downgraded"));
    }
    Ok(version)
}

// 照 HelloRetryRequest 改 ClientHello（RFC 8446 第 4.1.2 與 4.1.4 節）
fn retry(state: &mut ClientState<'_>, hello: &ServerHello) -> Result<(), TlsError> {
    const ALLOWED: [ExtensionType; 3] = [
        ExtensionType::SUPPORTED_VERSIONS,
        ExtensionType::KEY_SHARE,
        ExtensionType::COOKIE,
    ];
    // cookie 是唯一可以不請自來的擴充
    let mut offered = state.offered_extensions();
    offered.push(ExtensionType::COOKIE);
    hello.extensions.check(&offered, &ALLOWED)?;

    let settings = state.params.settings();
    let mut added = Vec::new();
    if let Some(data) = hello.extensions.get(ExtensionType::KEY_SHARE) {
        let mut reader = Reader::new(data);
        let group = NamedGroup::from_be_bytes(reader.array()?);
        reader.finish()?;
        let already_sent = state.key_shares.iter().any(|key| key.group() == group);
        if already_sent || !is_tls13_group(group) || !settings.groups().contains(&group) {
            return Err(TlsError::illegal(
                "HelloRetryRequest asks for an unsuitable group",
            ));
        }
        let key = EphemeralKey::generate(settings.crypto(), group)?;
        added.push(ClientHelloExtension::KeyShare(vec![entry(&key)]));
        state.key_shares = vec![key];
    }
    if let Some(data) = hello.extensions.get(ExtensionType::COOKIE) {
        let mut reader = Reader::new(data);
        let cookie = reader.vec16()?.to_vec();
        reader.finish()?;
        if cookie.is_empty() {
            return Err(TlsError::decode("empty cookie"));
        }
        added.push(ClientHelloExtension::Cookie(cookie));
    }
    if added.is_empty() {
        return Err(TlsError::illegal(
            "HelloRetryRequest would not change the ClientHello",
        ));
    }

    let extensions = state.hello.extensions.get_or_insert_default();
    extensions.retain(|extension| extension.extension_type() != ExtensionType::EARLY_DATA);
    for extension in added {
        let same = extensions
            .iter_mut()
            .find(|old| old.extension_type() == extension.extension_type());
        match same {
            Some(old) => *old = extension,
            None => extensions.push(extension),
        }
    }
    Ok(())
}
