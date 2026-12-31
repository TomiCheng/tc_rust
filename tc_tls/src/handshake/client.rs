use std::io::{Read, Write};
use std::net::IpAddr;

use super::client12::connect12;
use super::client13::connect13;
use super::handshake_layer::HandshakeLayer;
use super::messages::{
    DOWNGRADE_BELOW_TLS12, DOWNGRADE_TO_TLS12, HELLO_RETRY_REQUEST_RANDOM, ServerHello,
};
use super::session::Session;
use crate::codec::Reader;
use crate::crypto::{CipherSuiteInfo, EphemeralKey, find_suite};
use crate::protocol::{
    AlertDescription, ClientHelloExtension, ExtensionType, HandshakeType, KeyShareEntry,
    NamedGroup, ServerName, ServerNameList,
};
use crate::tls_settings::invalid_settings;
use crate::{ClientHello, ProtocolVersion, TlsClientParams, TlsError, TlsWrite};

// 送出 ClientHello 之後的狀態，兩個版本的後續流程共用
pub(super) struct ClientState<'a> {
    pub(super) params: &'a TlsClientParams,
    pub(super) hello: ClientHello,
    pub(super) key_share: Option<EphemeralKey>,
}

impl ClientState<'_> {
    pub(super) fn offered_extensions(&self) -> Vec<ExtensionType> {
        self.hello
            .extensions
            .iter()
            .flatten()
            .map(ClientHelloExtension::extension_type)
            .collect()
    }

    fn encode_hello(&self) -> Result<Vec<u8>, TlsError> {
        let mut body = Vec::new();
        self.hello.encode(&mut body)?;
        Ok(body)
    }

    // 伺服器選的 suite 必須是提過的，而且屬於選定的版本
    fn check_suite(
        &self,
        hello: &ServerHello,
        tls13: bool,
    ) -> Result<&'static CipherSuiteInfo, TlsError> {
        find_suite(hello.cipher_suite)
            .filter(|info| {
                self.hello.cipher_suites.contains(&info.suite) && info.is_tls13() == tls13
            })
            .ok_or(TlsError::illegal(
                "the server chose a cipher suite that was not offered",
            ))
    }
}

pub(crate) fn connect<S: Read + Write>(
    layer: &mut HandshakeLayer<S>,
    params: &TlsClientParams,
) -> Result<Session, TlsError> {
    let mut state = start(params)?;
    let body = state.encode_hello()?;
    layer.queue_message(HandshakeType::CLIENT_HELLO, &body)?;
    layer.flush()?;

    let message = layer.expect_message(HandshakeType::SERVER_HELLO, false)?;
    let hello = ServerHello::decode(message.body())?;
    if selected_version(&state, &hello)? != ProtocolVersion::TLS_1_3 {
        let suite = state.check_suite(&hello, false)?;
        layer.record_message(&message);
        return connect12(layer, state, &hello, suite);
    }

    // 從這裡起，伺服器可能為了相容送 change_cipher_spec
    layer.records_mut().set_ignore_change_cipher_spec(true);
    let suite = state.check_suite(&hello, true)?;
    if hello.random != HELLO_RETRY_REQUEST_RANDOM {
        layer.record_message(&message);
        return connect13(layer, state, &hello, suite, false);
    }

    layer.replace_with_message_hash(state.params.settings().crypto(), suite.hash)?;
    layer.record_message(&message);
    retry(&mut state, &hello)?;
    let body = state.encode_hello()?;
    let compatible = !state.hello.legacy_session_id.is_empty();
    if compatible {
        layer.queue_change_cipher_spec()?;
    }
    layer.queue_message(HandshakeType::CLIENT_HELLO, &body)?;
    layer.flush()?;

    let message = layer.expect_message(HandshakeType::SERVER_HELLO, true)?;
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
    connect13(layer, state, &hello, suite, compatible)
}

fn start(params: &TlsClientParams) -> Result<ClientState<'_>, TlsError> {
    type E = ClientHelloExtension;
    let settings = params.settings();
    settings.validate()?;
    let crypto = settings.crypto();
    let tls13 = settings.allows(ProtocolVersion::TLS_1_3);
    let tls12 = settings.allows(ProtocolVersion::TLS_1_2);

    let mut extensions = Vec::new();
    let name = params.server_name();
    if name.parse::<IpAddr>().is_err() {
        // SNI 不帶結尾的點（RFC 6066 第 3 節）
        let name = ServerName::with_str(name.strip_suffix('.').unwrap_or(name))
            .map_err(|_| invalid_settings("the server name is not an ASCII DNS name"))?;
        extensions.push(E::ServerName(ServerNameList::new(vec![name])?));
    }
    if tls12 {
        extensions.push(E::ExtendedMasterSecret);
        extensions.push(E::RenegotiationInfo(Vec::new()));
        extensions.push(E::EcPointFormats(vec![0]));
    }
    extensions.push(E::SupportedGroups(settings.groups().to_vec()));
    extensions.push(E::SignatureAlgorithms(
        settings.signature_schemes().to_vec(),
    ));
    if let Some(protocols) = settings.protocols() {
        extensions.push(E::Alpn(protocols.clone()));
    }
    let mut key_share = None;
    if tls13 {
        extensions.push(E::SupportedVersions(settings.versions().to_vec()));
        let key = EphemeralKey::generate(crypto, settings.groups()[0])?;
        extensions.push(E::KeyShare(vec![entry(&key)]));
        key_share = Some(key);
    }

    let hello = ClientHello {
        legacy_version: ProtocolVersion::TLS_1_2,
        random: crypto.random()?,
        // 相容模式：看起來像在恢復 TLS 1.2 的 session（RFC 8446 附錄 D.4）
        legacy_session_id: if tls13 {
            crypto.random()?.to_vec()
        } else {
            Vec::new()
        },
        cipher_suites: settings.usable_cipher_suites(),
        legacy_compression_methods: vec![0],
        extensions: Some(extensions),
    };
    Ok(ClientState {
        params,
        hello,
        key_share,
    })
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
            || !settings.allows(version)
            || hello.legacy_version != ProtocolVersion::TLS_1_2
        {
            return Err(TlsError::illegal("invalid version in supported_versions"));
        }
        if hello.session_id != state.hello.legacy_session_id {
            return Err(TlsError::illegal("the server did not echo the session ID"));
        }
        return Ok(version);
    }

    if hello.legacy_version != ProtocolVersion::TLS_1_2
        || !settings.allows(ProtocolVersion::TLS_1_2)
    {
        return Err(unsupported);
    }
    let sentinel = &hello.random[24..];
    if settings.allows(ProtocolVersion::TLS_1_3)
        && (sentinel == DOWNGRADE_TO_TLS12 || sentinel == DOWNGRADE_BELOW_TLS12)
    {
        return Err(TlsError::illegal("the connection was downgraded"));
    }
    // 沒有 session 可以恢復，那個 ID 只是相容模式的亂數
    if !hello.session_id.is_empty() && hello.session_id == state.hello.legacy_session_id {
        return Err(TlsError::illegal(
            "the server resumed a session that does not exist",
        ));
    }
    Ok(ProtocolVersion::TLS_1_2)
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
        let already_sent = state.key_share.as_ref().map(EphemeralKey::group) == Some(group);
        if already_sent || !settings.groups().contains(&group) {
            return Err(TlsError::illegal(
                "HelloRetryRequest asks for an unsuitable group",
            ));
        }
        let key = EphemeralKey::generate(settings.crypto(), group)?;
        added.push(ClientHelloExtension::KeyShare(vec![entry(&key)]));
        state.key_share = Some(key);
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
