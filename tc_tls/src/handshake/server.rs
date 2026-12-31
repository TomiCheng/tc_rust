use std::io::{Read, Write};

use super::certificates::{key_kind, select_scheme};
use super::client12::suits;
use super::handshake_layer::HandshakeLayer;
use super::server12::accept12;
use super::server13::accept13;
use super::session::Session;
use crate::crypto::{CipherSuiteInfo, KeyKind, SuiteAuthentication, find_suite};
use crate::protocol::{
    AlertDescription, ClientHelloExtension, ExtensionType, HandshakeType, NameType, NamedGroup,
    ProtocolName, SignatureScheme,
};
use crate::tls_settings::invalid_settings;
use crate::verifier::matches_host;
use crate::{
    CipherSuite, ClientHello, ProtocolVersion, TlsCredentials, TlsError, TlsRead, TlsServerParams,
};

pub(crate) fn accept<S: Read + Write>(
    layer: &mut HandshakeLayer<S>,
    params: &TlsServerParams,
) -> Result<Session, TlsError> {
    let settings = params.settings();
    settings.validate()?;
    if params
        .credentials()
        .iter()
        .any(|credentials| key_kind(credentials).is_none())
        || params.credentials().is_empty()
    {
        return Err(invalid_settings(
            "the server needs credentials with a supported key",
        ));
    }

    let message = layer.expect_message(HandshakeType::CLIENT_HELLO, false)?;
    let hello = read_client_hello(message.body())?;
    let version = select_version(params, &hello)?;
    layer.record_message(&message);
    if version == ProtocolVersion::TLS_1_3 {
        accept13(layer, params, hello)
    } else {
        accept12(layer, params, &hello)
    }
}

pub(super) fn read_client_hello(body: &[u8]) -> Result<ClientHello, TlsError> {
    let mut body = body;
    let hello = ClientHello::decode(&mut body).map_err(|error| {
        TlsError::fatal_with_source(
            AlertDescription::DECODE_ERROR,
            "malformed ClientHello",
            error,
        )
    })?;
    let mut seen: Vec<ExtensionType> = Vec::new();
    for extension in hello.extensions.iter().flatten() {
        let extension_type = extension.extension_type();
        if seen.contains(&extension_type) {
            return Err(TlsError::illegal("duplicate extension"));
        }
        seen.push(extension_type);
    }
    Ok(hello)
}

fn select_version(
    params: &TlsServerParams,
    hello: &ClientHello,
) -> Result<ProtocolVersion, TlsError> {
    let settings = params.settings();
    let offered = Offer::new(hello).versions();
    let version = match offered {
        Some(offered) => settings
            .versions()
            .iter()
            .copied()
            .find(|version| offered.contains(version)),
        // 沒有 supported_versions 就是 TLS 1.2 以下的用戶端，legacy_version 是它的上限
        None => Some(ProtocolVersion::TLS_1_2).filter(|&version| {
            settings.allows(version) && hello.legacy_version.as_u16() >= version.as_u16()
        }),
    }
    .ok_or(TlsError::fatal(
        AlertDescription::PROTOCOL_VERSION,
        "no common protocol version",
    ))?;
    // RFC 7507：用戶端說這是降版重試，但其實可以談到更高的版本
    if hello
        .cipher_suites
        .contains(&CipherSuite::TLS_FALLBACK_SCSV)
        && version == ProtocolVersion::TLS_1_2
        && settings.allows(ProtocolVersion::TLS_1_3)
    {
        return Err(TlsError::fatal(
            AlertDescription::INAPPROPRIATE_FALLBACK,
            "inappropriate version fallback",
        ));
    }
    Ok(version)
}

// 從 ClientHello 取出各個擴充
#[derive(Clone, Copy)]
pub(super) struct Offer<'a>(&'a ClientHello);

impl<'a> Offer<'a> {
    pub(super) fn new(hello: &'a ClientHello) -> Self {
        Self(hello)
    }

    pub(super) fn find<T>(
        self,
        select: impl Fn(&'a ClientHelloExtension) -> Option<T>,
    ) -> Option<T> {
        self.0.extensions.iter().flatten().find_map(select)
    }

    pub(super) fn has(self, extension_type: ExtensionType) -> bool {
        self.find(|extension| (extension.extension_type() == extension_type).then_some(()))
            .is_some()
    }

    fn versions(self) -> Option<&'a [ProtocolVersion]> {
        self.find(|extension| match extension {
            ClientHelloExtension::SupportedVersions(versions) => Some(versions.as_slice()),
            _ => None,
        })
    }

    pub(super) fn groups(self) -> Option<&'a [NamedGroup]> {
        self.find(|extension| match extension {
            ClientHelloExtension::SupportedGroups(groups) => Some(groups.as_slice()),
            _ => None,
        })
    }

    pub(super) fn schemes(self) -> Option<&'a [SignatureScheme]> {
        self.find(|extension| match extension {
            ClientHelloExtension::SignatureAlgorithms(schemes) => Some(schemes.as_slice()),
            _ => None,
        })
    }

    pub(super) fn server_name(self) -> Result<Option<String>, TlsError> {
        let names = self.find(|extension| match extension {
            ClientHelloExtension::ServerName(names) => Some(names.names()),
            _ => None,
        });
        let Some(name) = names
            .into_iter()
            .flatten()
            .find(|name| name.name_type() == NameType::HOST_NAME)
        else {
            return Ok(None);
        };
        std::str::from_utf8(name.name_data())
            .ok()
            .filter(|name| name.is_ascii())
            .map(|name| Some(name.to_owned()))
            .ok_or(TlsError::illegal("the server name is not ASCII"))
    }

    // 依伺服器的偏好選應用協定（RFC 7301 第 3.2 節）
    pub(super) fn select_protocol(
        self,
        params: &TlsServerParams,
    ) -> Result<Option<ProtocolName>, TlsError> {
        let offered = self.find(|extension| match extension {
            ClientHelloExtension::Alpn(protocols) => Some(protocols.names()),
            _ => None,
        });
        let (Some(offered), Some(supported)) = (offered, params.settings().protocols()) else {
            return Ok(None);
        };
        supported
            .names()
            .iter()
            .find(|name| offered.contains(name))
            .map(|name| Some(name.clone()))
            .ok_or(TlsError::fatal(
                AlertDescription::NO_APPLICATION_PROTOCOL,
                "no common application protocol",
            ))
    }

    // 用戶端驗得了的身分，憑證名稱符合 SNI 的優先
    pub(super) fn select_credentials<'p>(
        self,
        params: &'p TlsServerParams,
        server_name: Option<&str>,
        suite: &CipherSuiteInfo,
    ) -> Option<(&'p TlsCredentials, SignatureScheme)> {
        let accepted = self.schemes()?;
        let mut usable = params.credentials().iter().filter_map(|credentials| {
            let kind = key_kind(credentials)?;
            if !suits(kind, suite.authentication) || !self.takes_curve(kind, suite) {
                return None;
            }
            let scheme = select_scheme(credentials, params.settings(), accepted, suite.is_tls13())?;
            Some((credentials, scheme))
        });
        let first = usable.next()?;
        let matches = |credentials: &TlsCredentials| {
            server_name.is_none_or(|name| matches_host(&credentials.chain()[0], name))
        };
        if matches(first.0) {
            return Some(first);
        }
        Some(
            usable
                .find(|(credentials, _)| matches(credentials))
                .unwrap_or(first),
        )
    }

    // TLS 1.2 的 supported_groups 也限制 ECDSA 憑證的曲線（RFC 8422 第 5.1 節）
    fn takes_curve(self, kind: KeyKind, suite: &CipherSuiteInfo) -> bool {
        match kind {
            KeyKind::Ec(curve) if suite.authentication == SuiteAuthentication::Ecdsa => curve
                .is_some_and(|curve| self.groups().is_none_or(|groups| groups.contains(&curve))),
            _ => true,
        }
    }

    // 依伺服器的偏好選 cipher suite 與身分
    pub(super) fn select_suite<'p>(
        self,
        params: &'p TlsServerParams,
        server_name: Option<&str>,
        tls13: bool,
    ) -> Result<Selection<'p>, TlsError> {
        params
            .settings()
            .usable_cipher_suites()
            .into_iter()
            .filter(|suite| self.0.cipher_suites.contains(suite))
            .filter_map(find_suite)
            .filter(|suite| suite.is_tls13() == tls13)
            .find_map(|suite| {
                let (credentials, scheme) = self.select_credentials(params, server_name, suite)?;
                Some(Selection {
                    suite,
                    credentials,
                    scheme,
                })
            })
            .ok_or(TlsError::failure(
                "no common cipher suite and signature algorithm",
            ))
    }
}

pub(super) struct Selection<'p> {
    pub(super) suite: &'static CipherSuiteInfo,
    pub(super) credentials: &'p TlsCredentials,
    pub(super) scheme: SignatureScheme,
}
