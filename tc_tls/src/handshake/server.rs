use std::io::{Read, Write};

use super::certificates::{key_kind, select_scheme};
use super::channel::Channel;
use super::client12::suits;
use super::dtls_layer::DtlsLayer;
use super::handshake_layer::HandshakeLayer;
use super::server12::accept12;
use super::server13::accept13;
use super::session::Session;
use super::unfinished::Unfinished;
#[cfg(feature = "legacy")]
use crate::crypto::IMPLIED_SCHEMES;
use crate::crypto::{CipherSuiteInfo, KeyKind, SuiteAuthentication};
use crate::protocol::{
    AlertDescription, ClientHelloExtension, ExtensionType, HandshakeType, NameType, NamedGroup,
    OfferedPsks, ProtocolName, SignatureScheme,
};
use crate::sessions::StoredSession;
use crate::tls_settings::invalid_settings;
use crate::verifier::matches_host;
use crate::{
    CipherSuite, ClientHello, DatagramTransport, ProtocolVersion, TlsCredentials, TlsError,
    TlsRead, TlsServerParams,
};

pub(crate) async fn accept<S: Read + Write>(
    layer: &mut HandshakeLayer<S>,
    params: &TlsServerParams,
) -> Result<(Session, Option<Unfinished>), TlsError> {
    check_params(params, false)?;
    let message = layer
        .expect_message(HandshakeType::CLIENT_HELLO, false)
        .await?;
    let hello = read_client_hello(message.body())?;
    let version = select_version(params, &hello, false)?;
    layer.record_message(&message);
    if version == ProtocolVersion::TLS_1_3 {
        let (session, unfinished) = accept13(layer, params, hello).await?;
        Ok((session, Some(unfinished)))
    } else {
        layer.set_version(version);
        Ok((accept12(layer, params, &hello).await?, None))
    }
}

pub(crate) async fn accept_dtls<T: DatagramTransport>(
    layer: &mut DtlsLayer<T>,
    params: &TlsServerParams,
) -> Result<Session, TlsError> {
    check_params(params, true)?;
    let message = layer.expect_message(HandshakeType::CLIENT_HELLO).await?;
    let hello = read_client_hello(message.body())?;
    let version = select_version(params, &hello, true)?;
    layer.set_version(version);
    layer.record_message(&message);
    accept12(layer, params, &hello).await
}

fn check_params(params: &TlsServerParams, dtls: bool) -> Result<(), TlsError> {
    params.settings().validate(dtls)?;
    if params
        .credentials()
        .iter()
        .any(|credentials| key_kind(credentials).is_none())
    {
        return Err(invalid_settings(
            "the server has credentials with an unsupported key",
        ));
    }
    #[cfg(feature = "legacy")]
    if let Some(srp) = params.srp()
        && srp.decoy_seed.is_empty()
    {
        return Err(invalid_settings(
            "the seed for unknown SRP identities is empty",
        ));
    }
    #[cfg(feature = "legacy")]
    let other = params.srp().is_some() || params.settings().lists_anonymous_suite();
    #[cfg(not(feature = "legacy"))]
    let other = false;
    if params.credentials().is_empty() && params.pre_shared_keys().is_none() && !other {
        return Err(invalid_settings(
            "the server needs credentials or pre-shared keys",
        ));
    }
    Ok(())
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
    // binder 涵蓋它之前的全部，所以它必須在最後（RFC 8446 第 4.2.11 節）
    if seen.contains(&ExtensionType::PRE_SHARED_KEY)
        && seen.last() != Some(&ExtensionType::PRE_SHARED_KEY)
    {
        return Err(TlsError::illegal(
            "pre_shared_key is not the last extension",
        ));
    }
    Ok(hello)
}

fn select_version(
    params: &TlsServerParams,
    hello: &ClientHello,
    dtls: bool,
) -> Result<ProtocolVersion, TlsError> {
    let versions = params.settings().versions(dtls);
    let legacy = hello.legacy_version;
    let version = versions
        .iter()
        .copied()
        .find(|&version| match Offer::new(hello).versions() {
            Some(offered) => offered.contains(&version) && legacy.is_dtls() == dtls,
            // 沒有 supported_versions 就是 TLS 1.2 以下的用戶端，legacy_version 是它的上限
            None => {
                version != ProtocolVersion::TLS_1_3
                    && legacy.is_dtls() == dtls
                    && !version.is_newer_than(legacy)
            }
        })
        .ok_or(TlsError::fatal(
            AlertDescription::PROTOCOL_VERSION,
            "no common protocol version",
        ))?;
    // RFC 7507：用戶端說這是降版重試，但其實可以談到更高的版本
    if hello
        .cipher_suites
        .contains(&CipherSuite::TLS_FALLBACK_SCSV)
        && versions.iter().any(|other| other.is_newer_than(version))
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

    pub(super) fn wants_ocsp_response(self) -> bool {
        self.find(|extension| {
            matches!(extension, ClientHelloExtension::StatusRequest(_)).then_some(())
        })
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

    // 用戶端驗得了的身分，憑證名稱符合 SNI 的優先；原始公鑰沒有名稱，一律算符合。
    // 不簽章的金鑰交換沒有簽章演算法
    pub(super) fn select_credentials<'p>(
        self,
        params: &'p TlsServerParams,
        server_name: Option<&str>,
        suite: &CipherSuiteInfo,
        version: ProtocolVersion,
    ) -> Option<(&'p TlsCredentials, Option<SignatureScheme>)> {
        let accepted = self.accepted_schemes(version);
        let types = self.server_certificate_types();
        let mut usable = params.credentials().iter().filter_map(|credentials| {
            if !types.contains(&credentials.identity().certificate_type()) {
                return None;
            }
            let kind = key_kind(credentials)?;
            if !suits(kind, suite) || !self.takes_curve(kind, suite) {
                return None;
            }
            if !suite.is_signed() {
                return Some((credentials, None));
            }
            let scheme = select_scheme(credentials, params.settings(), accepted?, version)?;
            Some((credentials, Some(scheme)))
        });
        let first = usable.next()?;
        let matches = |credentials: &TlsCredentials| {
            let certificate = credentials.chain().first();
            server_name.is_none_or(|name| {
                certificate.is_none_or(|certificate| matches_host(certificate, name))
            })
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

    // 用戶端驗得了的簽章演算法。TLS 1.2 沒有說就是 SHA-1 的（RFC 5246 第 7.4.1.4.1 節）
    fn accepted_schemes(self, version: ProtocolVersion) -> Option<&'a [SignatureScheme]> {
        #[cfg(feature = "legacy")]
        {
            const SHA1: &[SignatureScheme] = &[
                SignatureScheme::RSA_PKCS1_SHA1,
                SignatureScheme::ECDSA_SHA1,
                SignatureScheme::DSA_SHA1,
            ];
            if version.is_below_tls12() {
                return Some(&IMPLIED_SCHEMES);
            }
            if version != ProtocolVersion::TLS_1_3 {
                return self.schemes().or(Some(SHA1));
            }
        }
        let _ = version;
        self.schemes()
    }

    // 選不出身分的原因
    pub(super) fn no_credentials(self, params: &TlsServerParams) -> TlsError {
        let types = self.server_certificate_types();
        let mut credentials = params.credentials().iter();
        if params.credentials().is_empty()
            || credentials.any(|one| types.contains(&one.identity().certificate_type()))
        {
            return TlsError::failure("no common cipher suite and way to authenticate");
        }
        TlsError::fatal(
            AlertDescription::UNSUPPORTED_CERTIFICATE,
            "the client takes no certificate type that the server has",
        )
    }

    // TLS 1.2 的 supported_groups 也限制 ECDSA 憑證的曲線（RFC 8422 第 5.1 節）
    fn takes_curve(self, kind: KeyKind, suite: &CipherSuiteInfo) -> bool {
        match kind {
            KeyKind::Ec(curve)
                if suite.authentication == SuiteAuthentication::Ecdsa
                    || suite.uses_static_ecdh() =>
            {
                curve
                    .and_then(|curve| curve.group(false))
                    .is_some_and(|curve| self.groups().is_none_or(|groups| groups.contains(&curve)))
            }
            _ => true,
        }
    }

    pub(super) fn psks(self) -> Option<&'a OfferedPsks> {
        self.find(|extension| match extension {
            ClientHelloExtension::PreSharedKey(offer) => Some(offer),
            _ => None,
        })
    }

    pub(super) fn psk_modes(self) -> Option<&'a [u8]> {
        self.find(|extension| match extension {
            ClientHelloExtension::PskKeyExchangeModes(modes) => Some(modes.as_slice()),
            _ => None,
        })
    }

    // 選定的版本裡兩邊都支援的 cipher suite，依伺服器的偏好
    pub(super) fn common_suites(
        self,
        params: &TlsServerParams,
        version: ProtocolVersion,
    ) -> Vec<&'static CipherSuiteInfo> {
        params
            .settings()
            .usable_cipher_suites(&[version], params.means())
            .into_iter()
            .filter(|suite| self.0.cipher_suites.contains(&suite.suite))
            .collect()
    }
}

// 恢復之前以現在的設定重新檢查用戶端的身分：憑證可能過期、金鑰可能撤掉、設定可能變嚴
pub(super) fn still_trusted(params: &TlsServerParams, session: &StoredSession) -> bool {
    if let Some(identity) = &session.psk_identity {
        return params
            .pre_shared_keys()
            .is_some_and(|keys| keys.find(identity).is_some());
    }
    if session.peer_identity.is_empty() {
        return !params.is_client_certificate_required();
    }
    params
        .client_verifier()
        .is_some_and(|verifier| session.peer_identity.verify_client(verifier).is_ok())
}
