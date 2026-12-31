use std::io;

use crate::crypto::{
    SuiteAuthentication, TlsCrypto, find_suite, is_supported_group, is_supported_scheme,
    is_tls12_group, is_tls12_scheme,
};
use crate::protocol::{NamedGroup, ProtocolNameList, SignatureScheme};
use crate::{CipherSuite, ProtocolVersion, TlsError};

/// 兩端共通的協商設定。每份清單都依偏好排序。
///
/// 這裡只存值，不檢查；認不得或互相矛盾的設定在握手開始時才回報 `InvalidInput`。
#[derive(Clone)]
pub struct TlsSettings {
    crypto: TlsCrypto,
    versions: Vec<ProtocolVersion>,
    cipher_suites: Vec<CipherSuite>,
    groups: Vec<NamedGroup>,
    signature_schemes: Vec<SignatureScheme>,
    protocols: Option<ProtocolNameList>,
}

impl Default for TlsSettings {
    // TLS 1.3 與 1.2，加上所有支援的簽章演算法（後量子的優先）、傳統的群組與 X25519MLKEM768，
    // 以及 CCM 以外的 cipher suite
    fn default() -> Self {
        Self {
            crypto: TlsCrypto::default(),
            versions: vec![ProtocolVersion::TLS_1_3, ProtocolVersion::TLS_1_2],
            cipher_suites: vec![
                CipherSuite::TLS_AES_128_GCM_SHA256,
                CipherSuite::TLS_AES_256_GCM_SHA384,
                CipherSuite::TLS_CHACHA20_POLY1305_SHA256,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
                CipherSuite::TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256,
                CipherSuite::TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384,
                CipherSuite::TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256,
            ],
            groups: vec![
                NamedGroup::X25519_MLKEM768,
                NamedGroup::X25519,
                NamedGroup::SECP256R1,
                NamedGroup::X448,
                NamedGroup::SECP384R1,
                NamedGroup::SECP521R1,
            ],
            signature_schemes: vec![
                SignatureScheme::MLDSA65,
                SignatureScheme::MLDSA87,
                SignatureScheme::MLDSA44,
                SignatureScheme::ECDSA_SECP256R1_SHA256,
                SignatureScheme::ED25519,
                SignatureScheme::ECDSA_SECP384R1_SHA384,
                SignatureScheme::ECDSA_SECP521R1_SHA512,
                SignatureScheme::ED448,
                SignatureScheme::RSA_PSS_RSAE_SHA256,
                SignatureScheme::RSA_PSS_RSAE_SHA384,
                SignatureScheme::RSA_PSS_RSAE_SHA512,
                SignatureScheme::RSA_PSS_PSS_SHA256,
                SignatureScheme::RSA_PSS_PSS_SHA384,
                SignatureScheme::RSA_PSS_PSS_SHA512,
                SignatureScheme::RSA_PKCS1_SHA256,
                SignatureScheme::RSA_PKCS1_SHA384,
                SignatureScheme::RSA_PKCS1_SHA512,
            ],
            protocols: None,
        }
    }
}

impl TlsSettings {
    /// 換掉演算法與 X.509 操作。常數時間。
    pub fn with_crypto(mut self, crypto: TlsCrypto) -> Self {
        self.crypto = crypto;
        self
    }

    /// 允許的版本，只能是 TLS 1.3 與 TLS 1.2。常數時間。
    pub fn with_versions(mut self, versions: Vec<ProtocolVersion>) -> Self {
        self.versions = versions;
        self
    }

    /// 允許的 cipher suite；只支援以 AEAD 加密、並有前向保密的。常數時間。
    pub fn with_cipher_suites(mut self, cipher_suites: Vec<CipherSuite>) -> Self {
        self.cipher_suites = cipher_suites;
        self
    }

    /// 允許的金鑰交換群組。含 ML-KEM 的群組只用在 TLS 1.3，允許 TLS 1.2 時至少還要有一個傳統的。
    ///
    /// 用戶端一開始只送第一個群組的公鑰；第一個含 ML-KEM 時，再送第一個傳統的。含 ML-KEM 的公鑰超過
    /// 1 KB，ClientHello 會跨過一個 TCP 封包，有些舊的網路設備處理不了。常數時間。
    pub fn with_groups(mut self, groups: Vec<NamedGroup>) -> Self {
        self.groups = groups;
        self
    }

    /// 簽章與驗章時允許的演算法。ML-DSA 只用在 TLS 1.3，允許 TLS 1.2 時至少還要有一個傳統的。
    ///
    /// 要求對方一定以 ML-DSA 證明身分，就只列 ML-DSA 並只允許 TLS 1.3。這只管握手的簽章，憑證鏈上的簽章
    /// 由憑證驗證器決定。常數時間。
    pub fn with_signature_schemes(mut self, signature_schemes: Vec<SignatureScheme>) -> Self {
        self.signature_schemes = signature_schemes;
        self
    }

    /// 以 ALPN 協商的應用協定。伺服器設了而用戶端提的沒有一個相符時，握手失敗。常數時間。
    pub fn with_protocols(mut self, protocols: ProtocolNameList) -> Self {
        self.protocols = Some(protocols);
        self
    }

    pub(crate) fn crypto(&self) -> &TlsCrypto {
        &self.crypto
    }

    pub(crate) fn groups(&self) -> &[NamedGroup] {
        &self.groups
    }

    pub(crate) fn versions(&self) -> &[ProtocolVersion] {
        &self.versions
    }

    pub(crate) fn signature_schemes(&self) -> &[SignatureScheme] {
        &self.signature_schemes
    }

    pub(crate) fn tls12_signature_schemes(&self) -> Vec<SignatureScheme> {
        let schemes = self.signature_schemes.iter().copied();
        schemes.filter(|&scheme| is_tls12_scheme(scheme)).collect()
    }

    pub(crate) fn protocols(&self) -> Option<&ProtocolNameList> {
        self.protocols.as_ref()
    }

    pub(crate) fn allows(&self, version: ProtocolVersion) -> bool {
        self.versions.contains(&version)
    }

    // 允許的版本用得到的 cipher suite。TLS 1.2 的 suite 決定了身分驗證的方式，兩邊都要有對應的東西才行；
    // TLS 1.3 的不決定
    pub(crate) fn usable_cipher_suites(&self, certificates: bool, psk: bool) -> Vec<CipherSuite> {
        let usable = |suite: &CipherSuite| {
            find_suite(*suite).is_some_and(|info| match info.authentication {
                SuiteAuthentication::Any => self.allows(ProtocolVersion::TLS_1_3),
                SuiteAuthentication::Psk => psk && self.allows(ProtocolVersion::TLS_1_2),
                _ => certificates && self.allows(ProtocolVersion::TLS_1_2),
            })
        };
        self.cipher_suites.iter().copied().filter(usable).collect()
    }

    pub(crate) fn validate(&self) -> Result<(), TlsError> {
        let supported = [ProtocolVersion::TLS_1_2, ProtocolVersion::TLS_1_3];
        let problem = if self.versions.is_empty()
            || !self.versions.iter().all(|value| supported.contains(value))
        {
            "only TLS 1.2 and TLS 1.3 are supported"
        } else if !self
            .cipher_suites
            .iter()
            .all(|&suite| find_suite(suite).is_some())
        {
            "unsupported cipher suite in the settings"
        } else if self.versions.iter().any(|&version| {
            let tls13 = version == ProtocolVersion::TLS_1_3;
            !self
                .cipher_suites
                .iter()
                .any(|&suite| find_suite(suite).is_some_and(|info| info.is_tls13() == tls13))
        }) {
            "a version in the settings has no cipher suite"
        } else if self.groups.is_empty()
            || !self.groups.iter().all(|&group| is_supported_group(group))
        {
            "unsupported or missing key exchange group in the settings"
        } else if self.allows(ProtocolVersion::TLS_1_2)
            && !self.groups.iter().any(|&group| is_tls12_group(group))
        {
            "TLS 1.2 in the settings has no key exchange group"
        } else if self.signature_schemes.is_empty()
            || !self
                .signature_schemes
                .iter()
                .all(|&scheme| is_supported_scheme(scheme))
        {
            "unsupported or missing signature scheme in the settings"
        } else if self.allows(ProtocolVersion::TLS_1_2) && self.tls12_signature_schemes().is_empty()
        {
            "TLS 1.2 in the settings has no signature scheme"
        } else {
            return Ok(());
        };
        Err(invalid_settings(problem))
    }
}

// 設定錯誤是呼叫者的事，不送警示給對方
pub(crate) fn invalid_settings(message: &'static str) -> TlsError {
    TlsError::Io(io::Error::new(io::ErrorKind::InvalidInput, message))
}
