use std::io;
use std::time::Duration;

#[cfg(feature = "legacy")]
use crate::crypto::is_dh_group;
use crate::crypto::{
    CipherSuiteInfo, TlsCrypto, find_suite, is_supported_group, is_supported_scheme,
    is_tls12_group, is_tls12_scheme, is_tls13_group,
};
use crate::protocol::{NamedGroup, ProtocolNameList, SignatureScheme, SrtpProtectionProfile};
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
    dtls_resend_timeout: Duration,
    dtls_handshake_timeout: Option<Duration>,
    srtp_profiles: Vec<SrtpProtectionProfile>,
    max_certificate_chain_length: usize,
    dtls_connection_id_len: Option<u8>,
    #[cfg(feature = "legacy")]
    min_dh_prime_bits: u32,
}

// 一方有哪些東西可以用來證明身分，決定了哪些 cipher suite 用得上
#[derive(Clone, Copy)]
pub(crate) struct Means {
    pub(crate) certificates: bool,
    pub(crate) pre_shared_keys: bool,
    #[cfg(feature = "legacy")]
    pub(crate) srp: bool,
    #[cfg(feature = "legacy")]
    pub(crate) anonymous: bool,
}

impl Means {
    // TLS 1.3 的 suite 不決定，要憑證還是 PSK 另外談
    fn cover(self, suite: &CipherSuiteInfo) -> bool {
        if suite.is_tls13() {
            return self.certificates || self.pre_shared_keys;
        }
        #[cfg(feature = "legacy")]
        if (suite.uses_srp() && !self.srp) || (suite.is_anonymous() && !self.anonymous) {
            return false;
        }
        (self.certificates || !suite.needs_certificate())
            && (self.pre_shared_keys || !suite.uses_psk())
    }
}

// 一份 32 位元組的亂數就夠
const MAX_CONNECTION_ID: u8 = 32;

impl Default for TlsSettings {
    // TLS 1.3、TLS 1.2 與 DTLS 1.2，加上 X25519MLKEM768 與常用的傳統群組、ML-DSA 與傳統的簽章演算法，
    // 以及 CCM 以外的 cipher suite。Brainpool、國密與 SLH-DSA 要自己列出來
    fn default() -> Self {
        Self {
            crypto: TlsCrypto::default(),
            versions: vec![
                ProtocolVersion::TLS_1_3,
                ProtocolVersion::TLS_1_2,
                ProtocolVersion::DTLS_1_2,
            ],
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
            dtls_resend_timeout: Duration::from_secs(1),
            dtls_handshake_timeout: Some(Duration::from_secs(60)),
            srtp_profiles: Vec::new(),
            // 和 Bouncy Castle 的預設相同
            max_certificate_chain_length: 10,
            dtls_connection_id_len: None,
            #[cfg(feature = "legacy")]
            min_dh_prime_bits: 2048,
        }
    }
}

impl TlsSettings {
    /// 換掉演算法與 X.509 操作。常數時間。
    pub fn with_crypto(mut self, crypto: TlsCrypto) -> Self {
        self.crypto = crypto;
        self
    }

    /// 允許的版本，只能是 TLS 1.3、TLS 1.2 與 DTLS 1.2；一律選兩邊都有的最新版本，與順序無關。
    ///
    /// 開了 `legacy` feature 還可以列 TLS 1.0、TLS 1.1 與 DTLS 1.0，並搭配
    /// [`with_cipher_suites`](Self::with_cipher_suites) 裡它們能用的 suite。它們的握手以 MD5 與 SHA-1 保護，
    /// 已經由 RFC 8996 廢止，只該用在換不掉的舊系統。
    ///
    /// TLS 與 DTLS 的連線各自只看適用的，一個都沒有就不能握手。常數時間。
    pub fn with_versions(mut self, versions: Vec<ProtocolVersion>) -> Self {
        self.versions = versions;
        self
    }

    /// 允許的 cipher suite；只支援以 AEAD 加密、並有前向保密的。
    ///
    /// 開了 `legacy` feature 還可以列舊的：CBC、DHE、RSA 金鑰傳輸、靜態 ECDH、各種 PSK、SRP 與匿名的，加密
    /// 包括 3DES、Camellia、ARIA 與 SEED。沒有列出來就不會用。名稱裡有 `anon` 的**完全不驗證對方**，任何人都能
    /// 冒充，列了就可能被選中。
    ///
    /// 國密的 `TLS_SM4_GCM_SM3` 與 `TLS_SM4_CCM_SM3`（RFC 8998）不在預設裡，原本就要和
    /// [`NamedGroup::CURVE_SM2`] 與 [`SignatureScheme::SM2SIG_SM3`] 整組使用。這裡不強制：要符合規範，就
    /// 三份清單都只列國密的，並只允許 TLS 1.3。常數時間。
    pub fn with_cipher_suites(mut self, cipher_suites: Vec<CipherSuite>) -> Self {
        self.cipher_suites = cipher_suites;
        self
    }

    /// 允許的金鑰交換群組。含 ML-KEM 的群組只用在 TLS 1.3，允許 TLS 1.2 時至少還要有一個傳統的。
    ///
    /// 用戶端一開始只送第一個群組的公鑰；第一個含 ML-KEM 時，再送第一個傳統的。含 ML-KEM 的公鑰超過
    /// 1 KB，ClientHello 會跨過一個 TCP 封包，有些舊的網路設備處理不了。
    ///
    /// Brainpool 與國密的曲線不在預設裡。Brainpool 在 TLS 1.2 與 1.3 的代碼不同，兩個版本都要用就兩個都列；
    /// 每個允許的版本至少要有一個能用的群組。開了 `legacy` feature 還可以列 `FFDHE2048` 之類的有限體群組，
    /// 給 DHE 的 cipher suite 用。常數時間。
    pub fn with_groups(mut self, groups: Vec<NamedGroup>) -> Self {
        self.groups = groups;
        self
    }

    /// 簽章與驗章時允許的演算法。ML-DSA 與 SLH-DSA 只用在 TLS 1.3，允許 TLS 1.2 時至少還要有一個傳統的。
    ///
    /// SLH-DSA 不在預設裡：它的安全只靠 hash，代價是一個簽章就有 8 到 50 KB，名稱結尾是 s 的簽章又要花上
    /// 幾百毫秒以上。Brainpool 與國密的演算法也不在預設裡。
    ///
    /// 要求對方一定以 ML-DSA 證明身分，就只列 ML-DSA 並只允許 TLS 1.3。這只管握手的簽章，憑證鏈上的簽章
    /// 由憑證驗證器決定。開了 `legacy` feature 還可以列 SHA-1 與 DSA 的，給 TLS 1.2 用；更舊的版本固定用 MD5
    /// 與 SHA-1，不看這份清單。常數時間。
    pub fn with_signature_schemes(mut self, signature_schemes: Vec<SignatureScheme>) -> Self {
        self.signature_schemes = signature_schemes;
        self
    }

    /// 以 ALPN 協商的應用協定。伺服器設了而用戶端提的沒有一個相符時，握手失敗。常數時間。
    pub fn with_protocols(mut self, protocols: ProtocolNameList) -> Self {
        self.protocols = Some(protocols);
        self
    }

    /// DTLS 握手的訊息多久沒有回應就重送，預設一秒（RFC 6347 第 4.2.4.1 節）；之後每次加倍，最多 60 秒。
    ///
    /// 短於往返時間會白白重送。常數時間。
    pub fn with_dtls_resend_timeout(mut self, timeout: Duration) -> Self {
        self.dtls_resend_timeout = timeout;
        self
    }

    /// DTLS 的握手最久能花多少時間，預設 60 秒，超過是 `TimedOut`；`None` 沒有上限。
    ///
    /// 對方消失時 UDP 看不出來，沒有上限就會一直等下去。TLS 的握手以底層傳輸的逾時限制。常數時間。
    pub fn with_dtls_handshake_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.dtls_handshake_timeout = timeout;
        self
    }

    /// 以 DTLS 握手替 SRTP 協商金鑰（DTLS-SRTP，RFC 5764），只用在 DTLS；預設沒有。
    ///
    /// 沒有共同的保護方式時連線照樣成立，所以兩邊都要看
    /// [`DtlsTransport::srtp_protection_profile`](crate::DtlsTransport::srtp_protection_profile)。不支援
    /// MKI。常數時間。
    pub fn with_srtp_protection_profiles(mut self, profiles: Vec<SrtpProtectionProfile>) -> Self {
        self.srtp_profiles = profiles;
        self
    }

    /// 對方的憑證鏈最多幾張，連同它自己的那張，預設 10；超過的握手失敗。
    ///
    /// 沒有上限的話，對方可以用一大串假的憑證讓這邊做很久的驗證。常數時間。
    pub fn with_max_certificate_chain_length(mut self, length: usize) -> Self {
        self.max_certificate_chain_length = length;
        self
    }

    pub(crate) fn max_certificate_chain_length(&self) -> usize {
        self.max_certificate_chain_length
    }

    /// 協商 DTLS 的 connection ID（RFC 9146），並請對方在每筆記錄帶上這麼長的編號，每條連線各自隨機。
    ///
    /// 用戶端換了位址，例如 NAT 重新對應之後，伺服器以編號而不是來源位址就能認出連線。需要認出對方的那一邊
    /// 給長度，伺服器同時服務很多連線時至少 8；另一邊給 0，表示願意帶對方的編號，自己不需要。預設不協商，
    /// 兩邊都設定才有；最長 32，再長在握手開始時回報 `InvalidInput`。常數時間。
    pub fn with_dtls_connection_id(mut self, len: u8) -> Self {
        self.dtls_connection_id_len = Some(len);
        self
    }

    /// DHE 與 SRP 的質數至少要有多少位元，預設 2048；舊伺服器常用 1024，已經擋不住有資源的對手。
    ///
    /// 用戶端用來檢查伺服器給的群組。伺服器自己的 DHE 群組在 [`with_groups`](Self::with_groups) 以
    /// [`NamedGroup::FFDHE2048`] 等列出，沒有列就用它。超過 8192 位元的一律拒絕。
    /// 伺服器自己編的群組只看得出大小，看不出質數是不是真的。常數時間。
    #[cfg(feature = "legacy")]
    pub fn with_min_dh_prime_bits(mut self, bits: u32) -> Self {
        self.min_dh_prime_bits = bits;
        self
    }

    #[cfg(feature = "legacy")]
    pub(crate) fn min_dh_prime_bits(&self) -> u32 {
        self.min_dh_prime_bits
    }

    #[cfg(feature = "legacy")]
    pub(crate) fn lists_anonymous_suite(&self) -> bool {
        self.suites().any(CipherSuiteInfo::is_anonymous)
    }

    fn suites(&self) -> impl Iterator<Item = &'static CipherSuiteInfo> {
        self.cipher_suites
            .iter()
            .filter_map(|&suite| find_suite(suite))
    }

    pub(crate) fn srtp_profiles(&self) -> &[SrtpProtectionProfile] {
        &self.srtp_profiles
    }

    // 這條連線要對方帶上的 connection ID；沒有設定就不協商
    pub(crate) fn new_connection_id(&self) -> Result<Option<Vec<u8>>, TlsError> {
        match self.dtls_connection_id_len {
            None => Ok(None),
            Some(len) => Ok(Some(self.crypto.random()?[..usize::from(len)].to_vec())),
        }
    }

    pub(crate) fn dtls_resend_timeout(&self) -> Duration {
        self.dtls_resend_timeout
    }

    pub(crate) fn dtls_handshake_timeout(&self) -> Option<Duration> {
        self.dtls_handshake_timeout
    }

    pub(crate) fn crypto(&self) -> &TlsCrypto {
        &self.crypto
    }

    pub(crate) fn groups(&self) -> &[NamedGroup] {
        &self.groups
    }

    // 允許的版本當中屬於這種傳輸的，由新到舊
    pub(crate) fn versions(&self, dtls: bool) -> Vec<ProtocolVersion> {
        let mut versions = self.versions.clone();
        versions.retain(|version| version.is_dtls() == dtls);
        versions.sort_by_key(|version| version.as_u16());
        if !dtls {
            versions.reverse();
        }
        versions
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

    // 這些版本用得到，也有辦法證明身分的 cipher suite
    pub(crate) fn usable_cipher_suites(
        &self,
        versions: &[ProtocolVersion],
        means: Means,
    ) -> Vec<&'static CipherSuiteInfo> {
        self.suites()
            .filter(|suite| versions.iter().any(|&version| suite.fits(version)))
            .filter(|suite| means.cover(suite))
            .collect()
    }

    // FFDHE 的也算
    fn is_supported_group(group: NamedGroup) -> bool {
        #[cfg(feature = "legacy")]
        if is_dh_group(group) {
            return true;
        }
        is_supported_group(group)
    }

    pub(crate) fn validate(&self, dtls: bool) -> Result<(), TlsError> {
        let supported = |version: &ProtocolVersion| {
            matches!(
                *version,
                ProtocolVersion::TLS_1_2 | ProtocolVersion::TLS_1_3 | ProtocolVersion::DTLS_1_2
            ) || (cfg!(feature = "legacy") && version.is_below_tls12())
        };
        let versions = self.versions(dtls);
        // TLS 1.2 以下用得到橢圓曲線；沒有開 legacy 時都用得到
        let old_curves = versions.iter().any(|&version| {
            let mut suites = self.suites();
            version != ProtocolVersion::TLS_1_3
                && suites.any(|suite| suite.fits(version) && suite.uses_curves())
        });
        // DTLS 1.2 的限制和 TLS 1.2 的一樣；更舊的版本不看簽章演算法的設定
        let tls12 = versions
            .iter()
            .any(|&version| version != ProtocolVersion::TLS_1_3 && !version.is_below_tls12());
        let problem = if !self.versions.iter().all(supported) {
            "an unsupported version in the settings"
        } else if versions.is_empty() {
            "no version in the settings fits the transport"
        } else if !self
            .cipher_suites
            .iter()
            .all(|&suite| find_suite(suite).is_some())
        {
            "unsupported cipher suite in the settings"
        } else if !versions
            .iter()
            .all(|&version| self.suites().any(|suite| suite.fits(version)))
        {
            "a version in the settings has no cipher suite"
        } else if self.groups.is_empty()
            || !self
                .groups
                .iter()
                .all(|&group| Self::is_supported_group(group))
        {
            "unsupported or missing key exchange group in the settings"
        } else if old_curves && !self.groups.iter().any(|&group| is_tls12_group(group)) {
            "TLS 1.2 in the settings has no key exchange group"
        } else if versions.contains(&ProtocolVersion::TLS_1_3)
            && !self.groups.iter().any(|&group| is_tls13_group(group))
        {
            "TLS 1.3 in the settings has no key exchange group"
        } else if self.signature_schemes.is_empty()
            || !self
                .signature_schemes
                .iter()
                .all(|&scheme| is_supported_scheme(scheme))
        {
            "unsupported or missing signature scheme in the settings"
        } else if tls12 && self.tls12_signature_schemes().is_empty() {
            "TLS 1.2 in the settings has no signature scheme"
        } else if dtls && self.dtls_resend_timeout.is_zero() {
            "the DTLS resend timeout in the settings is zero"
        } else if self
            .dtls_connection_id_len
            .is_some_and(|len| len > MAX_CONNECTION_ID)
        {
            "the DTLS connection ID in the settings is too long"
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
