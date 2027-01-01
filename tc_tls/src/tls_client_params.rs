use std::sync::Arc;

#[cfg(feature = "legacy")]
use crate::SrpCredentials;
use crate::protocol::CertificateType;
use crate::tls_settings::Means;
use crate::{CertificateVerifier, PreSharedKey, TlsClientSessions, TlsCredentials, TlsSettings};

/// 用戶端握手的參數。
#[derive(Clone)]
pub struct TlsClientParams {
    settings: TlsSettings,
    server_name: String,
    verifier: Option<Arc<dyn CertificateVerifier>>,
    credentials: Option<TlsCredentials>,
    pre_shared_keys: Vec<PreSharedKey>,
    sessions: Option<Arc<TlsClientSessions>>,
    post_handshake_authentication: bool,
    #[cfg(feature = "legacy")]
    srp_credentials: Option<SrpCredentials>,
}

impl TlsClientParams {
    /// 要連的伺服器與驗證它憑證的方法。
    ///
    /// `server_name` 是 ASCII 的 DNS 名稱或 IP 位址；IP 位址只用來比對憑證，不會放進 SNI。常數時間。
    pub fn new(server_name: impl Into<String>, verifier: Arc<dyn CertificateVerifier>) -> Self {
        Self {
            verifier: Some(verifier),
            ..Self::with_pre_shared_keys_only(server_name, Vec::new())
        }
    }

    /// 只以預先共享金鑰互相驗證；伺服器改用憑證時握手失敗。
    ///
    /// TLS 1.3 會提出全部的金鑰，TLS 1.2 只能提出第一把。常數時間。
    pub fn with_pre_shared_keys_only(
        server_name: impl Into<String>,
        pre_shared_keys: Vec<PreSharedKey>,
    ) -> Self {
        Self {
            settings: TlsSettings::default(),
            server_name: server_name.into(),
            verifier: None,
            credentials: None,
            pre_shared_keys,
            sessions: None,
            post_handshake_authentication: false,
            #[cfg(feature = "legacy")]
            srp_credentials: None,
        }
    }

    /// 不驗證伺服器的憑證，只給匿名的 cipher suite 或 [`with_srp`](Self::with_srp) 使用。常數時間。
    #[cfg(feature = "legacy")]
    pub fn without_verifier(server_name: impl Into<String>) -> Self {
        Self::with_pre_shared_keys_only(server_name, Vec::new())
    }

    /// 以帳號與密碼登入（SRP，RFC 5054），要在設定裡列出 SRP 的 cipher suite。
    ///
    /// 名稱裡有 `RSA` 或 `DSS` 的 suite 還會驗證伺服器的憑證。SRP 只能用在 TLS 1.2 以下，也不恢復
    /// session。常數時間。
    #[cfg(feature = "legacy")]
    pub fn with_srp(mut self, credentials: SrpCredentials) -> Self {
        self.srp_credentials = Some(credentials);
        self
    }

    /// 除了憑證之外，也提出預先共享金鑰，由伺服器決定用哪一種。常數時間。
    pub fn with_pre_shared_keys(mut self, pre_shared_keys: Vec<PreSharedKey>) -> Self {
        self.pre_shared_keys = pre_shared_keys;
        self
    }

    /// 記住 session 並在下次連線時恢復；沒有設定就每次都做完整的握手。常數時間。
    pub fn with_sessions(mut self, sessions: Arc<TlsClientSessions>) -> Self {
        self.sessions = Some(sessions);
        self
    }

    /// 換掉協商設定。常數時間。
    pub fn with_settings(mut self, settings: TlsSettings) -> Self {
        self.settings = settings;
        self
    }

    /// 伺服器要求用戶端憑證時拿出來的身分；沒有設定就回覆空的憑證鏈。常數時間。
    pub fn with_credentials(mut self, credentials: TlsCredentials) -> Self {
        self.credentials = Some(credentials);
        self
    }

    /// 讓伺服器也可以在握手之後才要求用戶端憑證（RFC 8446 第 4.6.2 節），只有 TLS 1.3 有用。
    ///
    /// 要求可能在任何一次讀取時到來，並以 [`with_credentials`](Self::with_credentials) 的身分自動回應；
    /// 應用程式看不出憑證是為了哪一個請求出示的，所以預設關閉。常數時間。
    pub fn with_post_handshake_authentication(mut self) -> Self {
        self.post_handshake_authentication = true;
        self
    }

    pub(crate) fn settings(&self) -> &TlsSettings {
        &self.settings
    }

    pub(crate) fn server_name(&self) -> &str {
        &self.server_name
    }

    pub(crate) fn verifier(&self) -> Option<&dyn CertificateVerifier> {
        self.verifier.as_deref()
    }

    pub(crate) fn credentials(&self) -> Option<&TlsCredentials> {
        self.credentials.as_ref()
    }

    // 協商出來的種類才能出示（RFC 7250）
    pub(crate) fn credentials_of(&self, kind: CertificateType) -> Option<&TlsCredentials> {
        self.credentials()
            .filter(|credentials| credentials.identity().certificate_type() == kind)
    }

    pub(crate) fn pre_shared_keys(&self) -> &[PreSharedKey] {
        &self.pre_shared_keys
    }

    #[cfg(feature = "legacy")]
    pub(crate) fn srp_credentials(&self) -> Option<&SrpCredentials> {
        self.srp_credentials.as_ref()
    }

    // 有哪些東西可以用來驗證伺服器
    pub(crate) fn means(&self) -> Means {
        Means {
            certificates: self.verifier.is_some(),
            pre_shared_keys: !self.pre_shared_keys.is_empty(),
            #[cfg(feature = "legacy")]
            srp: self.srp_credentials.is_some(),
            // 列出匿名的 suite 就是願意
            #[cfg(feature = "legacy")]
            anonymous: true,
        }
    }

    pub(crate) fn allows_post_handshake_authentication(&self) -> bool {
        self.post_handshake_authentication
    }

    pub(crate) fn sessions(&self) -> Option<&Arc<TlsClientSessions>> {
        self.sessions.as_ref()
    }
}
