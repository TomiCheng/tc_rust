use std::sync::Arc;

use crate::{
    CertificateVerifier, PreSharedKeyStore, TlsCredentials, TlsServerSessions, TlsSettings,
};

/// 伺服器握手的參數。
#[derive(Clone)]
pub struct TlsServerParams {
    settings: TlsSettings,
    credentials: Vec<TlsCredentials>,
    client_verifier: Option<Arc<dyn CertificateVerifier>>,
    client_certificate_required: bool,
    post_handshake_verifier: Option<Arc<dyn CertificateVerifier>>,
    pre_shared_keys: Option<Arc<dyn PreSharedKeyStore>>,
    sessions: Option<Arc<TlsServerSessions>>,
    max_early_data: u32,
}

impl TlsServerParams {
    /// 伺服器的身分，可以有好幾份，例如 ECDSA 與 RSA 各一。
    ///
    /// 握手時在用戶端能驗的當中，先選憑證名稱與 SNI 相符的，都不符就選第一份。只用預先共享金鑰的
    /// 伺服器給空的清單。常數時間。
    pub fn new(credentials: Vec<TlsCredentials>) -> Self {
        Self {
            settings: TlsSettings::default(),
            credentials,
            client_verifier: None,
            client_certificate_required: false,
            post_handshake_verifier: None,
            pre_shared_keys: None,
            sessions: None,
            max_early_data: 0,
        }
    }

    /// 換掉協商設定。常數時間。
    pub fn with_settings(mut self, settings: TlsSettings) -> Self {
        self.settings = settings;
        self
    }

    /// 接受預先共享金鑰。
    ///
    /// TLS 1.3 優先於憑證；TLS 1.2 由 cipher suite 的順序決定。以預先共享金鑰連線時不會有用戶端憑證，
    /// 所以設定了必要的用戶端憑證之後，這裡的金鑰不會被採用。常數時間。
    pub fn with_pre_shared_keys(mut self, pre_shared_keys: Arc<dyn PreSharedKeyStore>) -> Self {
        self.pre_shared_keys = Some(pre_shared_keys);
        self
    }

    /// 讓用戶端可以恢復 session；沒有設定就每次都做完整的握手。常數時間。
    pub fn with_sessions(mut self, sessions: Arc<TlsServerSessions>) -> Self {
        self.sessions = Some(sessions);
        self
    }

    /// 讓恢復 TLS 1.3 session 的用戶端在握手完成之前就送資料（0-RTT），最多 `max_size` 位元組。
    ///
    /// 預設是 0，也就是不接受。還要設定 [`with_sessions`](Self::with_sessions) 才有作用，而且只對之後發出的
    /// ticket 有效。`TlsStream::accept` 會把早期資料留到握手完成才交出來，
    /// [`TlsStream::accept_early`](crate::TlsStream::accept_early) 才能提早處理；後者的風險見
    /// [`TlsEarlyStream`](crate::TlsEarlyStream)。常數時間。
    pub fn with_early_data(mut self, max_size: u32) -> Self {
        self.max_early_data = max_size;
        self
    }

    /// 要求用戶端憑證，沒有憑證就讓握手失敗。常數時間。
    pub fn with_required_client_certificate(
        mut self,
        verifier: Arc<dyn CertificateVerifier>,
    ) -> Self {
        self.client_verifier = Some(verifier);
        self.client_certificate_required = true;
        self
    }

    /// 要求用戶端憑證，但用戶端可以不給；給了就要通過驗證。常數時間。
    pub fn with_optional_client_certificate(
        mut self,
        verifier: Arc<dyn CertificateVerifier>,
    ) -> Self {
        self.client_verifier = Some(verifier);
        self.client_certificate_required = false;
        self
    }

    /// 準備在握手之後才要求用戶端憑證，以這個方法驗證；握手本身不受影響。
    ///
    /// 什麼時候要求由
    /// [`TlsStream::request_client_certificate`](crate::TlsStream::request_client_certificate) 決定。
    /// 為此每條連線要多留一份握手訊息，約幾千位元組。常數時間。
    pub fn with_post_handshake_client_certificate(
        mut self,
        verifier: Arc<dyn CertificateVerifier>,
    ) -> Self {
        self.post_handshake_verifier = Some(verifier);
        self
    }

    pub(crate) fn settings(&self) -> &TlsSettings {
        &self.settings
    }

    pub(crate) fn credentials(&self) -> &[TlsCredentials] {
        &self.credentials
    }

    pub(crate) fn client_verifier(&self) -> Option<&dyn CertificateVerifier> {
        self.client_verifier.as_deref()
    }

    pub(crate) fn post_handshake_verifier(&self) -> Option<&Arc<dyn CertificateVerifier>> {
        self.post_handshake_verifier.as_ref()
    }

    pub(crate) fn is_client_certificate_required(&self) -> bool {
        self.client_certificate_required
    }

    // 必須有用戶端憑證時，預先共享金鑰不能代替它
    pub(crate) fn pre_shared_keys(&self) -> Option<&dyn PreSharedKeyStore> {
        self.pre_shared_keys
            .as_deref()
            .filter(|_| !self.client_certificate_required)
    }

    pub(crate) fn max_early_data(&self) -> u32 {
        self.max_early_data
    }

    pub(crate) fn sessions(&self) -> Option<&Arc<TlsServerSessions>> {
        self.sessions.as_ref()
    }
}
