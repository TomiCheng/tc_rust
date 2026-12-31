use std::sync::Arc;

use crate::{CertificateVerifier, TlsCredentials, TlsSettings};

/// 用戶端握手的參數。
#[derive(Clone)]
pub struct TlsClientParams {
    settings: TlsSettings,
    server_name: String,
    verifier: Arc<dyn CertificateVerifier>,
    credentials: Option<TlsCredentials>,
}

impl TlsClientParams {
    /// 要連的伺服器與驗證它憑證的方法。
    ///
    /// `server_name` 是 ASCII 的 DNS 名稱或 IP 位址；IP 位址只用來比對憑證，不會放進 SNI。常數時間。
    pub fn new(server_name: impl Into<String>, verifier: Arc<dyn CertificateVerifier>) -> Self {
        Self {
            settings: TlsSettings::default(),
            server_name: server_name.into(),
            verifier,
            credentials: None,
        }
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

    pub(crate) fn settings(&self) -> &TlsSettings {
        &self.settings
    }

    pub(crate) fn server_name(&self) -> &str {
        &self.server_name
    }

    pub(crate) fn verifier(&self) -> &dyn CertificateVerifier {
        &*self.verifier
    }

    pub(crate) fn credentials(&self) -> Option<&TlsCredentials> {
        self.credentials.as_ref()
    }
}
