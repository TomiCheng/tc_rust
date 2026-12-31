use std::sync::Arc;

use crate::{CertificateVerifier, TlsCredentials, TlsSettings};

/// 伺服器握手的參數。
#[derive(Clone)]
pub struct TlsServerParams {
    settings: TlsSettings,
    credentials: Vec<TlsCredentials>,
    client_verifier: Option<Arc<dyn CertificateVerifier>>,
    client_certificate_required: bool,
}

impl TlsServerParams {
    /// 伺服器的身分，可以有好幾份，例如 ECDSA 與 RSA 各一。
    ///
    /// 握手時在用戶端能驗的當中，先選憑證名稱與 SNI 相符的，都不符就選第一份。常數時間。
    pub fn new(credentials: Vec<TlsCredentials>) -> Self {
        Self {
            settings: TlsSettings::default(),
            credentials,
            client_verifier: None,
            client_certificate_required: false,
        }
    }

    /// 換掉協商設定。常數時間。
    pub fn with_settings(mut self, settings: TlsSettings) -> Self {
        self.settings = settings;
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

    pub(crate) fn settings(&self) -> &TlsSettings {
        &self.settings
    }

    pub(crate) fn credentials(&self) -> &[TlsCredentials] {
        &self.credentials
    }

    pub(crate) fn client_verifier(&self) -> Option<&dyn CertificateVerifier> {
        self.client_verifier.as_deref()
    }

    pub(crate) fn is_client_certificate_required(&self) -> bool {
        self.client_certificate_required
    }
}
