use tc_x509::cert::X509Certificate;

use crate::TlsError;

/// 決定要不要信任對方的憑證鏈。
///
/// 只負責信任；對方是否持有私鑰由握手另外驗證。鏈的第一張是對方自己的憑證，保證至少有一張，
/// 其餘的順序與相關性都不保證。以 [`TlsError::fatal`] 拒絕，可以指定送給對方的警示。
pub trait CertificateVerifier: Send + Sync {
    /// 用戶端驗證伺服器；`server_name` 是 `TlsClientParams` 給的名稱，憑證必須涵蓋它。
    /// 變動時間，只能用於公開值：憑證是公開的。
    fn verify_server_certificate(
        &self,
        chain: &[X509Certificate],
        server_name: &str,
    ) -> Result<(), TlsError>;

    /// 伺服器驗證用戶端。變動時間，只能用於公開值：憑證是公開的。
    fn verify_client_certificate(&self, chain: &[X509Certificate]) -> Result<(), TlsError>;
}
