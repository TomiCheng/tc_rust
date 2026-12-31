use tc_x509::cert::X509Certificate;

use crate::TlsError;

/// 決定要不要信任對方的憑證鏈。
///
/// 只負責信任；對方是否持有私鑰由握手另外驗證。鏈的第一張是對方自己的憑證，保證至少有一張，
/// 其餘的順序與相關性都不保證。以 [`TlsError::fatal`] 拒絕，可以指定送給對方的警示。
pub trait CertificateVerifier: Send + Sync {
    /// 要不要請伺服器附上 OCSP 回應；預設不要。常數時間。
    fn requests_ocsp_response(&self) -> bool {
        false
    }

    /// 用戶端驗證伺服器；`server_name` 是 `TlsClientParams` 給的名稱，憑證必須涵蓋它。
    ///
    /// `ocsp_response` 是伺服器附上的、關於它自己那張憑證的 OCSP 回應，DER 編碼，內容還沒檢查過；
    /// [`requests_ocsp_response`](Self::requests_ocsp_response) 是 `false` 時一定沒有。恢復 session 之前
    /// 會以當初的憑證鏈與回應再問一次。變動時間，只能用於公開值：憑證是公開的。
    fn verify_server_certificate(
        &self,
        chain: &[X509Certificate],
        server_name: &str,
        ocsp_response: Option<&[u8]>,
    ) -> Result<(), TlsError>;

    /// 伺服器驗證用戶端。變動時間，只能用於公開值：憑證是公開的。
    fn verify_client_certificate(&self, chain: &[X509Certificate]) -> Result<(), TlsError>;
}
