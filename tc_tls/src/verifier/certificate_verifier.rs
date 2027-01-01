use tc_asn1_x509::cert::SubjectPublicKeyInfo;
use tc_x509::cert::X509Certificate;

use crate::TlsError;
use crate::protocol::{AlertDescription, CertificateType};

const NO_RAW_KEYS: TlsError = TlsError::fatal(
    AlertDescription::UNSUPPORTED_CERTIFICATE,
    "raw public keys are not accepted",
);

/// 決定要不要信任對方的憑證鏈。
///
/// 只負責信任；對方是否持有私鑰由握手另外驗證。鏈的第一張是對方自己的憑證，保證至少有一張，
/// 其餘的順序與相關性都不保證。以 [`TlsError::fatal`] 拒絕，可以指定送給對方的警示。
pub trait CertificateVerifier: Send + Sync {
    /// 接受對方以哪些種類的憑證證明身分，依偏好排序；預設只有 X.509。
    ///
    /// 列了 [`CertificateType::RAW_PUBLIC_KEY`] 就要實作 `verify_server_public_key` 或
    /// `verify_client_public_key`。常數時間。
    fn certificate_types(&self) -> &[CertificateType] {
        &[CertificateType::X509]
    }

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

    /// 用戶端驗證以原始公鑰證明身分的伺服器（RFC 7250）：這把公鑰是不是屬於 `server_name`；預設一律拒絕。
    ///
    /// 恢復 session 之前會再問一次。變動時間，只能用於公開值：公鑰是公開的。
    fn verify_server_public_key(
        &self,
        public_key: &SubjectPublicKeyInfo,
        server_name: &str,
    ) -> Result<(), TlsError> {
        let _ = (public_key, server_name);
        Err(NO_RAW_KEYS)
    }

    /// 伺服器驗證以原始公鑰證明身分的用戶端；預設一律拒絕。變動時間，只能用於公開值：公鑰是公開的。
    fn verify_client_public_key(&self, public_key: &SubjectPublicKeyInfo) -> Result<(), TlsError> {
        let _ = public_key;
        Err(NO_RAW_KEYS)
    }
}
