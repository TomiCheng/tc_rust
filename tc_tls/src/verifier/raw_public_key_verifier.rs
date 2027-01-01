use tc_asn1_x509::cert::SubjectPublicKeyInfo;
use tc_x509::cert::X509Certificate;

use super::CertificateVerifier;
use crate::TlsError;
use crate::protocol::{AlertDescription, CertificateType};

/// 只信任列出來的公鑰，對方要以原始公鑰證明身分（RFC 7250）。
///
/// 沒有憑證就沒有名稱、期限與撤銷：公鑰屬於誰、什麼時候該換掉，都由應用程式負責。驗證伺服器時也不看
/// 名稱，所以清單裡只能放那一台伺服器的公鑰。
pub struct RawPublicKeyVerifier {
    trusted: Vec<SubjectPublicKeyInfo>,
}

impl RawPublicKeyVerifier {
    /// 信任這些公鑰。常數時間。
    pub fn new(trusted: Vec<SubjectPublicKeyInfo>) -> Self {
        Self { trusted }
    }

    fn check(&self, public_key: &SubjectPublicKeyInfo) -> Result<(), TlsError> {
        if self.trusted.contains(public_key) {
            return Ok(());
        }
        Err(TlsError::fatal(
            AlertDescription::CERTIFICATE_UNKNOWN,
            "the peer's public key is not trusted",
        ))
    }
}

const NOT_RAW: TlsError = TlsError::fatal(
    AlertDescription::UNSUPPORTED_CERTIFICATE,
    "only raw public keys are accepted",
);

impl CertificateVerifier for RawPublicKeyVerifier {
    fn certificate_types(&self) -> &[CertificateType] {
        &[CertificateType::RAW_PUBLIC_KEY]
    }

    fn verify_server_certificate(
        &self,
        _: &[X509Certificate],
        _: &str,
        _: Option<&[u8]>,
    ) -> Result<(), TlsError> {
        Err(NOT_RAW)
    }

    fn verify_client_certificate(&self, _: &[X509Certificate]) -> Result<(), TlsError> {
        Err(NOT_RAW)
    }

    fn verify_server_public_key(
        &self,
        public_key: &SubjectPublicKeyInfo,
        _: &str,
    ) -> Result<(), TlsError> {
        self.check(public_key)
    }

    fn verify_client_public_key(&self, public_key: &SubjectPublicKeyInfo) -> Result<(), TlsError> {
        self.check(public_key)
    }
}
