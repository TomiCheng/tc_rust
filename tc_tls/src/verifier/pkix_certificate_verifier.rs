use chrono::{DateTime, Utc};
use tc_asn1::{DecodingContext, DecodingOptions};
use tc_asn1_x509::ext::{KeyPurposeId, KeyUsage};
use tc_pkix::{PkixBuilderParameters, PkixCertPathBuilder, PkixParameters, TrustAnchor};
use tc_x509::cert::X509Certificate;
use tc_x509::store::X509CertificateStore;

use super::ocsp::{MISSING_RESPONSE, check_response, is_response_mandatory};
use super::{CertificateVerifier, matches_host};
use crate::protocol::AlertDescription;
use crate::{TlsCrypto, TlsError};

// 建立路徑時最多試幾張憑證。對方可以給一疊主體名稱都和信任錨相同的假憑證，讓搜尋試遍所有的排列，每一步都要
// 驗一次簽章；真的鏈加上交叉簽署也遠用不到這麼多
const MAX_BUILD_NODES: usize = 100;

/// 以 RFC 5280 的路徑驗證決定信任，並檢查名稱、金鑰用途與有效期。
///
/// Bouncy Castle 的 TLS 把這件事留給應用程式；這裡直接接上 `tc_pkix`，讓預設就是安全的。
///
/// 驗證伺服器時也請它附上自己憑證的 OCSP 回應（OCSP stapling）。附了就要有效，而且狀態是良好；沒附則
/// 放行，除非憑證本身要求一定要附（RFC 7633 的 must-staple），或設定了
/// [`with_required_ocsp_response`](Self::with_required_ocsp_response)。中繼憑證與 responder 的憑證不查
/// 撤銷，也不會自己連線去問 responder。
pub struct PkixCertificateVerifier {
    crypto: TlsCrypto,
    params: PkixParameters,
    ocsp_response_required: bool,
    // 伺服器的憑證至少要有其中一種用途
    server_key_usages: &'static [KeyUsage],
}

impl PkixCertificateVerifier {
    /// 信任由這些信任錨簽發的憑證。
    ///
    /// **不以 CRL 檢查撤銷**：TLS 握手中沒有 CRL 可用。要檢查就用
    /// [`with_params`](Self::with_params) 給定 CRL store。常數時間。
    pub fn new(crypto: TlsCrypto, trust_anchors: Vec<TrustAnchor>) -> Self {
        let params = PkixParameters::new(trust_anchors).with_revocation_enabled(false);
        Self::with_params(crypto, params)
    }

    /// 以自訂的路徑驗證參數建立，例如指定驗證時間、CRL 或憑證政策。
    ///
    /// 目標憑證由握手填入，參數裡的會被換掉。常數時間。
    pub fn with_params(crypto: TlsCrypto, params: PkixParameters) -> Self {
        Self {
            crypto,
            params,
            ocsp_response_required: false,
            // 前向保密的 suite 一律以簽章證明身分
            server_key_usages: &[KeyUsage::DIGITAL_SIGNATURE],
        }
    }

    /// 伺服器沒有附上 OCSP 回應就拒絕，攻擊者才不能把它拿掉來隱瞞撤銷。
    ///
    /// 伺服器沒有設定 OCSP stapling 就連不上，所以只適合用在自己知道的伺服器。常數時間。
    pub fn with_required_ocsp_response(mut self) -> Self {
        self.ocsp_response_required = true;
        self
    }

    /// 也接受只標了 `keyEncipherment` 或 `keyAgreement` 的伺服器憑證。
    ///
    /// 舊系統專給 RSA 金鑰傳輸或靜態 ECDH 用的憑證是這樣；和實際的 cipher suite 合不合，握手會另外檢查。
    /// 常數時間。
    #[cfg(feature = "legacy")]
    pub fn with_static_key_exchange(mut self) -> Self {
        self.server_key_usages = &[
            KeyUsage::DIGITAL_SIGNATURE,
            KeyUsage::KEY_ENCIPHERMENT,
            KeyUsage::KEY_AGREEMENT,
        ];
        self
    }

    // 回傳對方的憑證與它的簽發者；信任錨只有公鑰而找不到對應的憑證時，沒有簽發者
    fn verify_chain(
        &self,
        chain: &[X509Certificate],
    ) -> Result<(X509Certificate, Option<X509Certificate>), TlsError> {
        let (leaf, rest) = chain.split_first().ok_or(TlsError::fatal(
            AlertDescription::BAD_CERTIFICATE,
            "empty certificate chain",
        ))?;
        // 鏈上的憑證只是候選：順序錯或多餘都無妨，由建立路徑時挑選
        let max_nodes = self.params.max_build_nodes().min(MAX_BUILD_NODES);
        let params = self
            .params
            .clone()
            .with_max_build_nodes(max_nodes)
            .with_target_certificate(Some(leaf.clone()))
            .with_certificate_store(X509CertificateStore::new(rest.to_vec()));
        let built = PkixCertPathBuilder::new(self.crypto.x509().clone())
            .build(&PkixBuilderParameters::new(params))
            .map_err(|error| {
                TlsError::fatal_with_source(
                    AlertDescription::CERTIFICATE_UNKNOWN,
                    "the peer's certificate chain is not trusted",
                    error,
                )
            })?;
        let anchor = built.validator_result().trust_anchor();
        let issuer = built
            .cert_path()
            .certificates()
            .get(1)
            .or(anchor.trusted_certificate())
            .or_else(|| {
                chain.iter().find(|certificate| {
                    certificate.subject().equivalent(anchor.subject())
                        && certificate.subject_public_key_info() == anchor.subject_public_key_info()
                })
            });
        Ok((leaf.clone(), issuer.cloned()))
    }

    fn check_status(
        &self,
        certificate: &X509Certificate,
        issuer: Option<&X509Certificate>,
        ocsp_response: Option<&[u8]>,
    ) -> Result<(), TlsError> {
        // 不知道簽發者就驗不了回應，和沒有附一樣
        if let (Some(issuer), Some(response)) = (issuer, ocsp_response) {
            let now = self.params.date().map_or_else(Utc::now, DateTime::from);
            return check_response(&self.crypto, certificate, issuer, response, now);
        }
        if self.ocsp_response_required || is_response_mandatory(certificate)? {
            return Err(MISSING_RESPONSE);
        }
        Ok(())
    }
}

fn malformed(error: impl std::error::Error + Send + Sync + 'static) -> TlsError {
    TlsError::fatal_with_source(
        AlertDescription::BAD_CERTIFICATE,
        "malformed certificate extension",
        error,
    )
}

// 憑證列出的金鑰用途；None 是沒有列，也就是不限
pub(crate) fn key_usage(certificate: &X509Certificate) -> Result<Option<KeyUsage>, TlsError> {
    let mut context = DecodingContext::new(DecodingOptions::default());
    certificate.extensions().map_or(Ok(None), |extensions| {
        extensions.get_key_usage(&mut context).map_err(malformed)
    })
}

// 有列出用途的憑證必須包含這個用途；沒有列就不限（RFC 5280 第 4.2.1.3 與 4.2.1.12 節）
fn check_usage(
    certificate: &X509Certificate,
    server: bool,
    allowed: &[KeyUsage],
) -> Result<(), TlsError> {
    const WRONG_USAGE: TlsError = TlsError::fatal(
        AlertDescription::UNSUPPORTED_CERTIFICATE,
        "the peer's certificate is not for this use",
    );
    let usage = key_usage(certificate)?;
    if usage.is_some_and(|usage| !allowed.iter().any(|&one| usage.contains(one))) {
        return Err(WRONG_USAGE);
    }
    let Some(extensions) = certificate.extensions() else {
        return Ok(());
    };
    let mut context = DecodingContext::new(DecodingOptions::default());
    let purpose = if server {
        KeyPurposeId::SERVER_AUTH
    } else {
        KeyPurposeId::CLIENT_AUTH
    };
    let purposes = extensions
        .get_extended_key_usage(&mut context)
        .map_err(malformed)?;
    if purposes.is_some_and(|purposes| {
        !purposes.contains(purpose) && !purposes.contains(KeyPurposeId::ANY_EXTENDED_KEY_USAGE)
    }) {
        return Err(WRONG_USAGE);
    }
    Ok(())
}

impl CertificateVerifier for PkixCertificateVerifier {
    fn requests_ocsp_response(&self) -> bool {
        true
    }

    fn verify_server_certificate(
        &self,
        chain: &[X509Certificate],
        server_name: &str,
        ocsp_response: Option<&[u8]>,
    ) -> Result<(), TlsError> {
        let (leaf, issuer) = self.verify_chain(chain)?;
        check_usage(&leaf, true, self.server_key_usages)?;
        if !matches_host(&leaf, server_name) {
            return Err(TlsError::fatal(
                AlertDescription::BAD_CERTIFICATE,
                "the server's certificate is for another name",
            ));
        }
        self.check_status(&leaf, issuer.as_ref(), ocsp_response)
    }

    fn verify_client_certificate(&self, chain: &[X509Certificate]) -> Result<(), TlsError> {
        let (leaf, _) = self.verify_chain(chain)?;
        check_usage(&leaf, false, &[KeyUsage::DIGITAL_SIGNATURE])
    }
}
