use std::sync::Arc;

use tc_asn1::{DecodingContext, DecodingOptions};
use tc_asn1_x509::ext::{KeyPurposeId, KeyUsage};
use tc_pkix::{PkixBuilderParameters, PkixCertPathBuilder, PkixParameters, TrustAnchor};
use tc_x509::X509Operator;
use tc_x509::cert::X509Certificate;
use tc_x509::store::X509CertificateStore;

use super::{CertificateVerifier, matches_host};
use crate::TlsError;
use crate::protocol::AlertDescription;

/// 以 RFC 5280 的路徑驗證決定信任，並檢查名稱、金鑰用途與有效期。
///
/// Bouncy Castle 的 TLS 把這件事留給應用程式；這裡直接接上 `tc_pkix`，讓預設就是安全的。
pub struct PkixCertificateVerifier {
    x509: Arc<dyn X509Operator>,
    params: PkixParameters,
}

impl PkixCertificateVerifier {
    /// 信任由這些信任錨簽發的憑證。
    ///
    /// **不檢查撤銷**：TLS 握手中沒有 CRL 可用。要檢查就用 [`with_params`](Self::with_params)
    /// 給定 CRL store。常數時間。
    pub fn new(x509: Arc<dyn X509Operator>, trust_anchors: Vec<TrustAnchor>) -> Self {
        let params = PkixParameters::new(trust_anchors).with_revocation_enabled(false);
        Self { x509, params }
    }

    /// 以自訂的路徑驗證參數建立，例如指定驗證時間、CRL 或憑證政策。
    ///
    /// 目標憑證由握手填入，參數裡的會被換掉。常數時間。
    pub fn with_params(x509: Arc<dyn X509Operator>, params: PkixParameters) -> Self {
        Self { x509, params }
    }

    fn verify_chain(&self, chain: &[X509Certificate]) -> Result<X509Certificate, TlsError> {
        let (leaf, rest) = chain.split_first().ok_or(TlsError::fatal(
            AlertDescription::BAD_CERTIFICATE,
            "empty certificate chain",
        ))?;
        // 鏈上的憑證只是候選：順序錯或多餘都無妨，由建立路徑時挑選
        let params = self
            .params
            .clone()
            .with_target_certificate(Some(leaf.clone()))
            .with_certificate_store(X509CertificateStore::new(rest.to_vec()));
        PkixCertPathBuilder::new(self.x509.clone())
            .build(&PkixBuilderParameters::new(params))
            .map_err(|error| {
                TlsError::fatal_with_source(
                    AlertDescription::CERTIFICATE_UNKNOWN,
                    "the peer's certificate chain is not trusted",
                    error,
                )
            })?;
        Ok(leaf.clone())
    }
}

// 有列出用途的憑證必須包含這個用途；沒有列就不限（RFC 5280 第 4.2.1.3 與 4.2.1.12 節）
fn check_usage(certificate: &X509Certificate, server: bool) -> Result<(), TlsError> {
    const WRONG_USAGE: TlsError = TlsError::fatal(
        AlertDescription::UNSUPPORTED_CERTIFICATE,
        "the peer's certificate is not for this use",
    );
    let Some(extensions) = certificate.extensions() else {
        return Ok(());
    };
    let malformed = |error| {
        TlsError::fatal_with_source(
            AlertDescription::BAD_CERTIFICATE,
            "malformed certificate extension",
            error,
        )
    };
    let mut context = DecodingContext::new(DecodingOptions::default());
    // 前向保密的 suite 一律以簽章證明身分
    let usage = extensions.get_key_usage(&mut context).map_err(malformed)?;
    if usage.is_some_and(|usage| !usage.contains(KeyUsage::DIGITAL_SIGNATURE)) {
        return Err(WRONG_USAGE);
    }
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
    fn verify_server_certificate(
        &self,
        chain: &[X509Certificate],
        server_name: &str,
    ) -> Result<(), TlsError> {
        let leaf = self.verify_chain(chain)?;
        check_usage(&leaf, true)?;
        if !matches_host(&leaf, server_name) {
            return Err(TlsError::fatal(
                AlertDescription::BAD_CERTIFICATE,
                "the server's certificate is for another name",
            ));
        }
        Ok(())
    }

    fn verify_client_certificate(&self, chain: &[X509Certificate]) -> Result<(), TlsError> {
        let leaf = self.verify_chain(chain)?;
        check_usage(&leaf, false)
    }
}
