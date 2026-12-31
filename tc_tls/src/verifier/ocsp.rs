use chrono::{DateTime, TimeDelta, Utc};
use tc_asn1::{Asn1Integer, Asn1Oid, Asn1SequenceOf, DecodingContext, DecodingOptions};
use tc_asn1_ocsp::CertStatus;
use tc_ocsp::{OcspError, ResponseValidation, basic_response, decode_response};
use tc_x509::cert::X509Certificate;

use crate::protocol::{AlertDescription, ExtensionType};
use crate::{TlsCrypto, TlsError};

// CA/Browser Forum 規定回應最多有效十天；沒有寫 nextUpdate 的也以此為限
const MAX_AGE: TimeDelta = TimeDelta::days(10);
// 剛簽好的回應在時鐘稍慢的用戶端看來是未來的
const MAX_SKEW: TimeDelta = TimeDelta::minutes(5);
// 回應裡附的憑證通常只有 responder 自己的一張，不讓對方叫我們一直驗簽章
const MAX_RESPONDERS: usize = 4;
// id-pe-tlsfeature
const TLS_FEATURE: &str = "1.3.6.1.5.5.7.1.24";

pub(super) const MISSING_RESPONSE: TlsError = TlsError::fatal(
    AlertDescription::BAD_CERTIFICATE_STATUS_RESPONSE,
    "the server did not staple the required OCSP response",
);

// 憑證自己要求伺服器一定要附上 OCSP 回應，也就是 must-staple（RFC 7633）
pub(super) fn is_response_mandatory(certificate: &X509Certificate) -> Result<bool, TlsError> {
    let malformed = |error| {
        TlsError::fatal_with_source(
            AlertDescription::BAD_CERTIFICATE,
            "malformed TLS feature extension",
            error,
        )
    };
    let Some(extensions) = certificate.extensions() else {
        return Ok(false);
    };
    let identifier: Asn1Oid = TLS_FEATURE
        .parse()
        .map_err(|_| TlsError::internal("invalid object identifier"))?;
    let mut context = DecodingContext::new(DecodingOptions::default());
    let features = extensions
        .get_as::<Asn1SequenceOf<Asn1Integer>>(identifier, &mut context)
        .map_err(malformed)?;
    let status_request = Asn1Integer::from(i64::from(ExtensionType::STATUS_REQUEST.as_u16()));
    Ok(features.is_some_and(|features| features.elements().contains(&status_request)))
}

// 簽發者是憑證路徑上的，已經可信。responder 是簽發者本身，或由它直接授權、憑證附在回應裡的
pub(super) fn check_response(
    crypto: &TlsCrypto,
    certificate: &X509Certificate,
    issuer: &X509Certificate,
    response: &[u8],
    now: DateTime<Utc>,
) -> Result<(), TlsError> {
    let invalid = |error: OcspError| {
        TlsError::fatal_with_source(
            AlertDescription::BAD_CERTIFICATE_STATUS_RESPONSE,
            "the stapled OCSP response is not acceptable",
            error,
        )
    };
    let response = decode_response(response)
        .and_then(|response| basic_response(&response))
        .map_err(invalid)?;
    let produced: DateTime<Utc> = (*response.tbs_response_data().produced_at()).into();
    let skewed = produced > now && produced <= now + MAX_SKEW;
    let validation = ResponseValidation::new(if skewed { produced } else { now }, MAX_AGE);

    let delegated = response
        .certs()
        .unwrap_or_default()
        .iter()
        .take(MAX_RESPONDERS)
        .cloned()
        .map(X509Certificate::new);
    let mut failure = OcspError::UnauthorizedResponder;
    for responder in std::iter::once(issuer.clone()).chain(delegated) {
        let result = validation.validate(
            &response,
            certificate,
            issuer,
            &responder,
            crypto.algo().digest(),
            &**crypto.x509(),
        );
        match result.map(|entry| entry.cert_status()) {
            Ok(CertStatus::Good) => return Ok(()),
            Ok(CertStatus::Revoked(_)) => {
                return Err(TlsError::fatal(
                    AlertDescription::CERTIFICATE_REVOKED,
                    "the server's certificate has been revoked",
                ));
            }
            Ok(_) => {
                return Err(TlsError::fatal(
                    AlertDescription::BAD_CERTIFICATE_STATUS_RESPONSE,
                    "the OCSP responder does not know the server's certificate",
                ));
            }
            // 這一張不是簽這份回應的，試下一張
            Err(OcspError::UnauthorizedResponder) => {}
            Err(error) => {
                failure = error;
                break;
            }
        }
    }
    Err(invalid(failure))
}
