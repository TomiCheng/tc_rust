use tc_asn1::{Asn1Object, Decode, DecodingOptions, Encode, EncodingOptions};
use tc_asn1_pkcs::RsassaPssParams;
use tc_asn1_x509::alg::AlgorithmIdentifier;
use tc_x509::cert::X509Certificate;

use crate::{TlsCrypto, TlsError};

/// 把上層的驗證綁定到這條 TLS 連線的方法，例如 SCRAM 的 `-PLUS`；兩端的值相同，中間人則湊不出來。
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ChannelBinding {
    /// `tls-exporter`（RFC 9266）：由連線的秘密匯出的 32 位元組。TLS 1.3 應該用這個。
    TlsExporter,
    /// `tls-server-end-point`（RFC 5929 第 4 節）：伺服器憑證的 hash，只綁定憑證，不是這一條連線。
    ///
    /// hash 由憑證的簽章演算法決定。以原始公鑰或預先共享金鑰證明身分，或簽章演算法沒有指定 hash（例如
    /// Ed25519 與 ML-DSA）時，沒有這個值。
    TlsServerEndPoint,
    /// `tls-unique`（RFC 5929 第 3 節）：握手中第一則 Finished 的內容。TLS 1.3 沒有定義。
    TlsUnique,
}

// 憑證的簽章用的 hash；MD5 與 SHA-1 換成 SHA-256（RFC 5929 第 4.1 節）
fn end_point_hash(algorithm: &AlgorithmIdentifier) -> Option<&'static str> {
    Some(match algorithm.algorithm().to_string().as_str() {
        // md5、sha1、sha256WithRSAEncryption，以及 ecdsa-with-SHA1、SHA256
        "1.2.840.113549.1.1.4"
        | "1.2.840.113549.1.1.5"
        | "1.2.840.113549.1.1.11"
        | "1.2.840.10045.4.1"
        | "1.2.840.10045.4.3.2" => "SHA-256",
        "1.2.840.113549.1.1.14" | "1.2.840.10045.4.3.1" => "SHA-224",
        "1.2.840.113549.1.1.12" | "1.2.840.10045.4.3.3" => "SHA-384",
        "1.2.840.113549.1.1.13" | "1.2.840.10045.4.3.4" => "SHA-512",
        "1.2.156.10197.1.501" => "SM3",
        "1.2.840.113549.1.1.10" => pss_hash(algorithm.parameters())?,
        _ => return None,
    })
}

fn pss_hash(parameters: Option<&Asn1Object>) -> Option<&'static str> {
    let encoded = parameters?.encode_to_vec(&EncodingOptions::DER).ok()?;
    let (_, params) = RsassaPssParams::decode(&encoded, &DecodingOptions::default()).ok()?;
    match params.hash_algorithm().algorithm().to_string().as_str() {
        "1.3.14.3.2.26" | "2.16.840.1.101.3.4.2.1" => Some("SHA-256"),
        "2.16.840.1.101.3.4.2.2" => Some("SHA-384"),
        "2.16.840.1.101.3.4.2.3" => Some("SHA-512"),
        _ => None,
    }
}

// None 是沒有定義
pub(crate) fn server_end_point(
    crypto: &TlsCrypto,
    certificate: &X509Certificate,
) -> Result<Option<Vec<u8>>, TlsError> {
    let Some(hash) = end_point_hash(certificate.signature_algorithm()) else {
        return Ok(None);
    };
    let encoded = certificate.encode().map_err(TlsError::Io)?;
    Ok(Some(
        crypto.algo().digest().calculate_by_name(hash, &encoded)?,
    ))
}
