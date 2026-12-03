use core::error::Error;
use core::fmt;

use tc_algo_v2::AlgoError;
use tc_asn1_v2::Asn1Error;
use tc_x509_v2::X509Error;

// 這個 crate 的錯誤，包住底層 crate 的錯誤
#[derive(Debug)]
#[non_exhaustive]
pub enum CmsError {
    Algo(AlgoError),
    Asn1(std::io::Error),
    X509(X509Error),
    // 簽章驗不過
    InvalidSignature,
    // 有 signed attributes 時，少了必要的屬性，或屬性不是單一值
    InvalidAttribute(&'static str),
    // messageDigest 與內容的摘要不符
    MessageDigestMismatch,
    // contentType 屬性與 eContentType 不符
    ContentTypeMismatch,
    // cmsAlgorithmProtect 與 SignerInfo 的演算法不符
    AlgorithmProtectionMismatch,
    // 不認得的摘要或簽章演算法
    UnknownAlgorithm,
    // 內容沒有封裝，驗證要另外給
    MissingContent,
    // ContentInfo 的型別不是要讀的那種
    UnexpectedContentType,
    // 解出的內容加密金鑰長度不對
    InvalidKey,
    // 給的金鑰不是這種收件人要的型別
    WrongRecipientKey,
    // KeyAgree 的產生器沒有收件人
    NoRecipient,
    // 副署時沒有簽署者，或要副署的簽署者不在 SignedData 裡
    NoSigner,
    // AuthenticatedData 的 MAC 驗不過
    MacMismatch,
    // 解壓的內容超過上限
    ContentTooLarge,
    // 壓縮或解壓失敗，例如資料不是 zlib
    Io(std::io::Error),
    // 簽章時間不在憑證的有效期間內
    CertificateNotValid,
}

impl fmt::Display for CmsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Algo(error) => write!(f, "{error}"),
            Self::Asn1(error) => write!(f, "{error}"),
            Self::X509(error) => write!(f, "{error}"),
            Self::InvalidSignature => f.write_str("the signature does not verify"),
            Self::InvalidAttribute(name) => write!(f, "invalid {name} attribute"),
            Self::MessageDigestMismatch => {
                f.write_str("message-digest attribute value does not match calculated value")
            }
            Self::ContentTypeMismatch => {
                f.write_str("content-type attribute value does not match eContentType")
            }
            Self::AlgorithmProtectionMismatch => {
                f.write_str("CMS algorithm protection check failed")
            }
            Self::UnknownAlgorithm => f.write_str("unknown digest or signature algorithm"),
            Self::MissingContent => f.write_str("the content is not encapsulated"),
            Self::UnexpectedContentType => f.write_str("unexpected content type"),
            Self::InvalidKey => f.write_str("the content encryption key has the wrong length"),
            Self::ContentTooLarge => f.write_str("the decompressed content exceeds the limit"),
            Self::Io(error) => write!(f, "{error}"),
            Self::MacMismatch => f.write_str("the MAC does not verify"),
            Self::NoSigner => f.write_str("no signer to countersign or none to be countersigned"),
            Self::NoRecipient => f.write_str("no recipient to agree a key with"),
            Self::WrongRecipientKey => {
                f.write_str("the key is not of the type the recipient takes")
            }
            Self::CertificateNotValid => {
                f.write_str("the certificate is not valid at the signing time")
            }
        }
    }
}

impl Error for CmsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Algo(error) => Some(error),
            Self::Asn1(error) => Some(error),
            Self::X509(error) => Some(error),
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<AlgoError> for CmsError {
    fn from(error: AlgoError) -> Self {
        Self::Algo(error)
    }
}

impl From<Asn1Error> for CmsError {
    fn from(error: Asn1Error) -> Self {
        Self::Asn1(error.into())
    }
}

impl From<X509Error> for CmsError {
    fn from(error: X509Error) -> Self {
        Self::X509(error)
    }
}

impl From<std::io::Error> for CmsError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}
