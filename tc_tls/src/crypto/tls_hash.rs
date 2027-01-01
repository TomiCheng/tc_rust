use tc_algo::params::key::KeyOwned;

use super::{Secret, TlsCrypto};
use crate::TlsError;

// cipher suite 指定的 hash：transcript、HKDF 與 PRF 都用它
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TlsHash {
    Sha256,
    Sha384,
    // 只有國密的 suite（RFC 8998）
    Sm3,
}

impl TlsHash {
    pub(crate) const fn size(self) -> usize {
        match self {
            Self::Sha256 | Self::Sm3 => 32,
            Self::Sha384 => 48,
        }
    }

    pub(crate) const fn hkdf_name(self) -> &'static str {
        match self {
            Self::Sha256 => "HKDF-SHA256",
            Self::Sha384 => "HKDF-SHA384",
            Self::Sm3 => "HKDF-SM3",
        }
    }

    pub(crate) fn digest(self, crypto: &TlsCrypto, input: &[u8]) -> Result<Vec<u8>, TlsError> {
        let name = match self {
            Self::Sha256 => "SHA-256",
            Self::Sha384 => "SHA-384",
            Self::Sm3 => "SM3",
        };
        Ok(crypto.algo().digest().calculate_by_name(name, input)?)
    }

    pub(crate) fn hmac(
        self,
        crypto: &TlsCrypto,
        key: &[u8],
        input: &[u8],
    ) -> Result<Secret, TlsError> {
        let name = match self {
            Self::Sha256 => "HMAC-SHA256",
            Self::Sha384 => "HMAC-SHA384",
            Self::Sm3 => "HMAC-SM3",
        };
        let key = KeyOwned::new(key.to_vec());
        let tag = crypto.algo().mac().calculate_by_name(name, &key, input)?;
        Ok(Secret::new(tag))
    }
}
