use alloc::vec::Vec;

use tc_asym_cipher::AsymmetricKeyParams;

use crate::{SlhDsaError, SlhDsaParameters};

/// BC 的 `SlhDsaPublicKeyParameters`：PK.seed ‖ PK.root 的編碼與參數組。只是容器；
/// [`validate`](Self::validate) 做 BC `FromEncoding` 的檢查。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlhDsaPublicKey {
    params: SlhDsaParameters,
    encoding: Vec<u8>,
}

impl SlhDsaPublicKey {
    /// 包住 PK.seed ‖ PK.root 的編碼，不檢查。常數時間。
    pub fn from_encoding(params: SlhDsaParameters, encoding: Vec<u8>) -> Self {
        Self { params, encoding }
    }

    /// 參數組。常數時間。
    pub fn params(&self) -> SlhDsaParameters {
        self.params
    }

    /// PK.seed ‖ PK.root 的編碼。常數時間。
    pub fn encoding(&self) -> &[u8] {
        &self.encoding
    }

    /// BC 的 `FromEncoding`：長度要對。常數時間。
    pub fn validate(&self) -> Result<(), SlhDsaError> {
        if self.encoding.len() != self.params.public_key_length() {
            return Err(SlhDsaError::InvalidKeyLength);
        }
        Ok(())
    }

    /// PK.seed。長度由呼叫端先確認。常數時間。
    pub(crate) fn seed(&self) -> &[u8] {
        &self.encoding[..self.params.n()]
    }

    /// PK.root。長度由呼叫端先確認。常數時間。
    pub(crate) fn root(&self) -> &[u8] {
        &self.encoding[self.params.n()..]
    }
}

impl AsymmetricKeyParams for SlhDsaPublicKey {
    /// 公鑰。常數時間。
    fn is_private_key(&self) -> bool {
        false
    }
}
