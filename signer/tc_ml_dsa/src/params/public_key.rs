use alloc::vec::Vec;

use tc_asym_cipher::AsymmetricKeyParams;

use crate::engine;
use crate::{MlDsaError, MlDsaParameters};

/// BC 的 `MLDsaPublicKeyParameters`：ρ ‖ t1 的編碼與參數組。只是容器；
/// [`validate`](Self::validate) 做 BC `FromEncoding` 的檢查。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlDsaPublicKey {
    params: MlDsaParameters,
    encoding: Vec<u8>,
}

impl MlDsaPublicKey {
    /// 包住 ρ ‖ t1 的編碼，不檢查。常數時間。
    pub fn from_encoding(params: MlDsaParameters, encoding: Vec<u8>) -> Self {
        Self { params, encoding }
    }

    /// 參數組。常數時間。
    pub fn params(&self) -> MlDsaParameters {
        self.params
    }

    /// ρ ‖ t1 的編碼。常數時間。
    pub fn encoding(&self) -> &[u8] {
        &self.encoding
    }

    /// BC 的 `FromEncoding`：長度要對。常數時間。
    pub fn validate(&self) -> Result<(), MlDsaError> {
        if self.encoding.len() != self.params.public_key_length() {
            return Err(MlDsaError::InvalidKeyLength);
        }
        Ok(())
    }

    /// tr = H(ρ ‖ t1)。常數時間。
    pub(crate) fn hash(&self) -> [u8; 64] {
        engine::public_key_hash(&self.encoding)
    }
}

impl AsymmetricKeyParams for MlDsaPublicKey {
    /// 公鑰。常數時間。
    fn is_private_key(&self) -> bool {
        false
    }
}
