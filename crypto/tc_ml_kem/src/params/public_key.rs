use crate::{MlKemError, MlKemParameters, engine};
use alloc::vec::Vec;
use tc_asym_cipher::AsymmetricKeyParams;

/// BC 的 `MLKemPublicKeyParameters`：封裝金鑰 ek 的編碼與參數組。只是容器，
/// [`validate`](Self::validate) 做 BC `FromEncoding` 的檢查。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlKemPublicKey {
    params: MlKemParameters,
    encoding: Vec<u8>,
}

impl MlKemPublicKey {
    /// 包起 ek 的編碼，不檢查。常數時間。
    pub fn from_encoding(params: MlKemParameters, encoding: Vec<u8>) -> Self {
        Self { params, encoding }
    }

    /// 參數組。常數時間。
    pub fn params(&self) -> MlKemParameters {
        self.params
    }

    /// ek 的編碼。常數時間。
    pub fn encoding(&self) -> &[u8] {
        &self.encoding
    }

    /// BC 的 `FromEncoding`：長度要對，每個係數都要小於 q（FIPS 203 7.2）。變動時間：只能
    /// 用於公開值。
    pub fn validate(&self) -> Result<(), MlKemError> {
        if self.encoding.len() != self.params.public_key_length() {
            return Err(MlKemError::InvalidKeyLength);
        }
        if !engine::check_encapsulation_key(&self.params, &self.encoding) {
            return Err(MlKemError::InvalidPublicKey);
        }
        Ok(())
    }
}

impl AsymmetricKeyParams for MlKemPublicKey {
    /// 公鑰。常數時間。
    fn is_private_key(&self) -> bool {
        false
    }
}
