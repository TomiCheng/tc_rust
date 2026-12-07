use alloc::vec::Vec;

use tc_asym_cipher::AsymmetricKeyParams;
use tc_zeroize::{Zeroize, ZeroizeOnDrop};

use crate::engine;
use crate::{MlDsaError, MlDsaParameters, MlDsaPublicKey};

/// BC 的 `MLDsaPrivateKeyParameters`：ρ ‖ K ‖ tr ‖ s1 ‖ s2 ‖ t0 的編碼、參數組，以及產生它的
/// 32 位元組 seed（若有）；drop 時清除 seed 與編碼。
#[derive(Clone)]
pub struct MlDsaPrivateKey {
    params: MlDsaParameters,
    seed: Option<[u8; 32]>,
    encoding: Vec<u8>,
}

impl MlDsaPrivateKey {
    /// BC 的 `FromSeed`（ML-DSA.KeyGen_internal）。對 seed 是常數時間，除了取樣的拒絕次數。
    pub fn from_seed(params: MlDsaParameters, seed: [u8; 32]) -> Self {
        Self::generate(params, seed).0
    }

    /// 包住 ρ ‖ K ‖ tr ‖ s1 ‖ s2 ‖ t0 的編碼，不檢查、沒有 seed。常數時間。
    pub fn from_encoding(params: MlDsaParameters, encoding: Vec<u8>) -> Self {
        Self {
            params,
            seed: None,
            encoding,
        }
    }

    /// 參數組。常數時間。
    pub fn params(&self) -> MlDsaParameters {
        self.params
    }

    /// 產生金鑰的 seed，以 `from_encoding` 建立時沒有。常數時間。
    pub fn seed(&self) -> Option<&[u8; 32]> {
        self.seed.as_ref()
    }

    /// ρ ‖ K ‖ tr ‖ s1 ‖ s2 ‖ t0 的編碼。常數時間。
    pub fn encoding(&self) -> &[u8] {
        &self.encoding
    }

    /// BC 的 `GetPublicKey`：由編碼重算 t1。長度不對時是 `InvalidKeyLength`。對秘密是常數時間。
    pub fn public_key(&self) -> Result<MlDsaPublicKey, MlDsaError> {
        self.validate()?;
        let t1 = engine::derive_t1(&self.params, &self.encoding);
        Ok(public_key(self.params, &self.encoding, &t1))
    }

    /// BC 的 `FromEncoding`：長度要對。常數時間。
    pub fn validate(&self) -> Result<(), MlDsaError> {
        if self.encoding.len() != self.params.private_key_length() {
            return Err(MlDsaError::InvalidKeyLength);
        }
        Ok(())
    }

    /// 由 seed 算出私鑰與公鑰，t1 只算一次。
    pub(crate) fn generate(params: MlDsaParameters, seed: [u8; 32]) -> (Self, MlDsaPublicKey) {
        let (encoding, t1) = engine::generate_key_pair(&params, &seed);
        let public = public_key(params, &encoding, &t1);
        let private = Self {
            params,
            seed: Some(seed),
            encoding,
        };
        (private, public)
    }
}

fn public_key(params: MlDsaParameters, encoding: &[u8], t1: &[u8]) -> MlDsaPublicKey {
    MlDsaPublicKey::from_encoding(params, [&encoding[..32], t1].concat())
}

impl AsymmetricKeyParams for MlDsaPrivateKey {
    /// 私鑰。常數時間。
    fn is_private_key(&self) -> bool {
        true
    }
}

impl Zeroize for MlDsaPrivateKey {
    /// 清除 seed 與編碼。常數時間。
    fn zeroize(&mut self) {
        self.seed.zeroize();
        self.encoding.zeroize();
    }
}

impl Drop for MlDsaPrivateKey {
    /// 清除 seed 與編碼。常數時間。
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for MlDsaPrivateKey {}
