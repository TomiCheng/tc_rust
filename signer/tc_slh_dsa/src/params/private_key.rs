use alloc::vec::Vec;

use tc_asym_cipher::AsymmetricKeyParams;
use tc_zeroize::{Zeroize, ZeroizeOnDrop};

use crate::hash::Hasher;
use crate::tree::Tree;
use crate::{SlhDsaError, SlhDsaParameters, SlhDsaPublicKey};

/// BC 的 `SlhDsaPrivateKeyParameters`：SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root 的編碼與參數組；
/// drop 時清除編碼。
#[derive(Clone)]
pub struct SlhDsaPrivateKey {
    params: SlhDsaParameters,
    encoding: Vec<u8>,
}

impl SlhDsaPrivateKey {
    /// FIPS 205 的 slh_keygen_internal：由三個 n 位元組的種子算出 PK.root。種子長度不對時是
    /// `InvalidKeyLength`。對種子是常數時間。
    pub fn from_seeds(
        params: SlhDsaParameters,
        sk_seed: &[u8],
        sk_prf: &[u8],
        pk_seed: &[u8],
    ) -> Result<Self, SlhDsaError> {
        let n = params.n();
        if sk_seed.len() != n || sk_prf.len() != n || pk_seed.len() != n {
            return Err(SlhDsaError::InvalidKeyLength);
        }
        let hasher = Hasher::new(params, pk_seed);
        let mut root = [0u8; 32];
        Tree::new(params, &hasher, sk_seed).ht_root(&mut root[..n]);
        Ok(Self {
            params,
            encoding: [sk_seed, sk_prf, pk_seed, &root[..n]].concat(),
        })
    }

    /// 包住 SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root 的編碼，不檢查；PK.root 照收，不重算。常數時間。
    pub fn from_encoding(params: SlhDsaParameters, encoding: Vec<u8>) -> Self {
        Self { params, encoding }
    }

    /// 參數組。常數時間。
    pub fn params(&self) -> SlhDsaParameters {
        self.params
    }

    /// SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root 的編碼。常數時間。
    pub fn encoding(&self) -> &[u8] {
        &self.encoding
    }

    /// BC 的 `GetPublicKey`：編碼裡的 PK.seed ‖ PK.root。長度不對時是 `InvalidKeyLength`。
    /// 常數時間：只依公開的長度。
    pub fn public_key(&self) -> Result<SlhDsaPublicKey, SlhDsaError> {
        self.validate()?;
        let public = self.encoding[2 * self.params.n()..].to_vec();
        Ok(SlhDsaPublicKey::from_encoding(self.params, public))
    }

    /// BC 的 `FromEncoding`：長度要對。常數時間。
    pub fn validate(&self) -> Result<(), SlhDsaError> {
        if self.encoding.len() != self.params.private_key_length() {
            return Err(SlhDsaError::InvalidKeyLength);
        }
        Ok(())
    }

    /// SK.seed。長度由呼叫端先確認。常數時間。
    pub(crate) fn sk_seed(&self) -> &[u8] {
        &self.encoding[..self.params.n()]
    }

    /// SK.prf。長度由呼叫端先確認。常數時間。
    pub(crate) fn sk_prf(&self) -> &[u8] {
        let n = self.params.n();
        &self.encoding[n..2 * n]
    }

    /// PK.seed。長度由呼叫端先確認。常數時間。
    pub(crate) fn pk_seed(&self) -> &[u8] {
        let n = self.params.n();
        &self.encoding[2 * n..3 * n]
    }

    /// PK.root。長度由呼叫端先確認。常數時間。
    pub(crate) fn pk_root(&self) -> &[u8] {
        &self.encoding[3 * self.params.n()..]
    }
}

impl AsymmetricKeyParams for SlhDsaPrivateKey {
    /// 私鑰。常數時間。
    fn is_private_key(&self) -> bool {
        true
    }
}

impl Zeroize for SlhDsaPrivateKey {
    /// 清除編碼。常數時間。
    fn zeroize(&mut self) {
        self.encoding.zeroize();
    }
}

impl Drop for SlhDsaPrivateKey {
    /// 清除編碼。常數時間。
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for SlhDsaPrivateKey {}
