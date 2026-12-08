use std::vec;
use std::vec::Vec;

use tc_asym_cipher::{
    AsymmetricBlockCipher, AsymmetricBlockCipherInit, AsymmetricKeyParams, CipherDirection,
};
use tc_constant_time::fixed_time_eq;
use tc_digest::Digest;
use tc_signer::{Signer, SignerInit};
use tc_zeroize::Zeroizing;

use crate::GenericSignerError;

/// BC 的 `GenericSigner`：把訊息以 `D` 雜湊後，直接交給非對稱區塊加密 `E`，不另加結構。
/// BC 只拿它做 `NONEwithRSA`：`E` 是 `Pkcs1Encoding` 包著 RSA 引擎，`D` 是 `NullDigest`，
/// 簽的就是呼叫端給的位元組，例如已經組好的 `DigestInfo`。
///
/// ```
/// use tc_asym_cipher::{KeyPairGenerator, KeyPairGeneratorInit};
/// use tc_asym_encoding::Pkcs1Encoding;
/// use tc_digest::util::NullDigest;
/// use tc_rsa::{RsaEngine, RsaKeyGenerationParams, RsaKeyGenerator};
/// use tc_rsa_signer::GenericSigner;
/// use tc_signer::{Signer, SignerInit};
///
/// let mut generator = RsaKeyGenerator::new(rand::rng());
/// generator.init(&RsaKeyGenerationParams::new())?;
/// let (public_key, private_key) = generator.generate_key_pair()?;
///
/// // NONEwithRSA：雜湊在別處算好，這裡只簽。
/// let hash = [0x5a; 32];
/// let encoding = || Pkcs1Encoding::from_parts(RsaEngine::new(), rand::rng());
/// let mut signer = GenericSigner::new(encoding(), NullDigest::new());
/// signer.init(&private_key)?;
/// signer.update(&hash)?;
/// let mut signature = vec![0; signer.max_signature_size()];
/// let length = signer.generate_signature(&mut signature)?;
///
/// let mut verifier = GenericSigner::new(encoding(), NullDigest::new());
/// verifier.init(&public_key)?;
/// verifier.update(&hash)?;
/// assert!(verifier.verify_signature(&signature[..length])?);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct GenericSigner<E, D> {
    engine: E,
    digest: D,
    signing: Option<bool>,
    exact_verification: bool,
}

impl<E, D> GenericSigner<E, D> {
    /// BC 的 `GenericSigner(engine, digest)`，待 `init`。常數時間。
    pub fn new(engine: E, digest: D) -> Self {
        Self {
            engine,
            digest,
            signing: None,
            exact_verification: false,
        }
    }

    /// 驗章時逐位元組比對解出的區塊與雜湊，包含前導零。適用於保留完整輸入的編碼，
    /// 例如 PKCS#1 v1.5。常數時間。
    pub fn with_exact_verification(mut self) -> Self {
        self.exact_verification = true;
        self
    }
}

impl<E, D: Digest> GenericSigner<E, D> {
    /// 把雜湊收尾，開始新的訊息。常數時間程度同雜湊。
    fn finish_hash(&mut self) -> Zeroizing<Vec<u8>> {
        let mut hash = Zeroizing::new(vec![0; self.digest.digest_size()]);
        self.digest.do_final(&mut hash);
        hash
    }
}

impl<E, D, P> SignerInit<P> for GenericSigner<E, D>
where
    E: AsymmetricBlockCipher + AsymmetricBlockCipherInit<P>,
    D: Digest,
    P: AsymmetricKeyParams + ?Sized,
{
    type Error = GenericSignerError<<E as AsymmetricBlockCipherInit<P>>::Error>;

    /// BC 的 `Init`：私鑰簽章、公鑰驗證，開始新的訊息。引擎拒絕時回傳它的錯誤，維持
    /// 未初始化。常數時間；引擎的 `init` 另計。
    fn init(&mut self, params: &P) -> Result<(), Self::Error> {
        self.signing = None;
        self.digest.reset();
        let signing = params.is_private_key();
        let direction = if signing {
            CipherDirection::Encrypt
        } else {
            CipherDirection::Decrypt
        };
        self.engine
            .init(direction, params)
            .map_err(GenericSignerError::Cipher)?;
        self.signing = Some(signing);
        Ok(())
    }
}

impl<E: AsymmetricBlockCipher, D: Digest> Signer for GenericSigner<E, D> {
    type Error = GenericSignerError<E::Error>;

    /// 簽章時取引擎的輸出區塊長度，驗章時取輸入區塊長度。`init` 之前 panic，如 `Signer`
    /// 所允許。常數時間。
    fn max_signature_size(&self) -> usize {
        if self.signing.expect("the signer is initialized") {
            self.engine.output_block_size()
        } else {
            self.engine.input_block_size()
        }
    }

    /// 把 `input` 加進雜湊；`init` 之前回傳 `NotInitialized`。常數時間程度同雜湊。
    fn update(&mut self, input: &[u8]) -> Result<(), Self::Error> {
        self.signing.ok_or(GenericSignerError::NotInitialized)?;
        self.digest.update(input);
        Ok(())
    }

    /// BC 的 `GenerateSignature`：把雜湊交給引擎，寫進 `output`。以公鑰初始化時回傳
    /// `NotForSigning`，引擎拒絕時回傳它的錯誤。輸出空間不足時保留訊息供重試。
    /// 常數時間；引擎另計。
    fn generate_signature(&mut self, output: &mut [u8]) -> Result<usize, Self::Error> {
        match self.signing {
            None => return Err(GenericSignerError::NotInitialized),
            Some(false) => return Err(GenericSignerError::NotForSigning),
            Some(true) => {}
        }
        if output.len() < self.engine.output_block_size() {
            return Err(GenericSignerError::OutputTooShort);
        }
        let hash = self.finish_hash();
        self.engine
            .process_block(&hash, output)
            .map_err(GenericSignerError::Cipher)
    }

    /// BC 的 `VerifySignature`：以引擎解開簽章，與雜湊補成同寬後以 `fixed_time_eq` 比對。
    /// 啟用逐位元組比對時，解出的區塊與雜湊直接比對。BC 的引擎解密時去掉前導零，只有比雜湊短的情形；tc 的 RSA 引擎保留前導零，輸出
    /// 比雜湊長，所以兩邊都補。引擎拒絕的簽章回傳 `false`。雜湊先收尾，引擎失敗也不會把這則訊息留給下一次。
    /// 以私鑰初始化時回傳 `NotForVerifying`。變動時間：只能用於公開值，簽章與訊息是
    /// 公開的。
    fn verify_signature(&mut self, signature: &[u8]) -> Result<bool, Self::Error> {
        match self.signing {
            None => return Err(GenericSignerError::NotInitialized),
            Some(true) => return Err(GenericSignerError::NotForVerifying),
            Some(false) => {}
        }
        let hash = self.finish_hash();
        let mut block = Zeroizing::new(vec![0; self.engine.output_block_size()]);
        let Ok(length) = self.engine.process_block(signature, &mut block) else {
            return Ok(false);
        };
        let decoded = &block[..length];
        if self.exact_verification {
            return Ok(fixed_time_eq(decoded, &hash));
        }
        Ok(fixed_time_eq(
            &left_padded(decoded, hash.len()),
            &left_padded(&hash, decoded.len()),
        ))
    }

    /// BC 的 `Reset`：開始新的訊息，保留金鑰。常數時間。
    fn reset(&mut self) {
        self.digest.reset();
    }
}

/// `bytes` 前面補零到至少 `width` 位元組，數值不變。變動時間：只依公開的長度。
fn left_padded(bytes: &[u8], width: usize) -> Vec<u8> {
    let mut padded = vec![0; width.max(bytes.len())];
    let start = padded.len() - bytes.len();
    padded[start..].copy_from_slice(bytes);
    padded
}
