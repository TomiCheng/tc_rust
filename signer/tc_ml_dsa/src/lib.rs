//! ML-DSA（FIPS 204）簽章，移植自 Bouncy Castle 的 `MLDsaSigner` 與 `HashMLDsaSigner`：三組參數、
//! 金鑰與產生器，以及實作 `tc_signer` 的 signer。純軟體實作；雜湊用 `tc_keccak` 的 SHAKE。
//!
//! ```
//! use tc_asym_cipher::{KeyPairGenerator, KeyPairGeneratorInit};
//! use tc_ml_dsa::{
//!     MlDsaKeyGenerationParams, MlDsaKeyPairGenerator, MlDsaParameters, MlDsaPublicKey, MlDsaSigner,
//! };
//! use tc_signer::{Signer, SignerInit};
//!
//! // 簽章方產生金鑰對，公開公鑰的編碼。
//! let params = MlDsaParameters::ML_DSA_65;
//! let mut rng = rand::rng();
//! let mut generator = MlDsaKeyPairGenerator::new(&mut rng);
//! generator.init(&MlDsaKeyGenerationParams::new(params))?;
//! let (public_key, private_key) = generator.generate_key_pair()?;
//! let published = public_key.encoding().to_vec();
//!
//! // 簽章方以私鑰簽訊息，送出訊息與簽章。緩衝區取上限，簽章長度以回傳值為準。
//! let mut signer = MlDsaSigner::new(params, &mut rng);
//! signer.init(&private_key)?;
//! signer.update(b"attack at dawn")?;
//! let mut signature = vec![0; signer.max_signature_size()];
//! let length = signer.generate_signature(&mut signature)?;
//! signature.truncate(length);
//!
//! // 驗章方由收到的位元組還原公鑰，`init` 會檢查它；驗章不取亂數。
//! let public_key = MlDsaPublicKey::from_encoding(params, published);
//! let mut verifier = MlDsaSigner::deterministic(params);
//! verifier.init(&public_key)?;
//! verifier.update(b"attack at dawn")?;
//! assert!(verifier.verify_signature(&signature)?);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![no_std]

extern crate alloc;

mod engine;
mod error;
mod key_pair_generator;
mod ntt;
mod params;
mod poly;
mod reduce;
mod rounding;
mod signer;

pub use error::MlDsaError;
pub use key_pair_generator::MlDsaKeyPairGenerator;
pub use params::{MlDsaKeyGenerationParams, MlDsaParameters, MlDsaPrivateKey, MlDsaPublicKey};
pub use signer::{Deterministic, HashMlDsaSigner, MlDsaSigner};
