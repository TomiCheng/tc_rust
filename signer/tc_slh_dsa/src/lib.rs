//! SLH-DSA（FIPS 205）簽章，移植自 Bouncy Castle 的 `SlhDsaSigner` 與 `HashSlhDsaSigner`：十二組
//! 參數、金鑰與產生器，以及實作 `tc_signer` 的 signer。純軟體實作；雜湊用 `tc_sha` 與
//! `tc_keccak`。
//!
//! ```
//! use tc_asym_cipher::{KeyPairGenerator, KeyPairGeneratorInit};
//! use tc_signer::{Signer, SignerInit};
//! use tc_slh_dsa::{
//!     SlhDsaKeyGenerationParams, SlhDsaKeyPairGenerator, SlhDsaParameters, SlhDsaPublicKey,
//!     SlhDsaSigner,
//! };
//!
//! // 簽章方產生金鑰對，公開公鑰的編碼。
//! let params = SlhDsaParameters::SHAKE_128F;
//! let mut rng = rand::rng();
//! let mut generator = SlhDsaKeyPairGenerator::new(&mut rng);
//! generator.init(&SlhDsaKeyGenerationParams::new(params))?;
//! let (public_key, private_key) = generator.generate_key_pair()?;
//! let published = public_key.encoding().to_vec();
//!
//! // 簽章方以私鑰簽訊息，送出訊息與簽章。緩衝區取上限，簽章長度以回傳值為準。
//! let mut signer = SlhDsaSigner::new(params, &mut rng);
//! signer.init(&private_key)?;
//! signer.update(b"attack at dawn")?;
//! let mut signature = vec![0; signer.max_signature_size()];
//! let length = signer.generate_signature(&mut signature)?;
//! signature.truncate(length);
//!
//! // 驗章方由收到的位元組還原公鑰，`init` 會檢查它；驗章不取亂數。
//! let public_key = SlhDsaPublicKey::from_encoding(params, published);
//! let mut verifier = SlhDsaSigner::deterministic(params);
//! verifier.init(&public_key)?;
//! verifier.update(b"attack at dawn")?;
//! assert!(verifier.verify_signature(&signature)?);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![no_std]

extern crate alloc;

mod adrs;
mod engine;
mod error;
mod hash;
mod key_pair_generator;
mod params;
mod signer;
mod tree;

pub use error::SlhDsaError;
pub use key_pair_generator::SlhDsaKeyPairGenerator;
pub use params::{SlhDsaKeyGenerationParams, SlhDsaParameters, SlhDsaPrivateKey, SlhDsaPublicKey};
pub use signer::{Deterministic, HashSlhDsaSigner, SlhDsaSigner};
