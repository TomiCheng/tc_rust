//! SM2 公鑰密碼（GM/T 0003），移植自 Bouncy Castle：加解密 [`Sm2Engine`]、金鑰交換
//! [`Sm2KeyExchange`] 與簽章 [`Sm2Signer`]。
//!
//! SM2 沒有自己的金鑰型別：它用 `tc_ec_key` 的 EC 金鑰，曲線通常是 sm2p256v1。
//!
//! # 加解密
//!
//! ```
//! use tc_asym_cipher::{AsymmetricBlockCipherInit, CipherDirection, KeyPairGenerator, KeyPairGeneratorInit};
//! use tc_ec_key::{EcKeyGenerationParams, EcKeyPairGenerator};
//! use tc_fp_custom::named_curves::SM2P256V1;
//! use tc_fp_custom::{SM2P256V1FieldElement, SecPCtCurve};
//! use tc_sm2::{Sm2Engine, Sm2Mode};
//!
//! // sm2p256v1 的常數時間曲線與生成點；收件人產生金鑰對。
//! let curve = SM2P256V1.ct_curve();
//! let g = SM2P256V1.ct_generator(&curve);
//! let mut rng = rand::rng();
//! let mut generator = EcKeyPairGenerator::<&SecPCtCurve<SM2P256V1FieldElement>, _>::new(&mut rng);
//! generator.init(&EcKeyGenerationParams::new(g))?;
//! let (public_key, private_key) = generator.generate_key_pair()?;
//!
//! // 寄件人以公鑰加密，收件人以私鑰解密。
//! let mut encryptor = Sm2Engine::new(Sm2Mode::C1C3C2, rand::rng());
//! encryptor.init(CipherDirection::Encrypt, &public_key)?;
//! let mut ciphertext = vec![0; encryptor.output_size(5)];
//! encryptor.process_block(b"hello", &mut ciphertext)?;
//!
//! let mut decryptor = Sm2Engine::new(Sm2Mode::C1C3C2, rand::rng());
//! decryptor.init(CipherDirection::Decrypt, &private_key)?;
//! let mut plaintext = vec![0; decryptor.output_size(ciphertext.len())];
//! let length = decryptor.process_block(&ciphertext, &mut plaintext)?;
//! assert_eq!(&plaintext[..length], b"hello");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # 金鑰交換
//!
//! ```
//! use tc_asym_cipher::{KeyPairGenerator, KeyPairGeneratorInit};
//! use tc_ec_key::{EcKeyGenerationParams, EcKeyPairGenerator};
//! use tc_fp_custom::named_curves::SM2P256V1;
//! use tc_fp_custom::{SM2P256V1FieldElement, SecPCtCurve};
//! use tc_sm2::{Sm2KeyExchange, Sm2KeyExchangePrivateParams, Sm2KeyExchangePublicParams};
//!
//! let curve = SM2P256V1.ct_curve();
//! let g = SM2P256V1.ct_generator(&curve);
//! let mut rng = rand::rng();
//! let mut generator = EcKeyPairGenerator::<&SecPCtCurve<SM2P256V1FieldElement>, _>::new(&mut rng);
//! generator.init(&EcKeyGenerationParams::new(g))?;
//!
//! // 雙方各有一把長期金鑰，每次交換再各產生一把臨時金鑰。
//! let (alice_static_public, alice_static) = generator.generate_key_pair()?;
//! let (alice_ephemeral_public, alice_ephemeral) = generator.generate_key_pair()?;
//! let (bob_static_public, bob_static) = generator.generate_key_pair()?;
//! let (bob_ephemeral_public, bob_ephemeral) = generator.generate_key_pair()?;
//! let alice_id = b"alice@example.com".to_vec();
//! let bob_id = b"bob@example.com".to_vec();
//!
//! // Alice 是發起方。雙方交換公鑰與使用者 ID 後，各自算出 128 位元的金鑰。
//! let mut alice = Sm2KeyExchange::new();
//! alice.init(
//!     &Sm2KeyExchangePrivateParams::new(true, alice_static, alice_ephemeral)
//!         .with_user_id(alice_id.clone()),
//! )?;
//! let bob_public = Sm2KeyExchangePublicParams::new(bob_static_public, bob_ephemeral_public)
//!     .with_user_id(bob_id.clone());
//! let mut alice_key = [0u8; 16];
//! alice.calculate_key(&bob_public, &mut alice_key)?;
//!
//! let mut bob = Sm2KeyExchange::new();
//! bob.init(&Sm2KeyExchangePrivateParams::new(false, bob_static, bob_ephemeral).with_user_id(bob_id))?;
//! let alice_public = Sm2KeyExchangePublicParams::new(alice_static_public, alice_ephemeral_public)
//!     .with_user_id(alice_id);
//! let mut bob_key = [0u8; 16];
//! bob.calculate_key(&alice_public, &mut bob_key)?;
//!
//! assert_eq!(alice_key, bob_key);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # 簽章
//!
//! ```
//! use tc_asym_cipher::{KeyPairGenerator, KeyPairGeneratorInit};
//! use tc_dsa::RandomDsaKCalculator;
//! use tc_ec_key::{EcKeyGenerationParams, EcKeyPairGenerator};
//! use tc_fp_custom::named_curves::SM2P256V1;
//! use tc_fp_custom::{SM2P256V1FieldElement, SecPCtCurve};
//! use tc_signer::{Signer, SignerInit};
//! use tc_sm2::{Sm2Signer, Sm2SignerParams};
//!
//! let curve = SM2P256V1.ct_curve();
//! let g = SM2P256V1.ct_generator(&curve);
//! let mut rng = rand::rng();
//! let mut generator = EcKeyPairGenerator::<&SecPCtCurve<SM2P256V1FieldElement>, _>::new(&mut rng);
//! generator.init(&EcKeyGenerationParams::new(g))?;
//! let (public_key, private_key) = generator.generate_key_pair()?;
//!
//! // 簽章與驗證要用同一個使用者 ID。
//! let id = b"alice@example.com".to_vec();
//! let mut signer = Sm2Signer::new(RandomDsaKCalculator::new(rand::rng()));
//! signer.init(&Sm2SignerParams::new(private_key).with_user_id(id.clone()))?;
//! signer.update(b"hello")?;
//! let mut signature = vec![0; signer.max_signature_size()];
//! let length = signer.generate_signature(&mut signature)?;
//!
//! let mut verifier = Sm2Signer::new(RandomDsaKCalculator::new(rand::rng()));
//! verifier.init(&Sm2SignerParams::new(public_key).with_user_id(id))?;
//! verifier.update(b"hello")?;
//! assert!(verifier.verify_signature(&signature[..length])?);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![no_std]

extern crate alloc;

mod curve;
mod engine;
mod error;
mod key_exchange;
mod key_exchange_params;
mod signer;
mod signer_params;
mod user_id;

pub use curve::Sm2Curve;
pub use engine::{Sm2Engine, Sm2Mode};
pub use error::Sm2Error;
pub use key_exchange::{Sm2Confirmation, Sm2KeyExchange};
pub use key_exchange_params::{Sm2KeyExchangePrivateParams, Sm2KeyExchangePublicParams};
pub use signer::Sm2Signer;
pub use signer_params::Sm2SignerParams;
