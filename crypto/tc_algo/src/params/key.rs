#![cfg_attr(feature = "aes", doc = include_str!("../../docs/Key/KeyOwned.md"))]
#![cfg_attr(feature = "gost28147", doc = include_str!("../../docs/Key/Gost28147ParamsOwned.md"))]
#![cfg_attr(feature = "rc-cipher", doc = include_str!("../../docs/Key/Rc2ParamsOwned.md"))]
#![cfg_attr(feature = "rc-cipher", doc = include_str!("../../docs/Key/Rc5ParamsOwned.md"))]
#![cfg_attr(feature = "threefish", doc = include_str!("../../docs/Key/ThreefishParamsOwned.md"))]
#![cfg_attr(feature = "rsa", doc = include_str!("../../docs/KeyPair/RsaKey.md"))]
#![cfg_attr(feature = "dh", doc = include_str!("../../docs/KeyPair/DhPublicKey.md"))]
#![cfg_attr(feature = "dsa", doc = include_str!("../../docs/KeyPair/DsaPublicKey.md"))]
#![cfg_attr(feature = "fp-custom", doc = include_str!("../../docs/KeyPair/EcPublicKey.md"))]
#![cfg_attr(feature = "sm2", doc = include_str!("../../docs/KeyPair/Sm2PublicKey.md"))]
#![cfg_attr(feature = "cfrg-curves", doc = include_str!("../../docs/KeyPair/Ed25519PublicKey.md"))]
#![cfg_attr(feature = "cfrg-curves", doc = include_str!("../../docs/KeyPair/X25519PublicKey.md"))]
#![cfg_attr(feature = "elgamal", doc = include_str!("../../docs/KeyPair/ElGamalPublicKey.md"))]
#![cfg_attr(feature = "gost3410", doc = include_str!("../../docs/KeyPair/Gost3410PublicKey.md"))]
#![cfg_attr(feature = "ml-dsa", doc = include_str!("../../docs/KeyPair/MlDsaPublicKey.md"))]
#![cfg_attr(feature = "ml-kem", doc = include_str!("../../docs/KeyPair/MlKemPublicKey.md"))]
#![cfg_attr(feature = "naccache-stern", doc = include_str!("../../docs/KeyPair/NaccacheSternPublicKey.md"))]
#![cfg_attr(feature = "slh-dsa", doc = include_str!("../../docs/KeyPair/SlhDsaPublicKey.md"))]

#[cfg(any(
    feature = "fp-custom",
    feature = "fp-curve",
    feature = "f2m-custom",
    feature = "f2m-curve"
))]
mod named_curves;
#[cfg(feature = "fp-custom")]
pub(crate) mod sm2;

#[cfg(any(
    feature = "fp-custom",
    feature = "fp-curve",
    feature = "f2m-custom",
    feature = "f2m-curve"
))]
pub use named_curves::*;

pub use tc_asym_cipher::AsymmetricKeyParams;
pub use tc_block_cipher::KeyOwned;
pub use tc_block_cipher::KeyParams;

#[cfg(feature = "gost28147")]
pub use tc_gost28147::Gost28147Params;
#[cfg(feature = "gost28147")]
pub use tc_gost28147::Gost28147ParamsOwned;
#[cfg(feature = "gost28147")]
pub use tc_gost28147::s_box as gost28147_s_box;
#[cfg(feature = "rc-cipher")]
pub use tc_rc_cipher::Rc2Params;
#[cfg(feature = "rc-cipher")]
pub use tc_rc_cipher::Rc2ParamsOwned;
#[cfg(feature = "rc-cipher")]
pub use tc_rc_cipher::Rc5Params;
#[cfg(feature = "rc-cipher")]
pub use tc_rc_cipher::Rc5ParamsOwned;
#[cfg(feature = "threefish")]
pub use tc_threefish::ThreefishParams;
#[cfg(feature = "threefish")]
pub use tc_threefish::ThreefishParamsOwned;

#[cfg(feature = "rsa")]
pub use tc_rsa::RsaKey;
#[cfg(feature = "rsa")]
pub use tc_rsa::RsaKeyOwned;
#[cfg(feature = "rsa")]
pub use tc_rsa::RsaKeyParams;
#[cfg(feature = "rsa")]
pub use tc_rsa::RsaPrivateCrtKeyOwned;
#[cfg(feature = "rsa")]
pub use tc_rsa::RsaPrivateCrtKeyParams;

#[cfg(any(
    feature = "fp-custom",
    feature = "fp-curve",
    feature = "f2m-custom",
    feature = "f2m-curve",
    feature = "sm2"
))]
pub use tc_ec_key::EcPrivateKey;
#[cfg(any(
    feature = "fp-custom",
    feature = "fp-curve",
    feature = "f2m-custom",
    feature = "f2m-curve",
    feature = "sm2"
))]
pub use tc_ec_key::EcPublicKey;

#[cfg(feature = "sm2")]
pub use sm2::Sm2PrivateKey;
#[cfg(feature = "sm2")]
pub use sm2::Sm2PublicKey;

#[cfg(feature = "cfrg-curves")]
pub use tc_cfrg_curves::Ed448PrivateKey;
#[cfg(feature = "cfrg-curves")]
pub use tc_cfrg_curves::Ed448PublicKey;
#[cfg(feature = "cfrg-curves")]
pub use tc_cfrg_curves::Ed25519PrivateKey;
#[cfg(feature = "cfrg-curves")]
pub use tc_cfrg_curves::Ed25519PublicKey;
#[cfg(feature = "cfrg-curves")]
pub use tc_cfrg_curves::X448PrivateKey;
#[cfg(feature = "cfrg-curves")]
pub use tc_cfrg_curves::X448PublicKey;
#[cfg(feature = "cfrg-curves")]
pub use tc_cfrg_curves::X25519PrivateKey;
#[cfg(feature = "cfrg-curves")]
pub use tc_cfrg_curves::X25519PublicKey;

#[cfg(feature = "dh")]
pub use tc_dh_key::DhParameters;
#[cfg(feature = "dh")]
pub use tc_dh_key::DhPrivateKey;
#[cfg(feature = "dh")]
pub use tc_dh_key::DhPublicKey;
#[cfg(feature = "dh")]
pub use tc_dh_key::standard_groups as dh_groups;

#[cfg(feature = "dsa")]
pub use tc_dsa_signer::DsaParameters;
#[cfg(feature = "dsa")]
pub use tc_dsa_signer::DsaPrivateKey;
#[cfg(feature = "dsa")]
pub use tc_dsa_signer::DsaPublicKey;

#[cfg(feature = "gost3410")]
pub use tc_gost3410::Gost3410Parameters;
#[cfg(feature = "gost3410")]
pub use tc_gost3410::Gost3410PrivateKey;
#[cfg(feature = "gost3410")]
pub use tc_gost3410::Gost3410PublicKey;
#[cfg(feature = "gost3410")]
pub use tc_gost3410::named_domains as gost3410_domains;

#[cfg(feature = "elgamal")]
pub use super::generate::elgamal_groups;
#[cfg(feature = "elgamal")]
pub use tc_elgamal::ElGamalParameters;
#[cfg(feature = "elgamal")]
pub use tc_elgamal::ElGamalPrivateKey;
#[cfg(feature = "elgamal")]
pub use tc_elgamal::ElGamalPublicKey;

#[cfg(feature = "naccache-stern")]
pub use tc_naccache_stern::NaccacheSternPrivateKey;
#[cfg(feature = "naccache-stern")]
pub use tc_naccache_stern::NaccacheSternPublicKey;

#[cfg(feature = "ml-dsa")]
pub use tc_ml_dsa::MlDsaParameters;
#[cfg(feature = "ml-dsa")]
pub use tc_ml_dsa::MlDsaPrivateKey;
#[cfg(feature = "ml-dsa")]
pub use tc_ml_dsa::MlDsaPublicKey;

#[cfg(feature = "ml-kem")]
pub use tc_ml_kem::MlKemParameters;
#[cfg(feature = "ml-kem")]
pub use tc_ml_kem::MlKemPrivateKey;
#[cfg(feature = "ml-kem")]
pub use tc_ml_kem::MlKemPublicKey;

#[cfg(feature = "slh-dsa")]
pub use tc_slh_dsa::SlhDsaParameters;
#[cfg(feature = "slh-dsa")]
pub use tc_slh_dsa::SlhDsaPrivateKey;
#[cfg(feature = "slh-dsa")]
pub use tc_slh_dsa::SlhDsaPublicKey;
