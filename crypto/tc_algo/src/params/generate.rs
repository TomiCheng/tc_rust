#![cfg_attr(feature = "gost28147", doc = include_str!("../../docs/KeyGeneration/Gost28147KeyGenParams.md"))]
#![cfg_attr(feature = "rc-cipher", doc = include_str!("../../docs/KeyGeneration/Rc2KeyGenParams.md"))]
#![cfg_attr(feature = "rc-cipher", doc = include_str!("../../docs/KeyGeneration/Rc5KeyGenParams.md"))]
#![cfg_attr(feature = "threefish", doc = include_str!("../../docs/KeyGeneration/ThreefishKeyGenParams.md"))]
#![cfg_attr(feature = "rsa", doc = include_str!("../../docs/KeyPairGeneration/RsaKeyGenParams.md"))]
#![cfg_attr(feature = "dh", doc = include_str!("../../docs/KeyPairGeneration/DhParameters.md"))]
#![cfg_attr(feature = "dsa", doc = include_str!("../../docs/KeyPairGeneration/DsaKeyGenParams.md"))]
#![cfg_attr(feature = "fp-custom", doc = include_str!("../../docs/KeyPairGeneration/EcKeyGenParams.md"))]
#![cfg_attr(feature = "elgamal", doc = include_str!("../../docs/KeyPairGeneration/ElGamalParameters.md"))]
#![cfg_attr(feature = "gost3410", doc = include_str!("../../docs/KeyPairGeneration/Gost3410KeyGenParams.md"))]
#![cfg_attr(feature = "ml-dsa", doc = include_str!("../../docs/KeyPairGeneration/MlDsaParameters.md"))]
#![cfg_attr(feature = "ml-kem", doc = include_str!("../../docs/KeyPairGeneration/MlKemParameters.md"))]
#![cfg_attr(feature = "naccache-stern", doc = include_str!("../../docs/KeyPairGeneration/NaccacheSternKeyGenerationParams.md"))]
#![cfg_attr(feature = "slh-dsa", doc = include_str!("../../docs/KeyPairGeneration/SlhDsaParameters.md"))]

#[cfg(feature = "dsa")]
mod dsa;
#[cfg(any(
    feature = "fp-custom",
    feature = "fp-curve",
    feature = "f2m-custom",
    feature = "f2m-curve"
))]
mod ec;
#[cfg(feature = "elgamal")]
pub mod elgamal_groups;
#[cfg(feature = "gost3410")]
mod gost3410;
mod key_length;
#[cfg(any(feature = "rc-cipher", feature = "gost28147", feature = "threefish"))]
mod own;
#[cfg(feature = "rsa")]
mod rsa;

#[cfg(feature = "dsa")]
pub use dsa::DsaKeyGenParams;
#[cfg(any(
    feature = "fp-custom",
    feature = "fp-curve",
    feature = "f2m-custom",
    feature = "f2m-curve"
))]
pub use ec::EcKeyGenParams;
#[cfg(feature = "gost3410")]
pub use gost3410::Gost3410KeyGenParams;
pub use key_length::KeyLength;
#[cfg(feature = "gost28147")]
pub use own::Gost28147KeyGenParams;
#[cfg(feature = "rc-cipher")]
pub use own::Rc2KeyGenParams;
#[cfg(feature = "rc-cipher")]
pub use own::Rc5KeyGenParams;
#[cfg(feature = "threefish")]
pub use own::ThreefishKeyGenParams;
#[cfg(feature = "rsa")]
pub use rsa::RsaKeyGenParams;
#[cfg(any(feature = "dh", feature = "elgamal"))]
pub use tc_dh_key::DhGroupGenerationParams;
#[cfg(feature = "dh")]
pub use tc_dh_key::DhParameters;
#[cfg(feature = "dh")]
pub use tc_dh_key::standard_groups as dh_groups;
#[cfg(feature = "dsa")]
pub use tc_dsa_signer::DsaParameters;
#[cfg(feature = "elgamal")]
pub use tc_elgamal::ElGamalParameters;
#[cfg(feature = "gost3410")]
pub use tc_gost3410::Gost3410Parameters;
#[cfg(feature = "gost3410")]
pub use tc_gost3410::named_domains as gost3410_domains;
#[cfg(feature = "ml-dsa")]
pub use tc_ml_dsa::MlDsaParameters;
#[cfg(feature = "ml-kem")]
pub use tc_ml_kem::MlKemParameters;
#[cfg(feature = "naccache-stern")]
pub use tc_naccache_stern::NaccacheSternKeyGenerationParams;
#[cfg(feature = "slh-dsa")]
pub use tc_slh_dsa::SlhDsaParameters;
