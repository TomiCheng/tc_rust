#![cfg_attr(feature = "sha", doc = include_str!("../docs/Digest.md"))]

mod algo;
mod default_digest_provider;
mod digest_entry;
mod digest_provider;
mod digest_trait;
mod empty_digest_provider;
#[cfg(any(
    feature = "macs",
    feature = "drbg",
    feature = "rsa",
    feature = "dsa",
    all(
        feature = "ec-signer",
        any(
            feature = "fp-custom",
            feature = "fp-curve",
            feature = "f2m-custom",
            feature = "f2m-curve"
        )
    ),
    feature = "kdf",
    feature = "pbe"
))]
mod row_digest;

pub(crate) use algo::{BUILT_IN, CreateRows};
pub use digest_entry::DigestEntry;
pub use digest_provider::DigestProvider;
pub use digest_trait::Digest;
pub(crate) use empty_digest_provider::EmptyDigestProvider;
#[cfg(any(
    feature = "macs",
    feature = "drbg",
    feature = "rsa",
    feature = "dsa",
    all(
        feature = "ec-signer",
        any(
            feature = "fp-custom",
            feature = "fp-curve",
            feature = "f2m-custom",
            feature = "f2m-curve"
        )
    ),
    feature = "kdf",
    feature = "pbe"
))]
pub(crate) use row_digest::RowDigest;
pub use tc_digest::TryDigest;
