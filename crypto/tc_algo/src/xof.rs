#![cfg_attr(feature = "keccak", doc = include_str!("../docs/Xof.md"))]
#![cfg_attr(feature = "ascon-hash", doc = include_str!("../docs/Xof/AsconCXof.md"))]
#![cfg_attr(feature = "blake", doc = include_str!("../docs/Xof/Blake2xs.md"))]
#![cfg_attr(feature = "blake", doc = include_str!("../docs/Xof/Blake3.md"))]
#![cfg_attr(feature = "keccak", doc = include_str!("../docs/Xof/CShake.md"))]
#![cfg_attr(feature = "keccak", doc = include_str!("../docs/Xof/ParallelHash.md"))]
#![cfg_attr(feature = "keccak", doc = include_str!("../docs/Xof/TupleHash.md"))]

mod algo;
mod default_xof_provider;
mod empty_xof_provider;
mod xof_entry;
mod xof_provider;
mod xof_trait;

pub(crate) use algo::{BUILT_IN, CreateRows};
pub(crate) use empty_xof_provider::EmptyXofProvider;
pub use tc_digest::TryXof;
pub use xof_entry::XofEntry;
pub use xof_provider::XofProvider;
pub use xof_trait::Xof;
