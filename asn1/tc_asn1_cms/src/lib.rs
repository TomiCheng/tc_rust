#![no_std]

//! CMS (RFC 5652) structures, without signing, encryption or key agreement:
//!
//! - [`content`]: `ContentInfo`, the content types, and the certificate and
//!   revocation sets.
//! - [`signed`]: signers and how they name their certificates.
//! - [`recipient`]: recipients and how their keys are identified.
//! - [`params`]: the RFC 5084 AES-GCM and AES-CCM parameters.
//! - [`ecc`]: the RFC 5753 structures for elliptic-curve key agreement in CMS.
//! - [`tsd`]: RFC 5544 time-stamped data.

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod content;
pub mod ecc;
#[cfg(test)]
mod fixtures;
#[cfg(feature = "std")]
pub mod io;
#[cfg(feature = "std")]
pub mod io_v2;
mod octet_string;
pub mod params;
pub mod recipient;
pub mod signed;
#[cfg(feature = "std")]
pub mod stream;
pub mod tsd;
