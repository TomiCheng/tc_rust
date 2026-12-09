use core::fmt;

/// Errors from initializing [`DhKek`](crate::DhKek) or generating bytes with it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DhKekError {
    /// No parameters have been initialized.
    NotInitialised,
    /// The shared secret ZZ is empty.
    EmptySharedSecret,
    /// partyAInfo is present and its length is not 64 bytes.
    InvalidPartyAInfoLength,
    /// The digest does not provide a fixed, nonzero output size.
    InvalidDigestSize,
    /// The output requires more blocks than the 32-bit counter permits.
    OutputTooLong,
}

impl fmt::Display for DhKekError {
    /// Writes a description of the error. Constant time: no variant holds secret data.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotInitialised => "DH KEK not initialised",
            Self::EmptySharedSecret => "the DH shared secret is empty",
            Self::InvalidPartyAInfoLength => "partyAInfo must be 64 bytes when present",
            Self::InvalidDigestSize => "DH KEK requires a digest with a fixed, nonzero output size",
            Self::OutputTooLong => "DH KEK output exceeds the 32-bit counter limit",
        })
    }
}

impl core::error::Error for DhKekError {}
