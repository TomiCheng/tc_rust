use core::fmt;
use std::io::{self, Read, Write};

use crate::{TlsRead, TlsWrite};

/// A one-byte name identifier in a TLS server_name extension.
///
/// Unrecognized identifiers can be stored for use when decoding the extension.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct NameType(u8);

impl NameType {
    /// A DNS hostname as defined in RFC 6066, Section 3.
    pub const HOST_NAME: Self = Self(0);

    /// Stores a numeric identifier.
    ///
    /// 常數時間。
    pub const fn from_u8(id: u8) -> Self {
        Self(id)
    }

    /// Returns the numeric identifier.
    ///
    /// 常數時間。
    pub const fn as_u8(self) -> u8 {
        self.0
    }
}

impl TlsWrite for NameType {
    fn encode<W: Write>(&self, writer: &mut W) -> io::Result<()> {
        writer.write_all(&[self.as_u8()])
    }
}

impl TlsRead for NameType {
    fn decode<R: Read>(reader: &mut R) -> io::Result<Self> {
        let mut byte = [0];
        reader.read_exact(&mut byte)?;
        Ok(Self::from_u8(byte[0]))
    }
}

impl fmt::Display for NameType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::HOST_NAME => f.write_str("host_name"),
            _ => write!(f, "UNKNOWN 0x{:02X}", self.as_u8()),
        }
    }
}
