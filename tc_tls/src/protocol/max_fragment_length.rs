use std::io::{self, Read, Write};

use crate::{TlsRead, TlsWrite};

/// A proposed maximum plaintext fragment length (RFC 6066, Section 4).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum MaxFragmentLength {
    Bytes512 = 1,
    Bytes1024 = 2,
    Bytes2048 = 3,
    Bytes4096 = 4,
}

impl MaxFragmentLength {
    /// Returns the one-byte wire identifier.
    ///
    /// 常數時間。
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Returns the proposed fragment limit in bytes.
    ///
    /// 常數時間。
    pub const fn fragment_length(self) -> usize {
        match self {
            Self::Bytes512 => 512,
            Self::Bytes1024 => 1024,
            Self::Bytes2048 => 2048,
            Self::Bytes4096 => 4096,
        }
    }
}

impl TlsWrite for MaxFragmentLength {
    fn encode<W: Write>(&self, writer: &mut W) -> io::Result<()> {
        writer.write_all(&[self.as_u8()])
    }
}

impl TlsRead for MaxFragmentLength {
    fn decode<R: Read>(reader: &mut R) -> io::Result<Self> {
        let mut value = [0];
        reader.read_exact(&mut value)?;
        match value[0] {
            1 => Ok(Self::Bytes512),
            2 => Ok(Self::Bytes1024),
            3 => Ok(Self::Bytes2048),
            4 => Ok(Self::Bytes4096),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid max_fragment_length value",
            )),
        }
    }
}
