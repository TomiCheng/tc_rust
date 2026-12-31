use std::io::{self, Read, Write};

use crate::{TlsRead, TlsWrite};

/// A one-byte trusted authority identifier type (RFC 6066, Section 6).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum IdentifierType {
    /// Uses a pre-agreed CA root key.
    PreAgreed = 0,
    /// Identifies the CA root public key by its SHA-1 hash.
    KeySha1Hash = 1,
    /// Identifies the CA by its DER-encoded X.509 distinguished name.
    X509Name = 2,
    /// Identifies the CA root certificate by its SHA-1 hash.
    CertSha1Hash = 3,
}

impl IdentifierType {
    /// Returns the one-byte wire identifier.
    ///
    /// 常數時間。
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

impl TlsWrite for IdentifierType {
    fn encode<W: Write>(&self, writer: &mut W) -> io::Result<()> {
        writer.write_all(&[self.as_u8()])
    }
}

impl TlsRead for IdentifierType {
    fn decode<R: Read>(reader: &mut R) -> io::Result<Self> {
        let mut value = [0];
        reader.read_exact(&mut value)?;
        match value[0] {
            0 => Ok(Self::PreAgreed),
            1 => Ok(Self::KeySha1Hash),
            2 => Ok(Self::X509Name),
            3 => Ok(Self::CertSha1Hash),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unknown trusted authority identifier type",
            )),
        }
    }
}
