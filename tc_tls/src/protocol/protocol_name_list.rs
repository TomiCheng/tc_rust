use std::io::{self, Read, Write};

use super::ProtocolName;
use crate::{TlsRead, TlsWrite};

/// A nonempty ALPN protocol name list (RFC 7301, Section 3.1).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProtocolNameList {
    names: Vec<ProtocolName>,
}

impl ProtocolNameList {
    /// Creates a list in the supplied preference order.
    ///
    /// Returns `InvalidInput` if the list is empty or its entries exceed
    /// 65535 bytes when encoded.
    ///
    /// 變動時間，只能用於公開值：內容在握手中以明文傳送。
    pub fn new(names: Vec<ProtocolName>) -> io::Result<Self> {
        if names.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ALPN protocol name list must not be empty",
            ));
        }
        if names
            .iter()
            .try_fold(0u16, |len, name| {
                len.checked_add(1 + name.as_bytes().len() as u16)
            })
            .is_none()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ALPN protocol name list exceeds 65535 bytes",
            ));
        }

        Ok(Self { names })
    }

    /// Returns the names in wire order.
    ///
    /// 常數時間。
    pub fn names(&self) -> &[ProtocolName] {
        &self.names
    }

    pub(crate) fn encoded_len(&self) -> usize {
        2 + self.entries_len()
    }

    fn entries_len(&self) -> usize {
        self.names
            .iter()
            .map(|name| 1 + name.as_bytes().len())
            .sum()
    }
}

impl TlsWrite for ProtocolNameList {
    fn encode<W: Write>(&self, writer: &mut W) -> io::Result<()> {
        writer.write_all(&(self.entries_len() as u16).to_be_bytes())?;
        for name in &self.names {
            name.encode(writer)?;
        }
        Ok(())
    }
}

impl TlsRead for ProtocolNameList {
    fn decode<R: Read>(reader: &mut R) -> io::Result<Self> {
        let mut length = [0; 2];
        reader.read_exact(&mut length)?;
        let mut entries = reader.take(u64::from(u16::from_be_bytes(length)));
        let mut names = Vec::new();
        while entries.limit() != 0 {
            names.push(ProtocolName::decode(&mut entries)?);
        }
        Self::new(names).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }
}
