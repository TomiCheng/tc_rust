use std::io::{self, Read, Write};

use super::ServerName;
use crate::{TlsRead, TlsWrite};

/// The value of the server_name extension in a ClientHello (RFC 6066, Section 3).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServerNameList {
    names: Vec<ServerName>,
}

impl ServerNameList {
    /// Creates a nonempty list with at most one entry per name type.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for an empty list, repeated name types, or
    /// more than 65535 bytes of encoded entries.
    ///
    /// 變動時間，只能用於公開值：內容在握手中以明文傳送。
    pub fn new(names: Vec<ServerName>) -> io::Result<Self> {
        let list = Self { names };
        if list.names.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "server name list must not be empty",
            ));
        }

        let mut seen = [false; 256];
        for name in &list.names {
            let index = usize::from(name.name_type().as_u8());
            if seen[index] {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "duplicate name type in server name list",
                ));
            }
            seen[index] = true;
        }

        if list.entries_len() > usize::from(u16::MAX) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "server name list exceeds 65535 bytes",
            ));
        }

        Ok(list)
    }

    /// Returns the entries in wire order.
    ///
    /// 常數時間。
    pub fn names(&self) -> &[ServerName] {
        &self.names
    }

    pub(crate) fn encoded_len(&self) -> usize {
        2 + self.entries_len()
    }

    fn entries_len(&self) -> usize {
        self.names
            .iter()
            .map(|name| 3 + name.name_data().len())
            .sum()
    }
}

impl TlsWrite for ServerNameList {
    fn encode<W: Write>(&self, writer: &mut W) -> io::Result<()> {
        writer.write_all(&(self.entries_len() as u16).to_be_bytes())?;
        for name in &self.names {
            name.encode(writer)?;
        }
        Ok(())
    }
}

impl TlsRead for ServerNameList {
    fn decode<R: Read>(reader: &mut R) -> io::Result<Self> {
        let mut length = [0; 2];
        reader.read_exact(&mut length)?;
        let mut entries = reader.take(u64::from(u16::from_be_bytes(length)));
        let mut names = Vec::new();
        while entries.limit() != 0 {
            names.push(ServerName::decode(&mut entries)?);
        }
        Self::new(names).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_and_decodes_server_name_list() -> io::Result<()> {
        let list = ServerNameList::new(vec![ServerName::with_str("example.com")?])?;
        let mut encoded = Vec::new();
        list.encode(&mut encoded)?;
        assert_eq!(encoded, b"\x00\x0E\x00\x00\x0Bexample.com");

        encoded.push(0xFF);
        let mut input = encoded.as_slice();
        assert_eq!(ServerNameList::decode(&mut input)?, list);
        assert_eq!(input, &[0xFF]);
        Ok(())
    }

    #[test]
    fn rejects_invalid_server_name_lists() -> io::Result<()> {
        let name = ServerName::with_str("example.com")?;
        assert_eq!(
            ServerNameList::new(vec![name.clone(), name])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );

        let mut duplicate = &b"\x00\x08\x00\x00\x01a\x00\x00\x01b"[..];
        assert_eq!(
            ServerNameList::decode(&mut duplicate).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        let mut truncated = &b"\x00\x03\x00\x00\x01a"[..];
        assert_eq!(
            ServerNameList::decode(&mut truncated).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        assert_eq!(truncated, b"a");
        Ok(())
    }
}
