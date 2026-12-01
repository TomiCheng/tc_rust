use std::io::{self, Write};
use std::net::IpAddr;

use crate::{NameType, TlsWrite};

/// One name in a TLS server_name extension (RFC 6066, Section 3).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServerName {
    name_type: NameType,
    name_data: Vec<u8>,
}

impl ServerName {
    /// Creates an entry with 1 to 65535 bytes of name data.
    ///
    /// The caller supplies bytes in the format required by the name type.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the name data length is out of range.
    pub fn new(name_type: NameType, name_data: Vec<u8>) -> io::Result<Self> {
        if !(1..=usize::from(u16::MAX)).contains(&name_data.len()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "server name data must contain 1 to 65535 bytes",
            ));
        }

        Ok(Self {
            name_type,
            name_data,
        })
    }

    /// Creates an SNI host name from an ASCII DNS name.
    ///
    /// Supply internationalized labels in their ASCII A-label form. IP
    /// literals and names ending in a dot are rejected.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the string is not an ASCII DNS host name.
    pub fn with_str(host_name: &str) -> io::Result<Self> {
        let valid_labels = host_name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        });
        if host_name.len() > 253 || !valid_labels || host_name.parse::<IpAddr>().is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SNI requires an ASCII DNS host name",
            ));
        }

        Self::new(NameType::HOST_NAME, host_name.as_bytes().to_vec())
    }

    /// Returns the name identifier.
    pub fn name_type(&self) -> NameType {
        self.name_type
    }

    /// Returns the encoded name data.
    pub fn name_data(&self) -> &[u8] {
        &self.name_data
    }
}

impl TlsWrite for ServerName {
    fn encode<W: Write>(&self, writer: &mut W) -> io::Result<()> {
        self.name_type.encode(writer)?;
        writer.write_all(&(self.name_data.len() as u16).to_be_bytes())?;
        writer.write_all(&self.name_data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_host_name() -> io::Result<()> {
        let name = ServerName::with_str("example.com")?;
        let mut encoded = Vec::new();
        name.encode(&mut encoded)?;

        assert_eq!(encoded, b"\x00\x00\x0Bexample.com");
        Ok(())
    }
}
