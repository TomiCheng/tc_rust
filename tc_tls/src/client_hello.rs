use std::io::{self, Write};

use crate::extension::{ClientHelloExtension, ExtensionType};
use crate::{CipherSuite, ProtocolVersion, TlsWrite};

/// A TLS ClientHello handshake message body.
///
/// See [RFC 8446, Section 4.1.2](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.1.2).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClientHello {
    /// The version in the legacy field. TLS 1.3 uses `ProtocolVersion::TLS_1_2`
    /// here and advertises TLS 1.3 in the supported_versions extension.
    pub legacy_version: ProtocolVersion,
    /// The 32-byte client random.
    pub random: [u8; 32],
    /// The legacy session ID, up to 32 bytes.
    pub legacy_session_id: Vec<u8>,
    /// Offered cipher suite IDs in client preference order.
    pub cipher_suites: Vec<CipherSuite>,
    /// Offered legacy compression methods. TLS 1.3 requires a single zero byte.
    pub legacy_compression_methods: Vec<u8>,
    /// Extensions in wire order. `None` represents an omitted extension block
    /// in a legacy ClientHello.
    pub extensions: Option<Vec<ClientHelloExtension>>,
}

impl ClientHello {
    /// Creates a ClientHello that offers TLS 1.3 only.
    ///
    /// Supply a fresh cryptographically random value and a nonempty list of
    /// cipher suites in preference order. The legacy session ID starts empty.
    /// Add any other extensions required by the handshake to the extension list.
    pub fn tls1_3(random: [u8; 32], cipher_suites: Vec<CipherSuite>) -> Self {
        let version = ProtocolVersion::TLS_1_3.to_be_bytes();
        Self {
            legacy_version: ProtocolVersion::TLS_1_2,
            random,
            legacy_session_id: Vec::new(),
            cipher_suites,
            legacy_compression_methods: vec![0],
            extensions: Some(vec![ClientHelloExtension::Raw {
                extension_type: ExtensionType::SUPPORTED_VERSIONS,
                data: vec![2, version[0], version[1]],
            }]),
        }
    }
}

impl TlsWrite for ClientHello {
    /// Writes the ClientHello body. The caller writes the handshake header.
    ///
    /// Checks vector lengths before writing. Negotiation and extension
    /// semantics are handled by the handshake layer.
    fn encode<W: Write>(&self, writer: &mut W) -> io::Result<()> {
        let session_id_len = self.legacy_session_id.len();
        if session_id_len > 32 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ClientHello session ID exceeds 32 bytes",
            ));
        }

        let cipher_suite_count = self.cipher_suites.len();
        if !(1..=usize::from(u16::MAX / 2)).contains(&cipher_suite_count) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid ClientHello cipher suite count",
            ));
        }
        let cipher_suites_len = (cipher_suite_count * 2) as u16;

        let compression_len = self.legacy_compression_methods.len();
        if !(1..=usize::from(u8::MAX)).contains(&compression_len) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid ClientHello compression method count",
            ));
        }

        let mut extensions_len = 0;
        if let Some(extensions) = &self.extensions {
            for extension in extensions {
                let data_len = extension.data_len();
                let remaining = usize::from(u16::MAX) - extensions_len;
                if remaining < 4 || data_len > remaining - 4 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "ClientHello extension block exceeds 65535 bytes",
                    ));
                }
                extensions_len += 4 + data_len;
            }
        }

        writer.write_all(&self.legacy_version.to_be_bytes())?;
        writer.write_all(&self.random)?;
        writer.write_all(&[session_id_len as u8])?;
        writer.write_all(&self.legacy_session_id)?;
        writer.write_all(&cipher_suites_len.to_be_bytes())?;
        for suite in &self.cipher_suites {
            writer.write_all(&suite.to_be_bytes())?;
        }
        writer.write_all(&[compression_len as u8])?;
        writer.write_all(&self.legacy_compression_methods)?;
        if let Some(extensions) = &self.extensions {
            writer.write_all(&(extensions_len as u16).to_be_bytes())?;
            for extension in extensions {
                extension.encode(writer)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extension::{ServerName, ServerNameList};

    #[test]
    fn encodes_typed_server_name_and_raw_supported_versions() -> io::Result<()> {
        let mut hello = ClientHello::tls1_3([0; 32], vec![CipherSuite::TLS_AES_128_GCM_SHA256]);
        let names = ServerNameList::new(vec![ServerName::with_str("example.com")?])?;
        hello
            .extensions
            .as_mut()
            .unwrap()
            .push(ClientHelloExtension::ServerName(names));

        let mut encoded = Vec::new();
        hello.encode(&mut encoded)?;
        assert_eq!(
            &encoded[41..],
            b"\x00\x1B\x00\x2B\x00\x03\x02\x03\x04\x00\x00\x00\x10\x00\x0E\x00\x00\x0Bexample.com"
        );
        Ok(())
    }
}
