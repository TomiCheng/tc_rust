use std::io::{self, Read, Write};

use crate::protocol::ClientHelloExtension;
use crate::{CipherSuite, ProtocolVersion, TlsRead, TlsWrite};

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
    /// The cookie a DTLS server asked for in HelloVerifyRequest, up to 255 bytes.
    /// It is on the wire only when `legacy_version` is a DTLS version.
    pub cookie: Vec<u8>,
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
    ///
    /// 常數時間。
    pub fn tls1_3(random: [u8; 32], cipher_suites: Vec<CipherSuite>) -> Self {
        Self {
            legacy_version: ProtocolVersion::TLS_1_2,
            random,
            legacy_session_id: Vec::new(),
            cookie: Vec::new(),
            cipher_suites,
            legacy_compression_methods: vec![0],
            extensions: Some(vec![ClientHelloExtension::SupportedVersions(vec![
                ProtocolVersion::TLS_1_3,
            ])]),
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

        let dtls = self.legacy_version.is_dtls();
        let cookie_len = self.cookie.len();
        if cookie_len > if dtls { usize::from(u8::MAX) } else { 0 } {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ClientHello cookie exceeds 255 bytes or is not for DTLS",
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
        if dtls {
            writer.write_all(&[cookie_len as u8])?;
            writer.write_all(&self.cookie)?;
        }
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

impl TlsRead for ClientHello {
    /// 讀取 ClientHello 的內容，不含握手訊息的標頭。
    ///
    /// 只檢查結構：長度、向量的上下限，以及 `reader` 恰好讀完。版本、演算法與擴充的取捨由握手層判斷。
    fn decode<R: Read>(reader: &mut R) -> io::Result<Self> {
        fn invalid(message: &'static str) -> io::Error {
            io::Error::new(io::ErrorKind::InvalidData, message)
        }
        fn vec8<R: Read>(reader: &mut R) -> io::Result<Vec<u8>> {
            let mut length = [0];
            reader.read_exact(&mut length)?;
            let mut bytes = vec![0; usize::from(length[0])];
            reader.read_exact(&mut bytes)?;
            Ok(bytes)
        }

        let mut version = [0; 2];
        reader.read_exact(&mut version)?;
        let legacy_version = ProtocolVersion::from_be_bytes(version);
        let mut random = [0; 32];
        reader.read_exact(&mut random)?;
        let legacy_session_id = vec8(reader)?;
        if legacy_session_id.len() > 32 {
            return Err(invalid("ClientHello session ID exceeds 32 bytes"));
        }
        let cookie = if legacy_version.is_dtls() {
            vec8(reader)?
        } else {
            Vec::new()
        };

        let mut length = [0; 2];
        reader.read_exact(&mut length)?;
        let mut suites = vec![0; usize::from(u16::from_be_bytes(length))];
        reader.read_exact(&mut suites)?;
        let (suites, []) = suites.as_chunks::<2>() else {
            return Err(invalid("odd length of ClientHello cipher suites"));
        };
        if suites.is_empty() {
            return Err(invalid("ClientHello without cipher suites"));
        }
        let cipher_suites = suites
            .iter()
            .map(|&suite| CipherSuite::from_be_bytes(suite))
            .collect();

        let legacy_compression_methods = vec8(reader)?;
        if legacy_compression_methods.is_empty() {
            return Err(invalid("ClientHello without compression methods"));
        }

        // 舊的 ClientHello 可以整塊沒有擴充
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest)?;
        let extensions = match rest.split_first_chunk::<2>() {
            None if rest.is_empty() => None,
            Some((&length, mut block))
                if block.len() == usize::from(u16::from_be_bytes(length)) =>
            {
                let mut extensions = Vec::new();
                while !block.is_empty() {
                    extensions.push(ClientHelloExtension::decode(&mut block)?);
                }
                Some(extensions)
            }
            _ => return Err(invalid("malformed ClientHello extension block")),
        };

        Ok(Self {
            legacy_version,
            random,
            legacy_session_id,
            cookie,
            cipher_suites,
            legacy_compression_methods,
            extensions,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{ServerName, ServerNameList};

    #[test]
    fn encodes_typed_server_name_and_supported_versions() -> io::Result<()> {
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

    #[test]
    fn the_cookie_follows_the_session_id_and_only_exists_in_dtls() -> io::Result<()> {
        let mut hello = ClientHello::tls1_3([0; 32], vec![CipherSuite::TLS_AES_128_GCM_SHA256]);
        hello.legacy_session_id = vec![1];
        hello.cookie = vec![8, 9];
        assert!(hello.encode(&mut Vec::new()).is_err());

        hello.legacy_version = ProtocolVersion::DTLS_1_2;
        let mut encoded = Vec::new();
        hello.encode(&mut encoded)?;
        assert_eq!(encoded[..2], [0xFE, 0xFD]);
        assert_eq!(encoded[34..41], [1, 1, 2, 8, 9, 0, 2]);
        assert_eq!(ClientHello::decode(&mut encoded.as_slice())?, hello);

        hello.cookie = vec![0; 256];
        assert!(hello.encode(&mut Vec::new()).is_err());
        Ok(())
    }

    #[test]
    fn a_client_hello_decodes_back_and_rejects_every_truncation() -> io::Result<()> {
        let mut hello = ClientHello::tls1_3([7; 32], vec![CipherSuite::TLS_AES_128_GCM_SHA256]);
        hello.legacy_session_id = vec![1, 2, 3];
        let mut encoded = Vec::new();
        hello.encode(&mut encoded)?;
        assert_eq!(ClientHello::decode(&mut encoded.as_slice())?, hello);

        // 唯一合法的截斷是恰好少了整塊擴充
        let without_extensions = encoded.len() - 9;
        for len in (0..encoded.len()).filter(|&len| len != without_extensions) {
            assert!(ClientHello::decode(&mut &encoded[..len]).is_err(), "{len}");
        }
        let legacy = ClientHello::decode(&mut &encoded[..without_extensions])?;
        assert_eq!(legacy.extensions, None);
        Ok(())
    }
}
