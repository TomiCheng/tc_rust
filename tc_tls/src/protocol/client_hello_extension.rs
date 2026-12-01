use std::io::{self, Read, Write};

use super::{ExtensionType, MaxFragmentLength, ProtocolNameList, ServerNameList};
use crate::{TlsRead, TlsWrite};

/// One extension entry in a ClientHello.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ClientHelloExtension {
    /// A server_name extension with a list of server names.
    ServerName(ServerNameList),
    /// An ALPN extension with a list of offered protocols.
    Alpn(ProtocolNameList),
    /// A proposed maximum TLS plaintext fragment length.
    MaxFragmentLength(MaxFragmentLength),
    /// Indicates support for sending a CertificateURL handshake message (RFC 6066, Section 5).
    ClientCertificateUrl,
    /// An extension with an opaque payload.
    Raw {
        extension_type: ExtensionType,
        data: Vec<u8>,
    },
}

impl ClientHelloExtension {
    /// Returns the wire identifier of the extension.
    pub fn extension_type(&self) -> ExtensionType {
        match self {
            Self::ServerName(_) => ExtensionType::SERVER_NAME,
            Self::Alpn(_) => ExtensionType::APPLICATION_LAYER_PROTOCOL_NEGOTIATION,
            Self::MaxFragmentLength(_) => ExtensionType::MAX_FRAGMENT_LENGTH,
            Self::ClientCertificateUrl => ExtensionType::CLIENT_CERTIFICATE_URL,
            Self::Raw { extension_type, .. } => *extension_type,
        }
    }

    pub(crate) fn data_len(&self) -> usize {
        match self {
            Self::ServerName(names) => names.encoded_len(),
            Self::Alpn(names) => names.encoded_len(),
            Self::MaxFragmentLength(_) => 1,
            Self::ClientCertificateUrl => 0,
            Self::Raw { data, .. } => data.len(),
        }
    }
}

impl TlsWrite for ClientHelloExtension {
    /// Writes one extension, including its type and payload length.
    fn encode<W: Write>(&self, writer: &mut W) -> io::Result<()> {
        let length = u16::try_from(self.data_len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "TLS extension payload exceeds 65535 bytes",
            )
        })?;
        writer.write_all(&self.extension_type().to_be_bytes())?;
        writer.write_all(&length.to_be_bytes())?;
        match self {
            Self::ServerName(names) => names.encode(writer),
            Self::Alpn(names) => names.encode(writer),
            Self::MaxFragmentLength(length) => length.encode(writer),
            Self::ClientCertificateUrl => Ok(()),
            Self::Raw { data, .. } => writer.write_all(data),
        }
    }
}

impl TlsRead for ClientHelloExtension {
    /// Reads one extension and decodes its payload when the type is supported.
    fn decode<R: Read>(reader: &mut R) -> io::Result<Self> {
        let mut header = [0; 4];
        reader.read_exact(&mut header)?;
        let extension_type = ExtensionType::from_be_bytes([header[0], header[1]]);
        let length = u16::from_be_bytes([header[2], header[3]]);

        let mut payload = reader.take(u64::from(length));
        let extension = match extension_type {
            ExtensionType::SERVER_NAME => Self::ServerName(ServerNameList::decode(&mut payload)?),
            ExtensionType::MAX_FRAGMENT_LENGTH => {
                Self::MaxFragmentLength(MaxFragmentLength::decode(&mut payload)?)
            }
            ExtensionType::CLIENT_CERTIFICATE_URL => Self::ClientCertificateUrl,
            ExtensionType::APPLICATION_LAYER_PROTOCOL_NEGOTIATION => {
                Self::Alpn(ProtocolNameList::decode(&mut payload)?)
            }
            _ => {
                let mut data = vec![0; usize::from(length)];
                payload.read_exact(&mut data)?;
                Self::Raw {
                    extension_type,
                    data,
                }
            }
        };
        if payload.limit() != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "extension data does not fill the declared payload",
            ));
        }
        Ok(extension)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{ProtocolName, ServerName};

    #[test]
    fn round_trips_each_extension_variant() -> io::Result<()> {
        let names = ServerNameList::new(vec![ServerName::with_str("example.com")?])?;
        for (extension, expected) in [
            (
                ClientHelloExtension::ServerName(names),
                &b"\x00\x00\x00\x10\x00\x0E\x00\x00\x0Bexample.com"[..],
            ),
            (
                ClientHelloExtension::Alpn(ProtocolNameList::new(vec![
                    ProtocolName::HTTP_2_TLS,
                    ProtocolName::HTTP_1_1,
                ])?),
                &b"\x00\x10\x00\x0E\x00\x0C\x02h2\x08http/1.1"[..],
            ),
            (
                ClientHelloExtension::ClientCertificateUrl,
                &b"\x00\x02\x00\x00"[..],
            ),
            (
                ClientHelloExtension::Raw {
                    extension_type: ExtensionType::from_u16(0xAAAA),
                    data: vec![0x01, 0x02],
                },
                &b"\xAA\xAA\x00\x02\x01\x02"[..],
            ),
        ] {
            let mut encoded = Vec::new();
            extension.encode(&mut encoded)?;
            assert_eq!(encoded, expected);
            encoded.push(0xFF);

            let mut input = encoded.as_slice();
            assert_eq!(ClientHelloExtension::decode(&mut input)?, extension);
            assert_eq!(input, &[0xFF]);
        }
        Ok(())
    }

    #[test]
    fn rejects_a_server_name_entry_crossing_the_extension_boundary() {
        let mut input = &b"\x00\x00\x00\x05\x00\x04\x00\x00\x01a"[..];
        assert_eq!(
            ClientHelloExtension::decode(&mut input).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        assert_eq!(input, b"a");
    }

    #[test]
    fn rejects_empty_alpn_and_length_mismatches() {
        for mut input in [
            &b"\x00\x10\x00\x02\x00\x00"[..],
            &b"\x00\x10\x00\x06\x00\x03\x02h2\x00"[..],
        ] {
            assert_eq!(
                ClientHelloExtension::decode(&mut input).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn round_trips_max_fragment_lengths() -> io::Result<()> {
        for (code, length, bytes) in [
            (1, MaxFragmentLength::Bytes512, 512),
            (2, MaxFragmentLength::Bytes1024, 1024),
            (3, MaxFragmentLength::Bytes2048, 2048),
            (4, MaxFragmentLength::Bytes4096, 4096),
        ] {
            assert_eq!(length.fragment_length(), bytes);
            let extension = ClientHelloExtension::MaxFragmentLength(length);
            let mut encoded = Vec::new();
            extension.encode(&mut encoded)?;
            assert_eq!(encoded, [0x00, 0x01, 0x00, 0x01, code]);
            assert_eq!(
                ClientHelloExtension::decode(&mut encoded.as_slice())?,
                extension
            );
        }
        Ok(())
    }

    #[test]
    fn rejects_invalid_max_fragment_length_extensions() {
        for (mut input, expected) in [
            (&b"\x00\x01\x00\x00"[..], io::ErrorKind::UnexpectedEof),
            (&b"\x00\x01\x00\x01\x05"[..], io::ErrorKind::InvalidData),
            (&b"\x00\x01\x00\x02\x01\x00"[..], io::ErrorKind::InvalidData),
        ] {
            assert_eq!(
                ClientHelloExtension::decode(&mut input).unwrap_err().kind(),
                expected
            );
        }
    }

    #[test]
    fn rejects_nonempty_client_certificate_url() {
        let mut input = &b"\x00\x02\x00\x01\x00"[..];
        assert_eq!(
            ClientHelloExtension::decode(&mut input).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn rejects_an_oversized_payload_before_writing() {
        let extension = ClientHelloExtension::Raw {
            extension_type: ExtensionType::PADDING,
            data: vec![0; usize::from(u16::MAX) + 1],
        };
        let mut output = Vec::new();
        assert_eq!(
            extension.encode(&mut output).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(output.is_empty());
    }
}
