use std::io::{self, Read, Write};

use super::{ExtensionType, ServerNameList};
use crate::{TlsRead, TlsWrite};

/// One extension entry in a ClientHello.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ClientHelloExtension {
    /// A server_name extension with a list of server names.
    ServerName(ServerNameList),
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
            Self::Raw { extension_type, .. } => *extension_type,
        }
    }

    pub(crate) fn data_len(&self) -> usize {
        match self {
            Self::ServerName(names) => names.encoded_len(),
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
            Self::Raw { data, .. } => writer.write_all(data),
        }
    }
}

impl TlsRead for ClientHelloExtension {
    /// Reads one extension, interpreting server_name as a ServerNameList.
    fn decode<R: Read>(reader: &mut R) -> io::Result<Self> {
        let mut header = [0; 4];
        reader.read_exact(&mut header)?;
        let extension_type = ExtensionType::from_be_bytes([header[0], header[1]]);
        let length = u16::from_be_bytes([header[2], header[3]]);

        if extension_type == ExtensionType::SERVER_NAME {
            let mut payload = reader.take(u64::from(length));
            let names = ServerNameList::decode(&mut payload)?;
            if payload.limit() != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "server_name list does not fill the extension payload",
                ));
            }
            return Ok(Self::ServerName(names));
        }

        let mut data = vec![0; usize::from(length)];
        reader.read_exact(&mut data)?;
        Ok(Self::Raw {
            extension_type,
            data,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extension::ServerName;

    #[test]
    fn round_trips_each_extension_variant() -> io::Result<()> {
        let names = ServerNameList::new(vec![ServerName::with_str("example.com")?])?;
        for (extension, expected) in [
            (
                ClientHelloExtension::ServerName(names),
                &b"\x00\x00\x00\x10\x00\x0E\x00\x00\x0Bexample.com"[..],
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
