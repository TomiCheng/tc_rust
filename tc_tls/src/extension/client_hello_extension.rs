use std::io::{self, Write};

use crate::{ExtensionType, ServerNameList, TlsWrite};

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

    pub(crate) fn encode<W: Write>(&self, writer: &mut W) -> io::Result<()> {
        writer.write_all(&self.extension_type().to_be_bytes())?;
        writer.write_all(&(self.data_len() as u16).to_be_bytes())?;
        match self {
            Self::ServerName(names) => names.encode(writer),
            Self::Raw { data, .. } => writer.write_all(data),
        }
    }
}
