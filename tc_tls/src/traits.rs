use std::io::{self, Read, Write};

/// Encodes a TLS value in its wire format.
pub trait TlsWrite {
    fn encode<W: Write>(&self, writer: &mut W) -> io::Result<()>;
}

/// Decodes one TLS value from its wire format.
pub trait TlsRead: Sized {
    fn decode<R: Read>(reader: &mut R) -> io::Result<Self>;
}
