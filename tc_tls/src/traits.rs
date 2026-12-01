use std::io::{self, Write};

/// Encodes a TLS value in its wire format.
pub trait TlsWrite {
    fn encode<W: Write>(&self, writer: &mut W) -> io::Result<()>;
}
