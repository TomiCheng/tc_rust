use std::borrow::Cow;
use std::io::{self, Read, Write};
use std::str::{self, Utf8Error};

use crate::{TlsRead, TlsWrite};

/// One opaque protocol identifier used in ALPN (RFC 7301, Section 3.1).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct ProtocolName(Cow<'static, [u8]>);

impl ProtocolName {
    pub const HTTP_1_1: Self = Self(Cow::Borrowed(b"http/1.1"));
    pub const SPDY_1: Self = Self(Cow::Borrowed(b"spdy/1"));
    pub const SPDY_2: Self = Self(Cow::Borrowed(b"spdy/2"));
    pub const SPDY_3: Self = Self(Cow::Borrowed(b"spdy/3"));
    pub const STUN_TURN: Self = Self(Cow::Borrowed(b"stun.turn"));
    pub const STUN_NAT_DISCOVERY: Self = Self(Cow::Borrowed(b"stun.nat-discovery"));
    pub const HTTP_2_TLS: Self = Self(Cow::Borrowed(b"h2"));
    pub const HTTP_2_TCP: Self = Self(Cow::Borrowed(b"h2c"));
    pub const WEB_RTC: Self = Self(Cow::Borrowed(b"webrtc"));
    pub const WEB_RTC_CONFIDENTIAL: Self = Self(Cow::Borrowed(b"c-webrtc"));
    pub const FTP: Self = Self(Cow::Borrowed(b"ftp"));
    pub const IMAP: Self = Self(Cow::Borrowed(b"imap"));
    pub const POP3: Self = Self(Cow::Borrowed(b"pop3"));
    pub const MANAGE_SIEVE: Self = Self(Cow::Borrowed(b"managesieve"));
    pub const COAP: Self = Self(Cow::Borrowed(b"coap"));
    pub const XMPP_CLIENT: Self = Self(Cow::Borrowed(b"xmpp-client"));
    pub const XMPP_SERVER: Self = Self(Cow::Borrowed(b"xmpp-server"));
    pub const ACME_TLS_1: Self = Self(Cow::Borrowed(b"acme-tls/1"));
    pub const OASIS_MQTT: Self = Self(Cow::Borrowed(b"mqtt"));
    pub const DNS_OVER_TLS: Self = Self(Cow::Borrowed(b"dot"));
    pub const NTSKE_1: Self = Self(Cow::Borrowed(b"ntske/1"));
    pub const SUN_RPC: Self = Self(Cow::Borrowed(b"sunrpc"));
    pub const HTTP_3: Self = Self(Cow::Borrowed(b"h3"));
    pub const SMB_2: Self = Self(Cow::Borrowed(b"smb"));
    pub const IRC: Self = Self(Cow::Borrowed(b"irc"));
    pub const NNTP_READING: Self = Self(Cow::Borrowed(b"nntp"));
    pub const NNTP_TRANSIT: Self = Self(Cow::Borrowed(b"nnsp"));
    pub const DNS_OVER_QUIC: Self = Self(Cow::Borrowed(b"doq"));

    /// Creates a protocol name from 1 to 255 bytes.
    ///
    /// Returns `InvalidInput` if the byte length is outside that range.
    ///
    /// 變動時間，只能用於公開值：內容在握手中以明文傳送。
    pub fn from_bytes(bytes: &[u8]) -> io::Result<Self> {
        if !(1..=usize::from(u8::MAX)).contains(&bytes.len()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ALPN protocol name must contain 1 to 255 bytes",
            ));
        }

        Ok(Self(Cow::Owned(bytes.to_vec())))
    }

    /// Creates a protocol name from the string's UTF-8 bytes.
    ///
    /// 變動時間，只能用於公開值：內容在握手中以明文傳送。
    pub fn with_str(name: &str) -> io::Result<Self> {
        Self::from_bytes(name.as_bytes())
    }

    /// Returns the protocol identifier as bytes.
    ///
    /// 常數時間。
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Interprets the protocol identifier as UTF-8.
    ///
    /// 變動時間，只能用於公開值：內容在握手中以明文傳送。
    pub fn as_str(&self) -> Result<&str, Utf8Error> {
        str::from_utf8(self.as_bytes())
    }
}

impl TlsWrite for ProtocolName {
    fn encode<W: Write>(&self, writer: &mut W) -> io::Result<()> {
        writer.write_all(&[self.0.len() as u8])?;
        writer.write_all(self.as_bytes())
    }
}

impl TlsRead for ProtocolName {
    fn decode<R: Read>(reader: &mut R) -> io::Result<Self> {
        let mut length = [0];
        reader.read_exact(&mut length)?;
        if length[0] == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ALPN protocol name must not be empty",
            ));
        }

        let mut bytes = vec![0; usize::from(length[0])];
        reader.read_exact(&mut bytes)?;
        Ok(Self(Cow::Owned(bytes)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_protocol_names_and_preserves_opaque_bytes() -> io::Result<()> {
        for (name, expected) in [
            (ProtocolName::HTTP_2_TLS, &b"\x02h2"[..]),
            (ProtocolName::from_bytes(&[0xFF])?, &b"\x01\xFF"[..]),
        ] {
            let mut encoded = Vec::new();
            name.encode(&mut encoded)?;
            assert_eq!(encoded, expected);

            let mut input = expected;
            assert_eq!(ProtocolName::decode(&mut input)?, name);
            assert!(input.is_empty());
        }
        Ok(())
    }

    #[test]
    fn rejects_invalid_lengths() {
        for bytes in [&[][..], &[0; 256][..]] {
            assert_eq!(
                ProtocolName::from_bytes(bytes).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        let mut empty_name = &b"\x00"[..];
        assert_eq!(
            ProtocolName::decode(&mut empty_name).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        let mut truncated_name = &b"\x02h"[..];
        assert_eq!(
            ProtocolName::decode(&mut truncated_name)
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
}
