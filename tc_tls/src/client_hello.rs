use crate::{CipherSuite, ProtocolVersion};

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

/// One extension entry in a ClientHello.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClientHelloExtension {
    /// The wire identifier of the extension.
    pub extension_type: u16,
    /// The extension payload, excluding the type and length fields.
    pub data: Vec<u8>,
}
