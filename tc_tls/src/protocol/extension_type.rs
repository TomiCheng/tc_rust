/// A two-byte TLS extension identifier.
///
/// All wire values can be stored, including unrecognized identifiers.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ExtensionType(u16);

impl ExtensionType {
    pub const SERVER_NAME: Self = Self(0);
    pub const MAX_FRAGMENT_LENGTH: Self = Self(1);
    pub const CLIENT_CERTIFICATE_URL: Self = Self(2);
    pub const TRUSTED_CA_KEYS: Self = Self(3);
    pub const TRUNCATED_HMAC: Self = Self(4);
    pub const STATUS_REQUEST: Self = Self(5);
    pub const USER_MAPPING: Self = Self(6);
    pub const CLIENT_AUTHZ: Self = Self(7);
    pub const SERVER_AUTHZ: Self = Self(8);
    pub const CERT_TYPE: Self = Self(9);
    pub const SUPPORTED_GROUPS: Self = Self(10);
    pub const EC_POINT_FORMATS: Self = Self(11);
    pub const SRP: Self = Self(12);
    pub const SIGNATURE_ALGORITHMS: Self = Self(13);
    pub const USE_SRTP: Self = Self(14);
    pub const HEARTBEAT: Self = Self(15);
    pub const APPLICATION_LAYER_PROTOCOL_NEGOTIATION: Self = Self(16);
    pub const STATUS_REQUEST_V2: Self = Self(17);
    pub const SIGNED_CERTIFICATE_TIMESTAMP: Self = Self(18);
    pub const CLIENT_CERTIFICATE_TYPE: Self = Self(19);
    pub const SERVER_CERTIFICATE_TYPE: Self = Self(20);
    pub const PADDING: Self = Self(21);
    pub const ENCRYPT_THEN_MAC: Self = Self(22);
    pub const EXTENDED_MASTER_SECRET: Self = Self(23);
    pub const TOKEN_BINDING: Self = Self(24);
    pub const CACHED_INFO: Self = Self(25);
    pub const COMPRESS_CERTIFICATE: Self = Self(27);
    pub const RECORD_SIZE_LIMIT: Self = Self(28);
    pub const SESSION_TICKET: Self = Self(35);
    pub const PRE_SHARED_KEY: Self = Self(41);
    pub const EARLY_DATA: Self = Self(42);
    pub const SUPPORTED_VERSIONS: Self = Self(43);
    pub const COOKIE: Self = Self(44);
    pub const PSK_KEY_EXCHANGE_MODES: Self = Self(45);
    pub const CERTIFICATE_AUTHORITIES: Self = Self(47);
    pub const OID_FILTERS: Self = Self(48);
    pub const POST_HANDSHAKE_AUTH: Self = Self(49);
    pub const SIGNATURE_ALGORITHMS_CERT: Self = Self(50);
    pub const KEY_SHARE: Self = Self(51);
    pub const CONNECTION_ID: Self = Self(54);
    pub const RENEGOTIATION_INFO: Self = Self(0xff01);

    /// Stores a numeric identifier.
    ///
    /// 常數時間。
    pub const fn from_u16(id: u16) -> Self {
        Self(id)
    }

    /// Stores the two bytes in wire order.
    ///
    /// 常數時間。
    pub const fn from_be_bytes(bytes: [u8; 2]) -> Self {
        Self::from_u16(u16::from_be_bytes(bytes))
    }

    /// Returns the numeric identifier.
    ///
    /// 常數時間。
    pub const fn as_u16(self) -> u16 {
        self.0
    }

    /// Returns the identifier in wire order.
    ///
    /// 常數時間。
    pub const fn to_be_bytes(self) -> [u8; 2] {
        self.0.to_be_bytes()
    }
}
