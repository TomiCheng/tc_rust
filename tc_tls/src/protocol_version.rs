use core::fmt;

/// The two-byte version identifier used by TLS and DTLS.
///
/// An identifier can be stored before the handshake decides whether to negotiate it.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ProtocolVersion(u16);

impl ProtocolVersion {
    pub const SSL_3_0: Self = Self(0x0300);
    pub const TLS_1_0: Self = Self(0x0301);
    pub const TLS_1_1: Self = Self(0x0302);
    pub const TLS_1_2: Self = Self(0x0303);
    pub const TLS_1_3: Self = Self(0x0304);
    pub const DTLS_1_0: Self = Self(0xfeff);
    pub const DTLS_1_2: Self = Self(0xfefd);
    pub const DTLS_1_3: Self = Self(0xfefc);

    /// Stores the two bytes in wire order, including unrecognized identifiers.
    ///
    /// 常數時間。
    pub const fn from_be_bytes(bytes: [u8; 2]) -> Self {
        Self(u16::from_be_bytes(bytes))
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

    pub(crate) const fn is_dtls(self) -> bool {
        self.major() == 0xfe
    }

    // 比 (D)TLS 1.2 舊：PRF、簽章與 cipher suite 都不同
    pub(crate) const fn is_below_tls12(self) -> bool {
        matches!(self, Self::TLS_1_0 | Self::TLS_1_1 | Self::DTLS_1_0)
    }

    // 兩者同屬 TLS 或 DTLS 時，是否比較新；DTLS 的號碼愈新愈小
    pub(crate) const fn is_newer_than(self, other: Self) -> bool {
        if self.is_dtls() {
            self.0 < other.0
        } else {
            self.0 > other.0
        }
    }

    /// Returns the first version byte.
    ///
    /// 常數時間。
    pub const fn major(self) -> u8 {
        self.to_be_bytes()[0]
    }

    /// Returns the second version byte.
    ///
    /// 常數時間。
    pub const fn minor(self) -> u8 {
        self.to_be_bytes()[1]
    }
}

impl fmt::Display for ProtocolVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match *self {
            Self::SSL_3_0 => "SSL 3.0",
            Self::TLS_1_0 => "TLS 1.0",
            Self::TLS_1_1 => "TLS 1.1",
            Self::TLS_1_2 => "TLS 1.2",
            Self::TLS_1_3 => "TLS 1.3",
            Self::DTLS_1_0 => "DTLS 1.0",
            Self::DTLS_1_2 => "DTLS 1.2",
            Self::DTLS_1_3 => "DTLS 1.3",
            _ => {
                let family = match self.major() {
                    0x03 => "TLS",
                    0xfe => "DTLS",
                    _ => "UNKNOWN",
                };
                return write!(f, "{family} 0x{:04X}", self.0);
            }
        };
        f.write_str(name)
    }
}
