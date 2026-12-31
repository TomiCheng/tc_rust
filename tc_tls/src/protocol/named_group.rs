use core::fmt;

/// 金鑰交換群組的兩位元組代碼（RFC 8446 第 4.2.7 節）。
///
/// 任何值都存得下；具名常數就是本 crate 能交換金鑰的群組。
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct NamedGroup(u16);

impl NamedGroup {
    pub const SECP256R1: Self = Self(0x0017);
    pub const SECP384R1: Self = Self(0x0018);
    pub const SECP521R1: Self = Self(0x0019);
    pub const X25519: Self = Self(0x001D);
    pub const X448: Self = Self(0x001E);

    /// 由數值建立。常數時間。
    pub const fn from_u16(id: u16) -> Self {
        Self(id)
    }

    /// 由線上順序的兩個位元組建立。常數時間。
    pub const fn from_be_bytes(bytes: [u8; 2]) -> Self {
        Self(u16::from_be_bytes(bytes))
    }

    /// 數值。常數時間。
    pub const fn as_u16(self) -> u16 {
        self.0
    }

    /// 線上順序的兩個位元組。常數時間。
    pub const fn to_be_bytes(self) -> [u8; 2] {
        self.0.to_be_bytes()
    }
}

impl fmt::Display for NamedGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match *self {
            Self::SECP256R1 => "secp256r1",
            Self::SECP384R1 => "secp384r1",
            Self::SECP521R1 => "secp521r1",
            Self::X25519 => "x25519",
            Self::X448 => "x448",
            _ => return write!(f, "UNKNOWN 0x{:04X}", self.0),
        };
        f.write_str(name)
    }
}
