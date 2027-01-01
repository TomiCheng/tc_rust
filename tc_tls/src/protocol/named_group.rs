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
    /// 只能用在 TLS 1.2；TLS 1.3 用 [`BRAINPOOLP256R1_TLS13`](Self::BRAINPOOLP256R1_TLS13)。
    pub const BRAINPOOLP256R1: Self = Self(0x001A);
    /// 只能用在 TLS 1.2；TLS 1.3 用 [`BRAINPOOLP384R1_TLS13`](Self::BRAINPOOLP384R1_TLS13)。
    pub const BRAINPOOLP384R1: Self = Self(0x001B);
    /// 只能用在 TLS 1.2；TLS 1.3 用 [`BRAINPOOLP512R1_TLS13`](Self::BRAINPOOLP512R1_TLS13)。
    pub const BRAINPOOLP512R1: Self = Self(0x001C);
    pub const X25519: Self = Self(0x001D);
    pub const X448: Self = Self(0x001E);
    /// 只能用在 TLS 1.3（RFC 8734）。
    pub const BRAINPOOLP256R1_TLS13: Self = Self(0x001F);
    /// 只能用在 TLS 1.3（RFC 8734）。
    pub const BRAINPOOLP384R1_TLS13: Self = Self(0x0020);
    /// 只能用在 TLS 1.3（RFC 8734）。
    pub const BRAINPOOLP512R1_TLS13: Self = Self(0x0021);
    /// 國密的 sm2p256v1，只能用在 TLS 1.3（RFC 8998）。
    pub const CURVE_SM2: Self = Self(0x0029);
    /// 只有 ML-KEM，沒有傳統的群組一起保護；只能用在 TLS 1.3。
    pub const MLKEM512: Self = Self(0x0200);
    /// 只有 ML-KEM，沒有傳統的群組一起保護；只能用在 TLS 1.3。
    pub const MLKEM768: Self = Self(0x0201);
    /// 只有 ML-KEM，沒有傳統的群組一起保護；只能用在 TLS 1.3。
    pub const MLKEM1024: Self = Self(0x0202);
    /// P-256 與 ML-KEM-768 的混合，只要其中一個沒有被破解就安全；只能用在 TLS 1.3。
    pub const SECP256R1_MLKEM768: Self = Self(0x11EB);
    /// X25519 與 ML-KEM-768 的混合，只要其中一個沒有被破解就安全；只能用在 TLS 1.3。
    pub const X25519_MLKEM768: Self = Self(0x11EC);
    /// P-384 與 ML-KEM-1024 的混合，只要其中一個沒有被破解就安全；只能用在 TLS 1.3。
    pub const SECP384R1_MLKEM1024: Self = Self(0x11ED);

    /// 2048 位元的有限體 Diffie-Hellman（RFC 7919），只用在 TLS 1.2 以下的 DHE。
    #[cfg(feature = "legacy")]
    pub const FFDHE2048: Self = Self(0x0100);
    /// 3072 位元的有限體 Diffie-Hellman（RFC 7919），只用在 TLS 1.2 以下的 DHE。
    #[cfg(feature = "legacy")]
    pub const FFDHE3072: Self = Self(0x0101);
    /// 4096 位元的有限體 Diffie-Hellman（RFC 7919），只用在 TLS 1.2 以下的 DHE。
    #[cfg(feature = "legacy")]
    pub const FFDHE4096: Self = Self(0x0102);
    /// 6144 位元的有限體 Diffie-Hellman（RFC 7919），只用在 TLS 1.2 以下的 DHE。
    #[cfg(feature = "legacy")]
    pub const FFDHE6144: Self = Self(0x0103);
    /// 8192 位元的有限體 Diffie-Hellman（RFC 7919），只用在 TLS 1.2 以下的 DHE。
    #[cfg(feature = "legacy")]
    pub const FFDHE8192: Self = Self(0x0104);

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
            Self::BRAINPOOLP256R1 => "brainpoolP256r1",
            Self::BRAINPOOLP384R1 => "brainpoolP384r1",
            Self::BRAINPOOLP512R1 => "brainpoolP512r1",
            Self::X25519 => "x25519",
            Self::X448 => "x448",
            Self::BRAINPOOLP256R1_TLS13 => "brainpoolP256r1tls13",
            Self::BRAINPOOLP384R1_TLS13 => "brainpoolP384r1tls13",
            Self::BRAINPOOLP512R1_TLS13 => "brainpoolP512r1tls13",
            Self::CURVE_SM2 => "curveSM2",
            Self::MLKEM512 => "MLKEM512",
            Self::MLKEM768 => "MLKEM768",
            Self::MLKEM1024 => "MLKEM1024",
            Self::SECP256R1_MLKEM768 => "SecP256r1MLKEM768",
            Self::X25519_MLKEM768 => "X25519MLKEM768",
            Self::SECP384R1_MLKEM1024 => "SecP384r1MLKEM1024",
            #[cfg(feature = "legacy")]
            Self::FFDHE2048 => "ffdhe2048",
            #[cfg(feature = "legacy")]
            Self::FFDHE3072 => "ffdhe3072",
            #[cfg(feature = "legacy")]
            Self::FFDHE4096 => "ffdhe4096",
            #[cfg(feature = "legacy")]
            Self::FFDHE6144 => "ffdhe6144",
            #[cfg(feature = "legacy")]
            Self::FFDHE8192 => "ffdhe8192",
            _ => return write!(f, "UNKNOWN 0x{:04X}", self.0),
        };
        f.write_str(name)
    }
}
