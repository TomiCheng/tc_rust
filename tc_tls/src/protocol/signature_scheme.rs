use core::fmt;

/// 簽章演算法的兩位元組代碼（RFC 8446 第 4.2.3 節）。
///
/// 任何值都存得下；具名常數就是本 crate 能簽能驗的演算法。SHA-1 與 MD5 的舊代碼刻意不列。
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct SignatureScheme(u16);

impl SignatureScheme {
    pub const RSA_PKCS1_SHA256: Self = Self(0x0401);
    pub const RSA_PKCS1_SHA384: Self = Self(0x0501);
    pub const RSA_PKCS1_SHA512: Self = Self(0x0601);
    pub const ECDSA_SECP256R1_SHA256: Self = Self(0x0403);
    pub const ECDSA_SECP384R1_SHA384: Self = Self(0x0503);
    pub const ECDSA_SECP521R1_SHA512: Self = Self(0x0603);
    pub const RSA_PSS_RSAE_SHA256: Self = Self(0x0804);
    pub const RSA_PSS_RSAE_SHA384: Self = Self(0x0805);
    pub const RSA_PSS_RSAE_SHA512: Self = Self(0x0806);
    pub const ED25519: Self = Self(0x0807);
    pub const ED448: Self = Self(0x0808);
    pub const RSA_PSS_PSS_SHA256: Self = Self(0x0809);
    pub const RSA_PSS_PSS_SHA384: Self = Self(0x080A);
    pub const RSA_PSS_PSS_SHA512: Self = Self(0x080B);
    pub const MLDSA44: Self = Self(0x0904);
    pub const MLDSA65: Self = Self(0x0905);
    pub const MLDSA87: Self = Self(0x0906);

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

impl fmt::Display for SignatureScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match *self {
            Self::RSA_PKCS1_SHA256 => "rsa_pkcs1_sha256",
            Self::RSA_PKCS1_SHA384 => "rsa_pkcs1_sha384",
            Self::RSA_PKCS1_SHA512 => "rsa_pkcs1_sha512",
            Self::ECDSA_SECP256R1_SHA256 => "ecdsa_secp256r1_sha256",
            Self::ECDSA_SECP384R1_SHA384 => "ecdsa_secp384r1_sha384",
            Self::ECDSA_SECP521R1_SHA512 => "ecdsa_secp521r1_sha512",
            Self::RSA_PSS_RSAE_SHA256 => "rsa_pss_rsae_sha256",
            Self::RSA_PSS_RSAE_SHA384 => "rsa_pss_rsae_sha384",
            Self::RSA_PSS_RSAE_SHA512 => "rsa_pss_rsae_sha512",
            Self::ED25519 => "ed25519",
            Self::ED448 => "ed448",
            Self::RSA_PSS_PSS_SHA256 => "rsa_pss_pss_sha256",
            Self::RSA_PSS_PSS_SHA384 => "rsa_pss_pss_sha384",
            Self::RSA_PSS_PSS_SHA512 => "rsa_pss_pss_sha512",
            Self::MLDSA44 => "mldsa44",
            Self::MLDSA65 => "mldsa65",
            Self::MLDSA87 => "mldsa87",
            _ => return write!(f, "UNKNOWN 0x{:04X}", self.0),
        };
        f.write_str(name)
    }
}
