use core::fmt;

/// 簽章演算法的兩位元組代碼（RFC 8446 第 4.2.3 節）。
///
/// 任何值都存得下；具名常數就是本 crate 能簽能驗的演算法。SHA-1 與 DSA 的舊代碼要開 `legacy`
/// feature 才有。
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct SignatureScheme(u16);

impl SignatureScheme {
    pub const RSA_PKCS1_SHA256: Self = Self(0x0401);
    pub const RSA_PKCS1_SHA384: Self = Self(0x0501);
    pub const RSA_PKCS1_SHA512: Self = Self(0x0601);
    pub const ECDSA_SECP256R1_SHA256: Self = Self(0x0403);
    pub const ECDSA_SECP384R1_SHA384: Self = Self(0x0503);
    pub const ECDSA_SECP521R1_SHA512: Self = Self(0x0603);
    /// 國密的 SM2 加 SM3，只能用在 TLS 1.3（RFC 8998）。
    pub const SM2SIG_SM3: Self = Self(0x0708);
    pub const RSA_PSS_RSAE_SHA256: Self = Self(0x0804);
    pub const RSA_PSS_RSAE_SHA384: Self = Self(0x0805);
    pub const RSA_PSS_RSAE_SHA512: Self = Self(0x0806);
    pub const ED25519: Self = Self(0x0807);
    pub const ED448: Self = Self(0x0808);
    pub const RSA_PSS_PSS_SHA256: Self = Self(0x0809);
    pub const RSA_PSS_PSS_SHA384: Self = Self(0x080A);
    pub const RSA_PSS_PSS_SHA512: Self = Self(0x080B);
    /// 只能用在 TLS 1.3（RFC 8734）；TLS 1.2 的 Brainpool 憑證用 `ECDSA_SECP256R1_SHA256` 之類的代碼，
    /// 那裡的代碼不限定曲線。
    pub const ECDSA_BRAINPOOLP256R1_TLS13_SHA256: Self = Self(0x081A);
    /// 只能用在 TLS 1.3（RFC 8734）。
    pub const ECDSA_BRAINPOOLP384R1_TLS13_SHA384: Self = Self(0x081B);
    /// 只能用在 TLS 1.3（RFC 8734）。
    pub const ECDSA_BRAINPOOLP512R1_TLS13_SHA512: Self = Self(0x081C);
    pub const MLDSA44: Self = Self(0x0904);
    pub const MLDSA65: Self = Self(0x0905);
    pub const MLDSA87: Self = Self(0x0906);
    pub const SLHDSA_SHA2_128S: Self = Self(0x0911);
    pub const SLHDSA_SHA2_128F: Self = Self(0x0912);
    pub const SLHDSA_SHA2_192S: Self = Self(0x0913);
    pub const SLHDSA_SHA2_192F: Self = Self(0x0914);
    pub const SLHDSA_SHA2_256S: Self = Self(0x0915);
    pub const SLHDSA_SHA2_256F: Self = Self(0x0916);
    pub const SLHDSA_SHAKE_128S: Self = Self(0x0917);
    pub const SLHDSA_SHAKE_128F: Self = Self(0x0918);
    pub const SLHDSA_SHAKE_192S: Self = Self(0x0919);
    pub const SLHDSA_SHAKE_192F: Self = Self(0x091A);
    pub const SLHDSA_SHAKE_256S: Self = Self(0x091B);
    pub const SLHDSA_SHAKE_256F: Self = Self(0x091C);

    /// SHA-1 已經不能抵抗碰撞，只用來連接舊系統；只能用在 TLS 1.2。
    #[cfg(feature = "legacy")]
    pub const RSA_PKCS1_SHA1: Self = Self(0x0201);
    /// 同 [`RSA_PKCS1_SHA1`](Self::RSA_PKCS1_SHA1)。
    #[cfg(feature = "legacy")]
    pub const DSA_SHA1: Self = Self(0x0202);
    /// 同 [`RSA_PKCS1_SHA1`](Self::RSA_PKCS1_SHA1)。
    #[cfg(feature = "legacy")]
    pub const ECDSA_SHA1: Self = Self(0x0203);
    /// 只能用在 TLS 1.2。
    #[cfg(feature = "legacy")]
    pub const DSA_SHA256: Self = Self(0x0402);

    // TLS 1.2 以前的 RSA 簽章：MD5 與 SHA-1 串接，不標明演算法。線上沒有代碼，這是保留給私用的值
    #[cfg(feature = "legacy")]
    pub(crate) const RSA_PKCS1_MD5_SHA1: Self = Self(0xFFFF);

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
            Self::SM2SIG_SM3 => "sm2sig_sm3",
            Self::RSA_PSS_RSAE_SHA256 => "rsa_pss_rsae_sha256",
            Self::RSA_PSS_RSAE_SHA384 => "rsa_pss_rsae_sha384",
            Self::RSA_PSS_RSAE_SHA512 => "rsa_pss_rsae_sha512",
            Self::ED25519 => "ed25519",
            Self::ED448 => "ed448",
            Self::RSA_PSS_PSS_SHA256 => "rsa_pss_pss_sha256",
            Self::RSA_PSS_PSS_SHA384 => "rsa_pss_pss_sha384",
            Self::RSA_PSS_PSS_SHA512 => "rsa_pss_pss_sha512",
            Self::ECDSA_BRAINPOOLP256R1_TLS13_SHA256 => "ecdsa_brainpoolP256r1tls13_sha256",
            Self::ECDSA_BRAINPOOLP384R1_TLS13_SHA384 => "ecdsa_brainpoolP384r1tls13_sha384",
            Self::ECDSA_BRAINPOOLP512R1_TLS13_SHA512 => "ecdsa_brainpoolP512r1tls13_sha512",
            Self::MLDSA44 => "mldsa44",
            Self::MLDSA65 => "mldsa65",
            Self::MLDSA87 => "mldsa87",
            Self::SLHDSA_SHA2_128S => "slhdsa_sha2_128s",
            Self::SLHDSA_SHA2_128F => "slhdsa_sha2_128f",
            Self::SLHDSA_SHA2_192S => "slhdsa_sha2_192s",
            Self::SLHDSA_SHA2_192F => "slhdsa_sha2_192f",
            Self::SLHDSA_SHA2_256S => "slhdsa_sha2_256s",
            Self::SLHDSA_SHA2_256F => "slhdsa_sha2_256f",
            Self::SLHDSA_SHAKE_128S => "slhdsa_shake_128s",
            Self::SLHDSA_SHAKE_128F => "slhdsa_shake_128f",
            Self::SLHDSA_SHAKE_192S => "slhdsa_shake_192s",
            Self::SLHDSA_SHAKE_192F => "slhdsa_shake_192f",
            Self::SLHDSA_SHAKE_256S => "slhdsa_shake_256s",
            Self::SLHDSA_SHAKE_256F => "slhdsa_shake_256f",
            #[cfg(feature = "legacy")]
            Self::RSA_PKCS1_SHA1 => "rsa_pkcs1_sha1",
            #[cfg(feature = "legacy")]
            Self::DSA_SHA1 => "dsa_sha1",
            #[cfg(feature = "legacy")]
            Self::ECDSA_SHA1 => "ecdsa_sha1",
            #[cfg(feature = "legacy")]
            Self::DSA_SHA256 => "dsa_sha256",
            _ => return write!(f, "UNKNOWN 0x{:04X}", self.0),
        };
        f.write_str(name)
    }
}
