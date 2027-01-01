/// SRTP 保護方式的兩位元組代碼（RFC 5764 第 4.1.2 節與 RFC 7714）。
///
/// 任何值都存得下。本 crate 只負責協商，不做 SRTP，所以能用哪些由應用程式的 SRTP 實作決定。
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct SrtpProtectionProfile(u16);

impl SrtpProtectionProfile {
    /// 金鑰 16 位元組，salt 14 位元組，認證標籤 80 位元。
    pub const SRTP_AES128_CM_HMAC_SHA1_80: Self = Self(0x0001);
    /// 金鑰 16 位元組，salt 14 位元組；SRTP 的認證標籤只有 32 位元。
    pub const SRTP_AES128_CM_HMAC_SHA1_32: Self = Self(0x0002);
    /// **不加密**，只有認證；金鑰與 salt 的長度同上。
    pub const SRTP_NULL_HMAC_SHA1_80: Self = Self(0x0005);
    /// **不加密**，只有認證；金鑰與 salt 的長度同上。
    pub const SRTP_NULL_HMAC_SHA1_32: Self = Self(0x0006);
    /// 金鑰 16 位元組，salt 12 位元組。
    pub const SRTP_AEAD_AES_128_GCM: Self = Self(0x0007);
    /// 金鑰 32 位元組，salt 12 位元組。
    pub const SRTP_AEAD_AES_256_GCM: Self = Self(0x0008);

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
