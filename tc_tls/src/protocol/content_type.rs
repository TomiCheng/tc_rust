/// 記錄層的一位元組內容類型（RFC 8446 第 5.1 節）。
///
/// 任何值都存得下，認不得的值由記錄層拒絕。
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ContentType(u8);

impl ContentType {
    pub const CHANGE_CIPHER_SPEC: Self = Self(20);
    pub const ALERT: Self = Self(21);
    pub const HANDSHAKE: Self = Self(22);
    pub const APPLICATION_DATA: Self = Self(23);
    /// 帶有 connection ID 的 DTLS 1.2 記錄；真正的類型加密在裡面（RFC 9146）。
    pub const TLS12_CID: Self = Self(25);

    /// 由線上的位元組建立。常數時間。
    pub const fn from_u8(id: u8) -> Self {
        Self(id)
    }

    /// 線上的位元組。常數時間。
    pub const fn as_u8(self) -> u8 {
        self.0
    }
}
