/// 握手訊息的一位元組類型（RFC 8446 第 4 節與附錄 B.3）。
///
/// 任何值都存得下，認不得的值由握手層拒絕。
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct HandshakeType(u8);

impl HandshakeType {
    pub const HELLO_REQUEST: Self = Self(0);
    pub const CLIENT_HELLO: Self = Self(1);
    pub const SERVER_HELLO: Self = Self(2);
    /// 只有 DTLS 1.2 使用，內容是用戶端要送回的 cookie（RFC 6347 第 4.2.1 節）。
    pub const HELLO_VERIFY_REQUEST: Self = Self(3);
    pub const NEW_SESSION_TICKET: Self = Self(4);
    pub const END_OF_EARLY_DATA: Self = Self(5);
    pub const ENCRYPTED_EXTENSIONS: Self = Self(8);
    pub const CERTIFICATE: Self = Self(11);
    pub const SERVER_KEY_EXCHANGE: Self = Self(12);
    pub const CERTIFICATE_REQUEST: Self = Self(13);
    pub const SERVER_HELLO_DONE: Self = Self(14);
    pub const CERTIFICATE_VERIFY: Self = Self(15);
    pub const CLIENT_KEY_EXCHANGE: Self = Self(16);
    pub const FINISHED: Self = Self(20);
    /// TLS 1.2 用它附上 OCSP 回應（RFC 6066 第 8 節）。
    pub const CERTIFICATE_STATUS: Self = Self(22);
    pub const KEY_UPDATE: Self = Self(24);
    /// 只出現在 HelloRetryRequest 之後的 transcript，不會在線上傳送。
    pub const MESSAGE_HASH: Self = Self(254);

    /// 由線上的位元組建立。常數時間。
    pub const fn from_u8(id: u8) -> Self {
        Self(id)
    }

    /// 線上的位元組。常數時間。
    pub const fn as_u8(self) -> u8 {
        self.0
    }
}
