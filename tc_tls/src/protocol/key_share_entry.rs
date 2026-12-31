use super::NamedGroup;

/// key_share 擴充裡的一筆公鑰（RFC 8446 第 4.2.8 節）。
///
/// 公鑰的內容在計算共享秘密時才檢查。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyShareEntry {
    /// 公鑰所屬的群組。
    pub group: NamedGroup,
    /// 公鑰的線上編碼，1 到 65535 位元組。
    pub key_exchange: Vec<u8>,
}
