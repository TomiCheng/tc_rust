/// 用戶端提出的一把預先共享金鑰的名稱（RFC 8446 第 4.2.11 節）。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PskIdentity {
    /// 外部金鑰的名稱，或伺服器先前給的 ticket；1 到 65535 位元組。
    pub identity: Vec<u8>,
    /// 遮蔽過的 ticket 年齡，單位是毫秒；外部金鑰填 0。
    pub obfuscated_ticket_age: u32,
}
