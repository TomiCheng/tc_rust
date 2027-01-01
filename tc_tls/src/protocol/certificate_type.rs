/// 憑證種類的一位元組代碼（RFC 7250）。
///
/// 任何值都存得下；具名常數就是本 crate 支援的種類。
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct CertificateType(u8);

impl CertificateType {
    /// X.509 憑證鏈，沒有協商時就是它。
    pub const X509: Self = Self(0);
    /// 只有公鑰，沒有憑證；對方要用別的辦法知道它屬於誰。
    pub const RAW_PUBLIC_KEY: Self = Self(2);

    /// 由線上的位元組建立。常數時間。
    pub const fn from_u8(id: u8) -> Self {
        Self(id)
    }

    /// 線上的位元組。常數時間。
    pub const fn as_u8(self) -> u8 {
        self.0
    }
}
