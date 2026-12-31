use super::PreSharedKey;

/// 伺服器依名稱找預先共享金鑰的地方，對應 Bouncy Castle 的 `TlsPskIdentityManager`。
///
/// 固定的幾把可以直接用 `Vec<PreSharedKey>`；放在資料庫裡的就自己實作。
pub trait PreSharedKeyStore: Send + Sync {
    /// 用戶端給的名稱對應的金鑰。恢復 session 時也會再問一次，撤掉的金鑰因此不能再用來恢復。
    /// 變動時間，只能用於公開值：名稱以明文傳送。
    fn find(&self, identity: &[u8]) -> Option<PreSharedKey>;
}

impl PreSharedKeyStore for Vec<PreSharedKey> {
    fn find(&self, identity: &[u8]) -> Option<PreSharedKey> {
        self.iter().find(|key| key.identity() == identity).cloned()
    }
}
