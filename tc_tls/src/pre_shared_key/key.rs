use std::fmt;
use std::sync::Arc;

use crate::crypto::{Secret, TlsHash};

/// 雙方事先約定的金鑰與它的名稱。
///
/// 名稱在 ClientHello（TLS 1.3）或 ClientKeyExchange（TLS 1.2）裡以**明文**傳送。
///
/// 金鑰必須是至少 128 位元的亂數，不可以是密碼：旁觀者能以截到的握手離線猜測弱的金鑰。同一把金鑰也
/// 不要讓同一方既當用戶端又當伺服器，否則攻擊者可以把訊息反射回去，讓它跟自己握手（RFC 9257）。
#[derive(Clone)]
pub struct PreSharedKey {
    identity: Vec<u8>,
    key: Arc<Secret>,
    hash: TlsHash,
}

impl PreSharedKey {
    /// 以名稱與金鑰建立，在 TLS 1.3 搭配 SHA-256 的 cipher suite。常數時間。
    pub fn new(identity: impl Into<Vec<u8>>, key: impl Into<Vec<u8>>) -> Self {
        Self {
            identity: identity.into(),
            key: Arc::new(Secret::new(key.into())),
            hash: TlsHash::Sha256,
        }
    }

    /// 改為在 TLS 1.3 搭配 SHA-384 的 cipher suite。
    ///
    /// 一把金鑰只能配一種 hash，兩邊要一致（RFC 8446 第 4.2.11 節）；TLS 1.2 不受影響。常數時間。
    pub fn with_sha384(mut self) -> Self {
        self.hash = TlsHash::Sha384;
        self
    }

    /// 改為在 TLS 1.3 搭配 SM3 的 cipher suite，其餘同 [`with_sha384`](Self::with_sha384)。常數時間。
    pub fn with_sm3(mut self) -> Self {
        self.hash = TlsHash::Sm3;
        self
    }

    /// 名稱。常數時間。
    pub fn identity(&self) -> &[u8] {
        &self.identity
    }

    pub(crate) fn key(&self) -> &Arc<Secret> {
        &self.key
    }

    pub(crate) fn hash(&self) -> TlsHash {
        self.hash
    }

    // 兩者都要裝得進 16 位元的長度
    pub(crate) fn is_usable(&self) -> bool {
        let fits = |len| (1..=usize::from(u16::MAX)).contains(&len);
        fits(self.identity.len()) && fits(self.key.len())
    }
}

impl fmt::Debug for PreSharedKey {
    // 不印出金鑰
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreSharedKey")
            .field("identity", &self.identity)
            .field("hash", &self.hash)
            .finish_non_exhaustive()
    }
}
