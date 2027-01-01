use std::fmt;
use std::sync::Arc;

use crate::crypto::Secret;

/// 以密碼登入的用戶端身分（SRP，RFC 5054）。
///
/// 伺服器只存由密碼算出的 [`SrpVerifier`](crate::SrpVerifier)，旁觀者也不能以截到的握手離線猜密碼；但帳號
/// 以**明文**傳送。
#[derive(Clone)]
pub struct SrpCredentials {
    identity: Vec<u8>,
    password: Arc<Secret>,
}

impl SrpCredentials {
    /// 以帳號與密碼建立。兩者照原樣使用；要能和別的實作互通，先做 SASLprep（RFC 4013）。常數時間。
    pub fn new(identity: impl Into<Vec<u8>>, password: impl Into<Vec<u8>>) -> Self {
        Self {
            identity: identity.into(),
            password: Arc::new(Secret::new(password.into())),
        }
    }

    /// 帳號。常數時間。
    pub fn identity(&self) -> &[u8] {
        &self.identity
    }

    pub(crate) fn password(&self) -> &[u8] {
        &self.password
    }

    // 要裝得進 8 位元的長度
    pub(crate) fn is_usable(&self) -> bool {
        (1..=255).contains(&self.identity.len())
    }
}

impl fmt::Debug for SrpCredentials {
    // 不印出密碼
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SrpCredentials")
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}
