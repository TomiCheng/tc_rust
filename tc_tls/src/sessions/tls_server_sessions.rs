use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use super::StoredSession;

// RFC 8446 第 4.6.1 節的上限
const MAX_LIFETIME: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// 伺服器記住的 session，讓用戶端之後可以恢復。
///
/// 放在記憶體裡，可以由許多連線共用。送給用戶端的 ticket 只是隨機的編號，內容留在伺服器，
/// 所以沒有一把洩漏就能解開所有 ticket 的長期金鑰；代價是不能跨行程或跨機器恢復。
///
/// 恢復時會以當時的設定重新檢查用戶端的身分，因此撤掉的憑證或金鑰不能靠恢復繼續使用。
pub struct TlsServerSessions {
    capacity: usize,
    lifetime: Duration,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    sessions: HashMap<Vec<u8>, Arc<StoredSession>>,
    // 由舊到新；已經移除的編號會留到輪到它
    order: VecDeque<Vec<u8>>,
}

impl TlsServerSessions {
    /// 最多記住這麼多個 session，超過就忘掉最舊的；每個最久用 `lifetime`，超過七天以七天計。常數時間。
    pub fn new(capacity: usize, lifetime: Duration) -> Self {
        Self {
            capacity,
            lifetime: lifetime.min(MAX_LIFETIME),
            state: Mutex::default(),
        }
    }

    /// 忘掉所有的 session。變動時間，只能用於公開值：時間隨 session 的數量而變。
    pub fn clear(&self) {
        *self.lock() = State::default();
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn lifetime(&self) -> Duration {
        self.lifetime
    }

    pub(crate) fn put(&self, session: StoredSession) {
        if self.capacity == 0 {
            return;
        }
        let mut state = self.lock();
        while state.order.len() >= self.capacity {
            if let Some(oldest) = state.order.pop_front() {
                state.sessions.remove(&oldest);
            }
        }
        state.order.push_back(session.id.clone());
        state.sessions.insert(session.id.clone(), Arc::new(session));
    }

    // 編號是 256 位元的亂數，HashMap 又以隨機的金鑰計算 hash，查詢的時間猜不出編號
    pub(crate) fn get(&self, id: &[u8]) -> Option<Arc<StoredSession>> {
        let session = self.lock().sessions.get(id)?.clone();
        session.is_fresh().then_some(session)
    }

    // 許多連線同時拿同一個 session 時，只有一條拿得到
    pub(crate) fn take(&self, id: &[u8]) -> Option<Arc<StoredSession>> {
        self.lock().sessions.remove(id)
    }
}
