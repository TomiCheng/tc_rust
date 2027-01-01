use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use super::StoredSession;

// 伺服器可以一直送 ticket，每個伺服器只留最新的幾張
const TICKETS_PER_SERVER: usize = 4;

/// 用戶端記住的 session，讓下次連到同一個伺服器時不必重新驗證憑證。
///
/// 放在記憶體裡，以伺服器名稱與用戶端自己的憑證或公鑰區分，可以由許多連線共用。名稱不含連接埠：同一個名稱上
/// 有不同的服務時，各用一份。
///
/// 恢復時會以當時的設定再驗證一次記下的憑證鏈或公鑰，因此過期或不再受信任的不能靠恢復繼續使用。
/// TLS 1.3 的 ticket 只用一次，避免旁觀者把兩條連線連在一起；TLS 1.2 的 session 會重複使用，
/// 看得出是同一個用戶端。
pub struct TlsClientSessions {
    servers: usize,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    entries: HashMap<ClientSessionKey, Entry>,
    // 由舊到新
    order: VecDeque<ClientSessionKey>,
}

#[derive(Default)]
struct Entry {
    tls13: VecDeque<Arc<StoredSession>>,
    tls12: Option<Arc<StoredSession>>,
}

#[derive(Clone, Eq, Hash, PartialEq)]
pub(crate) struct ClientSessionKey {
    pub(crate) server_name: String,
    // 恢復的連線沿用當初的用戶端身分，換了身分就不能用
    pub(crate) client_identity: Option<Vec<u8>>,
    // TLS 與 DTLS 的 session 不能互通
    pub(crate) dtls: bool,
}

impl TlsClientSessions {
    /// 最多記住這麼多個伺服器的 session，超過就忘掉最舊的。常數時間。
    pub fn new(servers: usize) -> Self {
        Self {
            servers,
            state: Mutex::default(),
        }
    }

    /// 忘掉所有的 session。變動時間，只能用於公開值：時間隨 session 的數量而變。
    pub fn clear(&self) {
        *self.lock() = State::default();
    }

    // 持有鎖時不會 panic 在半途；真的發生時內容仍然完整
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn update(&self, key: &ClientSessionKey, change: impl FnOnce(&mut Entry)) {
        if self.servers == 0 {
            return;
        }
        let mut state = self.lock();
        if !state.entries.contains_key(key) {
            if state.order.len() >= self.servers
                && let Some(oldest) = state.order.pop_front()
            {
                state.entries.remove(&oldest);
            }
            state.order.push_back(key.clone());
        }
        change(state.entries.entry(key.clone()).or_default());
    }

    pub(crate) fn put_tls13(&self, key: &ClientSessionKey, session: StoredSession) {
        self.update(key, |entry| {
            entry.tls13.push_back(Arc::new(session));
            if entry.tls13.len() > TICKETS_PER_SERVER {
                entry.tls13.pop_front();
            }
        });
    }

    pub(crate) fn put_tls12(&self, key: &ClientSessionKey, session: Arc<StoredSession>) {
        self.update(key, |entry| entry.tls12 = Some(session));
    }

    // 最新的 ticket；過期的順便丟掉
    pub(crate) fn take_tls13(&self, key: &ClientSessionKey) -> Option<Arc<StoredSession>> {
        let mut state = self.lock();
        let entry = state.entries.get_mut(key)?;
        entry.tls13.retain(|session| session.is_fresh());
        entry.tls13.pop_back()
    }

    // 拿走之後，握手成功才放回去；失敗的 session 就不會讓往後的連線一直失敗
    pub(crate) fn take_tls12(&self, key: &ClientSessionKey) -> Option<Arc<StoredSession>> {
        let session = self.lock().entries.get_mut(key)?.tls12.take();
        session.filter(|session| session.is_fresh())
    }
}
