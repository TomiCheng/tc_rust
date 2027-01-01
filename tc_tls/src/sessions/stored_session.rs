use std::sync::Arc;
use std::time::{Duration, Instant};

use tc_x509::cert::X509Certificate;

use super::{ClientSessionKey, TlsClientSessions, TlsServerSessions};
use crate::ProtocolVersion;
use crate::crypto::{CipherSuiteInfo, Secret};
use crate::identity::Identity;
use crate::protocol::ProtocolName;

// 恢復一條連線需要的東西
pub(crate) struct StoredSession {
    pub(crate) version: ProtocolVersion,
    pub(crate) suite: &'static CipherSuiteInfo,
    // TLS 1.3 是這張 ticket 的 PSK，TLS 1.2 是 master secret
    pub(crate) secret: Secret,
    // session ID 或 ticket，在線上代表這個 session
    pub(crate) id: Vec<u8>,
    // TLS 1.2 的 id 是 RFC 5077 的 ticket，不是 session ID
    pub(crate) is_ticket: bool,
    // TLS 1.3 用來遮蔽年齡
    pub(crate) age_add: u32,
    // TLS 1.3 的這張 ticket 最多可以帶多少早期資料，0 是不可以
    pub(crate) max_early_data: u32,
    // 早期資料以當初協商的應用協定解讀
    pub(crate) protocol: Option<ProtocolName>,
    pub(crate) server_name: Option<String>,
    // 對方原本怎麼證明身分；恢復時重新檢查，信任才不會比設定活得久
    pub(crate) peer_identity: Identity,
    // 伺服器當初出示的憑證，只有伺服器這一側有
    pub(crate) own_certificate: Option<X509Certificate>,
    // 伺服器當初附上的 OCSP 回應，只有用戶端這一側有
    pub(crate) ocsp_response: Option<Vec<u8>>,
    pub(crate) psk_identity: Option<Vec<u8>>,
    pub(crate) created: Instant,
    pub(crate) lifetime: Duration,
}

impl StoredSession {
    pub(crate) fn is_fresh(&self) -> bool {
        self.created.elapsed() < self.lifetime
    }

    // 用戶端說的年齡與實際相差多少（RFC 8446 第 8.3 節）
    pub(crate) fn age_error(&self, obfuscated_age: u32) -> Duration {
        let error = obfuscated_age.wrapping_sub(self.obfuscated_age());
        Duration::from_millis(u64::from(error.min(error.wrapping_neg())))
    }

    // RFC 8446 第 4.2.11.1 節；溢位照規定取模
    pub(crate) fn obfuscated_age(&self) -> u32 {
        (self.created.elapsed().as_millis() as u32).wrapping_add(self.age_add)
    }
}

// 一條 TLS 1.2 連線存進快取的 session，連線以致命錯誤結束時要刪掉（RFC 5246 第 7.2.2 節）
pub(crate) enum CachedSession {
    Client(Arc<TlsClientSessions>, ClientSessionKey),
    Server(Arc<TlsServerSessions>, Vec<u8>),
}

impl CachedSession {
    pub(crate) fn forget(&self) {
        match self {
            Self::Client(sessions, key) => {
                sessions.take_tls12(key);
            }
            Self::Server(sessions, id) => {
                sessions.take(id);
            }
        }
    }
}
