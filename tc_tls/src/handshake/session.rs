use std::sync::Arc;

use tc_x509::cert::X509Certificate;

use crate::ProtocolVersion;
use crate::crypto::{CipherSuiteInfo, Exporter, Secret};
use crate::protocol::{NamedGroup, ProtocolName};
use crate::sessions::{CachedSession, ClientSessionKey, TlsClientSessions};

// TLS 1.3 兩個方向目前的應用流量秘密，KeyUpdate 由它往下推
pub(crate) struct TrafficSecrets {
    pub(crate) read: Secret,
    pub(crate) write: Secret,
}

// TLS 1.3 用戶端收到 ticket 時需要的東西
pub(crate) struct TicketReceiver {
    pub(crate) sessions: Arc<TlsClientSessions>,
    pub(crate) key: ClientSessionKey,
    pub(crate) resumption_master_secret: Secret,
}

// 對方怎麼證明身分；恢復的 session 沿用當初的
#[derive(Default)]
pub(crate) struct Peer {
    pub(crate) certificates: Vec<X509Certificate>,
    pub(crate) psk_identity: Option<Vec<u8>>,
    pub(crate) resumed: bool,
}

// 握手的結果
pub(crate) struct Session {
    pub(crate) version: ProtocolVersion,
    pub(crate) suite: &'static CipherSuiteInfo,
    // 恢復 TLS 1.2 的 session 不交換金鑰
    pub(crate) group: Option<NamedGroup>,
    pub(crate) protocol: Option<ProtocolName>,
    pub(crate) server_name: Option<String>,
    pub(crate) peer: Peer,
    pub(crate) exporter: Exporter,
    // TLS 1.2 沒有 KeyUpdate
    pub(crate) traffic: Option<TrafficSecrets>,
    pub(crate) tickets: Option<TicketReceiver>,
    pub(crate) cached: Option<CachedSession>,
    pub(crate) is_client: bool,
}
