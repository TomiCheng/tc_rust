use tc_x509::cert::X509Certificate;

use crate::ProtocolVersion;
use crate::crypto::{CipherSuiteInfo, Exporter, Secret};
use crate::protocol::{NamedGroup, ProtocolName};

// TLS 1.3 兩個方向目前的應用流量秘密，KeyUpdate 由它往下推
pub(crate) struct TrafficSecrets {
    pub(crate) read: Secret,
    pub(crate) write: Secret,
}

// 握手的結果
pub(crate) struct Session {
    pub(crate) version: ProtocolVersion,
    pub(crate) suite: &'static CipherSuiteInfo,
    pub(crate) group: NamedGroup,
    pub(crate) protocol: Option<ProtocolName>,
    pub(crate) server_name: Option<String>,
    pub(crate) peer_certificates: Vec<X509Certificate>,
    pub(crate) exporter: Exporter,
    // TLS 1.2 沒有 KeyUpdate
    pub(crate) traffic: Option<TrafficSecrets>,
    pub(crate) is_client: bool,
}
