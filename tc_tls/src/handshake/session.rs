use std::sync::Arc;

use tc_x509::cert::X509Certificate;

use super::post_handshake::PostHandshake;
use crate::channel_binding::server_end_point;
use crate::crypto::{CipherSuiteInfo, Exporter, Secret, TlsCrypto, TlsHash};
use crate::identity::Identity;
use crate::protocol::{NamedGroup, ProtocolName, SrtpProtectionProfile};
use crate::sessions::{CachedSession, ClientSessionKey, TlsClientSessions};
use crate::{ChannelBinding, ProtocolVersion, TlsError};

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
    pub(crate) identity: Identity,
    // 伺服器附上的 OCSP 回應，只有用戶端這一側有；恢復之前要拿它重新驗證
    pub(crate) ocsp_response: Option<Vec<u8>>,
    pub(crate) psk_identity: Option<Vec<u8>>,
    #[cfg(feature = "legacy")]
    pub(crate) srp_identity: Option<Vec<u8>>,
    pub(crate) resumed: bool,
}

// 握手的結果
pub(crate) struct Session {
    pub(crate) version: ProtocolVersion,
    pub(crate) suite: &'static CipherSuiteInfo,
    // 恢復 TLS 1.2 的 session 不交換金鑰；也可能是對方自訂的 DHE 群組，或沒有群組可言
    pub(crate) group: Option<NamedGroup>,
    pub(crate) protocol: Option<ProtocolName>,
    pub(crate) server_name: Option<String>,
    pub(crate) peer: Peer,
    pub(crate) exporter: Exporter,
    // TLS 1.2 沒有 KeyUpdate
    pub(crate) traffic: Option<TrafficSecrets>,
    pub(crate) tickets: Option<TicketReceiver>,
    pub(crate) cached: Option<CachedSession>,
    // 用戶端願意，伺服器也打算在握手後驗證用戶端時才有
    pub(crate) post_handshake: Option<PostHandshake>,
    pub(crate) early_data_accepted: bool,
    // 伺服器自己出示的憑證，channel binding 要用；恢復的連線沿用當初的。用戶端看 peer
    pub(crate) own_certificate: Option<X509Certificate>,
    // (D)TLS 1.2 以下的第一則 Finished
    pub(crate) first_finished: Option<Secret>,
    pub(crate) srtp_profile: Option<SrtpProtectionProfile>,
    pub(crate) is_client: bool,
}

impl Session {
    // 匯出金鑰材料的 PRF 用的
    pub(crate) fn hash(&self) -> TlsHash {
        self.suite.hash_for(self.version)
    }

    // None 是這條連線沒有這種值，或不足以區分兩條連線
    pub(crate) fn channel_binding(
        &self,
        crypto: &TlsCrypto,
        binding: ChannelBinding,
    ) -> Result<Option<Vec<u8>>, TlsError> {
        match binding {
            ChannelBinding::TlsExporter if self.exporter.is_unique() => {
                // RFC 9266 第 4.1 節
                let label = "EXPORTER-Channel-Binding";
                let hash = self.hash();
                let value = self.exporter.export(crypto, hash, label, Some(&[]), 32)?;
                Ok(Some(value.to_vec()))
            }
            // 沒有 RFC 7627 的 tls-unique 有三次握手攻擊
            ChannelBinding::TlsUnique if self.exporter.is_unique() => {
                Ok(self.first_finished.as_ref().map(|value| value.to_vec()))
            }
            ChannelBinding::TlsExporter | ChannelBinding::TlsUnique => Ok(None),
            ChannelBinding::TlsServerEndPoint => {
                let certificate = if self.is_client {
                    self.peer.identity.chain().first()
                } else {
                    self.own_certificate.as_ref()
                };
                certificate.map_or(Ok(None), |value| server_end_point(crypto, value))
            }
        }
    }
}
