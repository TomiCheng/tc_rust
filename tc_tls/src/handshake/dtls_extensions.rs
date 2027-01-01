use super::channel::Channel;
use super::client::ClientState;
use super::extensions::Extensions;
use super::server::Offer;
use crate::codec::{Reader, put_vec8, put_vec16};
use crate::protocol::{ClientHelloExtension, ExtensionType, SrtpProtectionProfile};
use crate::{ProtocolVersion, TlsError, TlsSettings};

// 只有 DTLS 會談的兩件事：SRTP 的保護方式（RFC 5764）與 connection ID（RFC 9146）。
// 恢復 session 時也重新協商；回傳選定的保護方式

pub(super) fn read_dtls_extensions(
    layer: &mut impl Channel,
    state: &ClientState<'_>,
    extensions: &Extensions,
) -> Result<Option<SrtpProtectionProfile>, TlsError> {
    if let Some(data) = extensions.get(ExtensionType::CONNECTION_ID) {
        if layer.version() != ProtocolVersion::DTLS_1_2 {
            return Err(TlsError::illegal("a connection ID before DTLS 1.2"));
        }
        let mut reader = Reader::new(data);
        let peer = reader.vec8()?.to_vec();
        reader.finish()?;
        let local = Offer::new(&state.hello).connection_id().unwrap_or_default();
        layer.set_connection_ids(local.to_vec(), peer);
    }
    let Some(data) = extensions.get(ExtensionType::USE_SRTP) else {
        return Ok(None);
    };
    let mut reader = Reader::new(data);
    let mut profiles = Reader::new(reader.vec16()?);
    let profile = SrtpProtectionProfile::from_be_bytes(profiles.array()?);
    profiles.finish()?;
    let mki = reader.vec8()?;
    reader.finish()?;
    if !mki.is_empty() || !state.params.settings().srtp_profiles().contains(&profile) {
        return Err(TlsError::illegal(
            "the server chose SRTP parameters that were not offered",
        ));
    }
    Ok(Some(profile))
}

pub(super) fn answer_dtls_extensions(
    layer: &mut impl Channel,
    settings: &TlsSettings,
    offer: Offer<'_>,
    extensions: &mut Extensions,
) -> Result<Option<SrtpProtectionProfile>, TlsError> {
    if !layer.version().is_dtls() {
        return Ok(None);
    }
    // connection ID 只定義在 DTLS 1.2
    if layer.version() == ProtocolVersion::DTLS_1_2
        && let Some(peer) = offer.connection_id()
        && let Some(local) = settings.new_connection_id()?
    {
        let mut data = Vec::new();
        put_vec8(&mut data, &local)?;
        extensions.push(ExtensionType::CONNECTION_ID, data);
        layer.set_connection_ids(local, peer.to_vec());
    }
    let offered = offer.find(|extension| match extension {
        ClientHelloExtension::UseSrtp { profiles, .. } => Some(profiles.as_slice()),
        _ => None,
    });
    let supported = settings.srtp_profiles().iter().copied();
    let profile = supported
        .into_iter()
        .find(|profile| offered.is_some_and(|offered| offered.contains(profile)));
    if let Some(profile) = profile {
        let mut data = Vec::new();
        put_vec16(&mut data, &profile.to_be_bytes())?;
        // 不用 MKI；用戶端提了也可以回答空的（RFC 5764 第 4.1.3 節）
        put_vec8(&mut data, &[])?;
        extensions.push(ExtensionType::USE_SRTP, data);
    }
    Ok(profile)
}

impl<'a> Offer<'a> {
    fn connection_id(self) -> Option<&'a [u8]> {
        self.find(|extension| match extension {
            ClientHelloExtension::ConnectionId(id) => Some(id.as_slice()),
            _ => None,
        })
    }
}
