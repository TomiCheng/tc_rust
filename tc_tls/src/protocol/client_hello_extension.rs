use std::io::{self, Read, Write};

use super::{
    CertificateType, ExtensionType, KeyShareEntry, MaxFragmentLength, NamedGroup,
    OcspStatusRequest, OfferedPsks, ProtocolNameList, PskIdentity, ServerNameList, SignatureScheme,
    SrtpProtectionProfile,
};
use crate::codec::{Reader, put_vec8, put_vec16};
use crate::{ProtocolVersion, TlsError, TlsRead, TlsWrite};

// status_request 的種類；只定義過這一種（RFC 6066 第 8 節）
const OCSP: u8 = 1;

/// One extension entry in a ClientHello.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ClientHelloExtension {
    /// A server_name extension with a list of server names.
    ServerName(ServerNameList),
    /// An ALPN extension with a list of offered protocols.
    Alpn(ProtocolNameList),
    /// A proposed maximum TLS plaintext fragment length.
    MaxFragmentLength(MaxFragmentLength),
    /// Indicates support for sending a CertificateURL handshake message (RFC 6066, Section 5).
    ClientCertificateUrl,
    /// 請伺服器附上它憑證的 OCSP 回應（RFC 6066 第 8 節）；其他種類的要求是 `Raw`。
    StatusRequest(OcspStatusRequest),
    /// 用戶端支援的金鑰交換群組，依偏好排序（RFC 8446 第 4.2.7 節）。
    SupportedGroups(Vec<NamedGroup>),
    /// 用戶端能解的點格式（RFC 8422 第 5.1.2 節）；TLS 1.3 不用。
    EcPointFormats(Vec<u8>),
    /// 用戶端能驗的簽章演算法，依偏好排序（RFC 8446 第 4.2.3 節）。
    SignatureAlgorithms(Vec<SignatureScheme>),
    /// 支援 extended master secret（RFC 7627）；TLS 1.3 不用。
    ExtendedMasterSecret,
    /// 用戶端支援的版本，依偏好排序（RFC 8446 第 4.2.1 節）。
    SupportedVersions(Vec<ProtocolVersion>),
    /// 伺服器在 HelloRetryRequest 裡給的 cookie，原樣送回（RFC 8446 第 4.2.2 節）。
    Cookie(Vec<u8>),
    /// 用戶端的公鑰；空的清單表示請伺服器選群組（RFC 8446 第 4.2.8 節）。
    KeyShare(Vec<KeyShareEntry>),
    /// 安全重新協商的資料，第一次握手是空的（RFC 5746）。
    RenegotiationInfo(Vec<u8>),
    /// 要恢復的 TLS 1.2 ticket；空的表示支援但還沒有（RFC 5077）。
    SessionTicket(Vec<u8>),
    /// 用戶端接受的 PSK 用法；1 是 `psk_dhe_ke`（RFC 8446 第 4.2.9 節）。
    PskKeyExchangeModes(Vec<u8>),
    /// 願意在握手之後才出示憑證（RFC 8446 第 4.2.6 節）。
    PostHandshakeAuth,
    /// 緊接著會送早期資料（RFC 8446 第 4.2.10 節）。
    EarlyData,
    /// 用戶端能出示的憑證種類，依偏好排序（RFC 7250）。
    ClientCertificateTypes(Vec<CertificateType>),
    /// 用戶端收得下的伺服器憑證種類，依偏好排序（RFC 7250）。
    ServerCertificateTypes(Vec<CertificateType>),
    /// 之後要以 SRTP 傳送媒體，支援這些保護方式（RFC 5764 第 4.1.1 節）；`mki` 通常是空的。
    UseSrtp {
        profiles: Vec<SrtpProtectionProfile>,
        mki: Vec<u8>,
    },
    /// 伺服器送來的 DTLS 記錄要帶的 connection ID；空的表示不需要，但願意帶對方的（RFC 9146）。
    ConnectionId(Vec<u8>),
    /// 預先共享金鑰，必須是最後一個擴充（RFC 8446 第 4.2.11 節）。
    PreSharedKey(OfferedPsks),
    /// An extension with an opaque payload.
    Raw {
        extension_type: ExtensionType,
        data: Vec<u8>,
    },
}

impl ClientHelloExtension {
    /// Returns the wire identifier of the extension.
    ///
    /// 常數時間。
    pub fn extension_type(&self) -> ExtensionType {
        match self {
            Self::ServerName(_) => ExtensionType::SERVER_NAME,
            Self::Alpn(_) => ExtensionType::APPLICATION_LAYER_PROTOCOL_NEGOTIATION,
            Self::MaxFragmentLength(_) => ExtensionType::MAX_FRAGMENT_LENGTH,
            Self::ClientCertificateUrl => ExtensionType::CLIENT_CERTIFICATE_URL,
            Self::StatusRequest(_) => ExtensionType::STATUS_REQUEST,
            Self::SupportedGroups(_) => ExtensionType::SUPPORTED_GROUPS,
            Self::EcPointFormats(_) => ExtensionType::EC_POINT_FORMATS,
            Self::SignatureAlgorithms(_) => ExtensionType::SIGNATURE_ALGORITHMS,
            Self::ExtendedMasterSecret => ExtensionType::EXTENDED_MASTER_SECRET,
            Self::SupportedVersions(_) => ExtensionType::SUPPORTED_VERSIONS,
            Self::Cookie(_) => ExtensionType::COOKIE,
            Self::KeyShare(_) => ExtensionType::KEY_SHARE,
            Self::RenegotiationInfo(_) => ExtensionType::RENEGOTIATION_INFO,
            Self::SessionTicket(_) => ExtensionType::SESSION_TICKET,
            Self::PskKeyExchangeModes(_) => ExtensionType::PSK_KEY_EXCHANGE_MODES,
            Self::PostHandshakeAuth => ExtensionType::POST_HANDSHAKE_AUTH,
            Self::EarlyData => ExtensionType::EARLY_DATA,
            Self::ClientCertificateTypes(_) => ExtensionType::CLIENT_CERTIFICATE_TYPE,
            Self::ServerCertificateTypes(_) => ExtensionType::SERVER_CERTIFICATE_TYPE,
            Self::UseSrtp { .. } => ExtensionType::USE_SRTP,
            Self::ConnectionId(_) => ExtensionType::CONNECTION_ID,
            Self::PreSharedKey(_) => ExtensionType::PRE_SHARED_KEY,
            Self::Raw { extension_type, .. } => *extension_type,
        }
    }

    pub(crate) fn data_len(&self) -> usize {
        match self {
            Self::ServerName(names) => names.encoded_len(),
            Self::Alpn(names) => names.encoded_len(),
            Self::MaxFragmentLength(_) => 1,
            Self::ClientCertificateUrl
            | Self::ExtendedMasterSecret
            | Self::PostHandshakeAuth
            | Self::EarlyData => 0,
            Self::StatusRequest(request) => request.encoded_len(),
            Self::SupportedGroups(groups) => 2 + 2 * groups.len(),
            Self::EcPointFormats(formats) => 1 + formats.len(),
            Self::SignatureAlgorithms(schemes) => 2 + 2 * schemes.len(),
            Self::SupportedVersions(versions) => 1 + 2 * versions.len(),
            Self::Cookie(cookie) => 2 + cookie.len(),
            Self::KeyShare(entries) => {
                let entries = entries.iter().map(|entry| 4 + entry.key_exchange.len());
                2 + entries.sum::<usize>()
            }
            Self::RenegotiationInfo(data) => 1 + data.len(),
            Self::SessionTicket(ticket) => ticket.len(),
            Self::PskKeyExchangeModes(modes) => 1 + modes.len(),
            Self::ClientCertificateTypes(types) | Self::ServerCertificateTypes(types) => {
                1 + types.len()
            }
            Self::UseSrtp { profiles, mki } => 2 + 2 * profiles.len() + 1 + mki.len(),
            Self::ConnectionId(id) => 1 + id.len(),
            Self::PreSharedKey(offer) => offer.encoded_len(),
            Self::Raw { data, .. } => data.len(),
        }
    }

    // 內容是清單的擴充；其餘的回傳 None
    fn list_payload(&self) -> Option<Result<Vec<u8>, TlsError>> {
        let mut payload = Vec::new();
        let result = match self {
            Self::StatusRequest(request) => encode_status_request(&mut payload, request),
            Self::SupportedGroups(groups) => {
                let list = groups.iter().flat_map(|group| group.to_be_bytes());
                put_vec16(&mut payload, &list.collect::<Vec<_>>())
            }
            Self::EcPointFormats(formats) => put_vec8(&mut payload, formats),
            Self::SignatureAlgorithms(schemes) => {
                let list = schemes.iter().flat_map(|scheme| scheme.to_be_bytes());
                put_vec16(&mut payload, &list.collect::<Vec<_>>())
            }
            Self::SupportedVersions(versions) => {
                let list = versions.iter().flat_map(|version| version.to_be_bytes());
                put_vec8(&mut payload, &list.collect::<Vec<_>>())
            }
            Self::Cookie(cookie) => put_vec16(&mut payload, cookie),
            Self::KeyShare(entries) => {
                let mut list = Vec::new();
                entries
                    .iter()
                    .try_for_each(|entry| {
                        list.extend(entry.group.to_be_bytes());
                        put_vec16(&mut list, &entry.key_exchange)
                    })
                    .and_then(|()| put_vec16(&mut payload, &list))
            }
            Self::RenegotiationInfo(data) => put_vec8(&mut payload, data),
            // ticket 就是整個內容，沒有長度前綴（RFC 5077 第 3.2 節）
            Self::SessionTicket(ticket) => {
                payload.extend_from_slice(ticket);
                Ok(())
            }
            Self::PskKeyExchangeModes(modes) => put_vec8(&mut payload, modes),
            Self::ClientCertificateTypes(types) | Self::ServerCertificateTypes(types) => {
                let list = types.iter().map(|value| value.as_u8());
                put_vec8(&mut payload, &list.collect::<Vec<_>>())
            }
            Self::UseSrtp { profiles, mki } => {
                let list = profiles.iter().flat_map(|profile| profile.to_be_bytes());
                put_vec16(&mut payload, &list.collect::<Vec<_>>())
                    .and_then(|()| put_vec8(&mut payload, mki))
            }
            Self::ConnectionId(id) => put_vec8(&mut payload, id),
            Self::PreSharedKey(offer) => encode_psks(&mut payload, offer),
            _ => return None,
        };
        Some(result.map(|()| payload))
    }

    // list_payload 的反向；認不得的類型是 None，留給 Raw
    fn decode_list(
        extension_type: ExtensionType,
        payload: &[u8],
    ) -> Result<Option<Self>, TlsError> {
        let mut reader = Reader::new(payload);
        let extension = match extension_type {
            ExtensionType::STATUS_REQUEST if payload.first() == Some(&OCSP) => {
                Self::StatusRequest(decode_status_request(&mut reader)?)
            }
            ExtensionType::SUPPORTED_GROUPS => {
                Self::SupportedGroups(pairs(reader.vec16()?, NamedGroup::from_be_bytes)?)
            }
            ExtensionType::EC_POINT_FORMATS => {
                Self::EcPointFormats(nonempty(reader.vec8()?)?.to_vec())
            }
            ExtensionType::SIGNATURE_ALGORITHMS => {
                Self::SignatureAlgorithms(pairs(reader.vec16()?, SignatureScheme::from_be_bytes)?)
            }
            ExtensionType::EXTENDED_MASTER_SECRET => Self::ExtendedMasterSecret,
            ExtensionType::SUPPORTED_VERSIONS => {
                Self::SupportedVersions(pairs(reader.vec8()?, ProtocolVersion::from_be_bytes)?)
            }
            ExtensionType::COOKIE => Self::Cookie(nonempty(reader.vec16()?)?.to_vec()),
            ExtensionType::KEY_SHARE => {
                let mut list = Reader::new(reader.vec16()?);
                let mut entries = Vec::new();
                while !list.is_empty() {
                    entries.push(KeyShareEntry {
                        group: NamedGroup::from_be_bytes(list.array()?),
                        key_exchange: nonempty(list.vec16()?)?.to_vec(),
                    });
                }
                Self::KeyShare(entries)
            }
            ExtensionType::RENEGOTIATION_INFO => Self::RenegotiationInfo(reader.vec8()?.to_vec()),
            ExtensionType::SESSION_TICKET => {
                Self::SessionTicket(reader.take(payload.len())?.to_vec())
            }
            ExtensionType::PSK_KEY_EXCHANGE_MODES => {
                Self::PskKeyExchangeModes(nonempty(reader.vec8()?)?.to_vec())
            }
            ExtensionType::POST_HANDSHAKE_AUTH => Self::PostHandshakeAuth,
            ExtensionType::EARLY_DATA => Self::EarlyData,
            ExtensionType::CLIENT_CERTIFICATE_TYPE => {
                Self::ClientCertificateTypes(certificate_types(&mut reader)?)
            }
            ExtensionType::SERVER_CERTIFICATE_TYPE => {
                Self::ServerCertificateTypes(certificate_types(&mut reader)?)
            }
            ExtensionType::USE_SRTP => Self::UseSrtp {
                profiles: pairs(reader.vec16()?, SrtpProtectionProfile::from_be_bytes)?,
                mki: reader.vec8()?.to_vec(),
            },
            ExtensionType::CONNECTION_ID => Self::ConnectionId(reader.vec8()?.to_vec()),
            ExtensionType::PRE_SHARED_KEY => Self::PreSharedKey(decode_psks(&mut reader)?),
            _ => return Ok(None),
        };
        reader.finish()?;
        Ok(Some(extension))
    }
}

fn certificate_types(reader: &mut Reader<'_>) -> Result<Vec<CertificateType>, TlsError> {
    let types = nonempty(reader.vec8()?)?;
    Ok(types
        .iter()
        .copied()
        .map(CertificateType::from_u8)
        .collect())
}

fn encode_status_request(out: &mut Vec<u8>, request: &OcspStatusRequest) -> Result<(), TlsError> {
    out.push(OCSP);
    let mut responder_ids = Vec::new();
    for id in &request.responder_ids {
        put_vec16(&mut responder_ids, id)?;
    }
    put_vec16(out, &responder_ids)?;
    put_vec16(out, &request.request_extensions)
}

fn decode_status_request(reader: &mut Reader<'_>) -> Result<OcspStatusRequest, TlsError> {
    reader.u8()?;
    let mut list = Reader::new(reader.vec16()?);
    let mut responder_ids = Vec::new();
    while !list.is_empty() {
        responder_ids.push(nonempty(list.vec16()?)?.to_vec());
    }
    Ok(OcspStatusRequest {
        responder_ids,
        request_extensions: reader.vec16()?.to_vec(),
    })
}

fn encode_psks(out: &mut Vec<u8>, offer: &OfferedPsks) -> Result<(), TlsError> {
    let mut identities = Vec::new();
    for entry in &offer.identities {
        put_vec16(&mut identities, &entry.identity)?;
        identities.extend(entry.obfuscated_ticket_age.to_be_bytes());
    }
    put_vec16(out, &identities)?;
    let mut binders = Vec::new();
    for binder in &offer.binders {
        put_vec8(&mut binders, binder)?;
    }
    put_vec16(out, &binders)
}

fn decode_psks(reader: &mut Reader<'_>) -> Result<OfferedPsks, TlsError> {
    let mut list = Reader::new(nonempty(reader.vec16()?)?);
    let mut identities = Vec::new();
    while !list.is_empty() {
        identities.push(PskIdentity {
            identity: nonempty(list.vec16()?)?.to_vec(),
            obfuscated_ticket_age: list.u32()?,
        });
    }
    let mut list = Reader::new(nonempty(reader.vec16()?)?);
    let mut binders = Vec::new();
    while !list.is_empty() {
        let binder = list.vec8()?;
        if binder.len() < 32 {
            return Err(TlsError::decode("PSK binder is too short"));
        }
        binders.push(binder.to_vec());
    }
    Ok(OfferedPsks {
        identities,
        binders,
    })
}

fn nonempty(bytes: &[u8]) -> Result<&[u8], TlsError> {
    if bytes.is_empty() {
        return Err(TlsError::decode("empty list in a TLS extension"));
    }
    Ok(bytes)
}

fn pairs<T>(bytes: &[u8], decode: impl Fn([u8; 2]) -> T) -> Result<Vec<T>, TlsError> {
    let mut reader = Reader::new(nonempty(bytes)?);
    let mut values = Vec::new();
    while !reader.is_empty() {
        values.push(decode(reader.array()?));
    }
    Ok(values)
}

impl TlsWrite for ClientHelloExtension {
    /// Writes one extension, including its type and payload length.
    fn encode<W: Write>(&self, writer: &mut W) -> io::Result<()> {
        let length = u16::try_from(self.data_len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "TLS extension payload exceeds 65535 bytes",
            )
        })?;
        let list = self
            .list_payload()
            .transpose()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        writer.write_all(&self.extension_type().to_be_bytes())?;
        writer.write_all(&length.to_be_bytes())?;
        if let Some(list) = list {
            return writer.write_all(&list);
        }
        match self {
            Self::ServerName(names) => names.encode(writer),
            Self::Alpn(names) => names.encode(writer),
            Self::MaxFragmentLength(length) => length.encode(writer),
            Self::Raw { data, .. } => writer.write_all(data),
            // ClientCertificateUrl 沒有內容；清單已在上面寫出
            _ => Ok(()),
        }
    }
}

impl TlsRead for ClientHelloExtension {
    /// Reads one extension and decodes its payload when the type is supported.
    fn decode<R: Read>(reader: &mut R) -> io::Result<Self> {
        let mut header = [0; 4];
        reader.read_exact(&mut header)?;
        let extension_type = ExtensionType::from_be_bytes([header[0], header[1]]);
        let length = u16::from_be_bytes([header[2], header[3]]);

        let mut payload = reader.take(u64::from(length));
        let extension = match extension_type {
            ExtensionType::SERVER_NAME => Self::ServerName(ServerNameList::decode(&mut payload)?),
            ExtensionType::MAX_FRAGMENT_LENGTH => {
                Self::MaxFragmentLength(MaxFragmentLength::decode(&mut payload)?)
            }
            ExtensionType::CLIENT_CERTIFICATE_URL => Self::ClientCertificateUrl,
            ExtensionType::APPLICATION_LAYER_PROTOCOL_NEGOTIATION => {
                Self::Alpn(ProtocolNameList::decode(&mut payload)?)
            }
            _ => {
                let mut data = vec![0; usize::from(length)];
                payload.read_exact(&mut data)?;
                match Self::decode_list(extension_type, &data)? {
                    Some(extension) => extension,
                    None => Self::Raw {
                        extension_type,
                        data,
                    },
                }
            }
        };
        if payload.limit() != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "extension data does not fill the declared payload",
            ));
        }
        Ok(extension)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{ProtocolName, ServerName};

    #[test]
    fn round_trips_each_extension_variant() -> io::Result<()> {
        let names = ServerNameList::new(vec![ServerName::with_str("example.com")?])?;
        for (extension, expected) in [
            (
                ClientHelloExtension::ServerName(names),
                &b"\x00\x00\x00\x10\x00\x0E\x00\x00\x0Bexample.com"[..],
            ),
            (
                ClientHelloExtension::Alpn(ProtocolNameList::new(vec![
                    ProtocolName::HTTP_2_TLS,
                    ProtocolName::HTTP_1_1,
                ])?),
                &b"\x00\x10\x00\x0E\x00\x0C\x02h2\x08http/1.1"[..],
            ),
            (
                ClientHelloExtension::ClientCertificateUrl,
                &b"\x00\x02\x00\x00"[..],
            ),
            (
                ClientHelloExtension::Raw {
                    extension_type: ExtensionType::from_u16(0xAAAA),
                    data: vec![0x01, 0x02],
                },
                &b"\xAA\xAA\x00\x02\x01\x02"[..],
            ),
        ] {
            let mut encoded = Vec::new();
            extension.encode(&mut encoded)?;
            assert_eq!(encoded, expected);
            encoded.push(0xFF);

            let mut input = encoded.as_slice();
            assert_eq!(ClientHelloExtension::decode(&mut input)?, extension);
            assert_eq!(input, &[0xFF]);
        }
        Ok(())
    }

    #[test]
    fn list_extensions_have_their_wire_format_and_decode_back() -> io::Result<()> {
        let entry = KeyShareEntry {
            group: NamedGroup::X25519,
            key_exchange: vec![7, 8],
        };
        for (extension, expected) in [
            (
                ClientHelloExtension::StatusRequest(OcspStatusRequest::default()),
                &b"\x00\x05\x00\x05\x01\x00\x00\x00\x00"[..],
            ),
            (
                ClientHelloExtension::StatusRequest(OcspStatusRequest {
                    responder_ids: vec![vec![7]],
                    request_extensions: vec![8, 9],
                }),
                b"\x00\x05\x00\x0A\x01\x00\x03\x00\x01\x07\x00\x02\x08\x09",
            ),
            (
                ClientHelloExtension::Raw {
                    extension_type: ExtensionType::STATUS_REQUEST,
                    data: vec![2, 0],
                },
                b"\x00\x05\x00\x02\x02\x00",
            ),
            (ClientHelloExtension::PostHandshakeAuth, b"\x00\x31\x00\x00"),
            (ClientHelloExtension::EarlyData, b"\x00\x2A\x00\x00"),
            (
                ClientHelloExtension::SupportedGroups(vec![
                    NamedGroup::X25519,
                    NamedGroup::SECP256R1,
                ]),
                b"\x00\x0A\x00\x06\x00\x04\x00\x1D\x00\x17",
            ),
            (
                ClientHelloExtension::EcPointFormats(vec![0]),
                b"\x00\x0B\x00\x02\x01\x00",
            ),
            (
                ClientHelloExtension::SignatureAlgorithms(vec![SignatureScheme::ED25519]),
                b"\x00\x0D\x00\x04\x00\x02\x08\x07",
            ),
            (
                ClientHelloExtension::ExtendedMasterSecret,
                b"\x00\x17\x00\x00",
            ),
            (
                ClientHelloExtension::SupportedVersions(vec![ProtocolVersion::TLS_1_3]),
                b"\x00\x2B\x00\x03\x02\x03\x04",
            ),
            (
                ClientHelloExtension::Cookie(vec![9]),
                b"\x00\x2C\x00\x03\x00\x01\x09",
            ),
            (
                ClientHelloExtension::KeyShare(vec![entry]),
                b"\x00\x33\x00\x08\x00\x06\x00\x1D\x00\x02\x07\x08",
            ),
            (
                ClientHelloExtension::RenegotiationInfo(Vec::new()),
                b"\xFF\x01\x00\x01\x00",
            ),
            (
                ClientHelloExtension::SessionTicket(vec![5, 6]),
                b"\x00\x23\x00\x02\x05\x06",
            ),
            (
                ClientHelloExtension::PskKeyExchangeModes(vec![1]),
                b"\x00\x2D\x00\x02\x01\x01",
            ),
            (
                ClientHelloExtension::PreSharedKey(OfferedPsks {
                    identities: vec![PskIdentity {
                        identity: vec![7],
                        obfuscated_ticket_age: 0x01020304,
                    }],
                    binders: vec![vec![9; 32]],
                }),
                b"\x00\x29\x00\x2C\x00\x07\x00\x01\x07\x01\x02\x03\x04\x00\x21\x20\
                  \x09\x09\x09\x09\x09\x09\x09\x09\x09\x09\x09\x09\x09\x09\x09\x09\
                  \x09\x09\x09\x09\x09\x09\x09\x09\x09\x09\x09\x09\x09\x09\x09\x09",
            ),
        ] {
            let mut encoded = Vec::new();
            extension.encode(&mut encoded)?;
            assert_eq!(encoded, expected);
            assert_eq!(
                ClientHelloExtension::decode(&mut encoded.as_slice())?,
                extension
            );
        }
        Ok(())
    }

    #[test]
    fn list_extensions_that_are_empty_or_misaligned_are_rejected() {
        for mut input in [
            &b"\x00\x0A\x00\x02\x00\x00"[..],
            b"\x00\x0A\x00\x05\x00\x03\x00\x1D\x00",
            b"\x00\x2B\x00\x04\x02\x03\x04\x00",
            b"\x00\x33\x00\x06\x00\x04\x00\x1D\x00\x00",
            b"\x00\x17\x00\x01\x00",
            b"\x00\x31\x00\x01\x00",
            b"\x00\x2A\x00\x01\x00",
            b"\x00\x05\x00\x03\x01\x00\x00",
            b"\x00\x05\x00\x07\x01\x00\x02\x00\x00\x00\x00",
            b"\x00\x2D\x00\x01\x00",
            b"\x00\x29\x00\x04\x00\x00\x00\x00",
            b"\x00\x29\x00\x0D\x00\x07\x00\x01\x07\x01\x02\x03\x04\x00\x02\x01\x09",
        ] {
            assert_eq!(
                ClientHelloExtension::decode(&mut input).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn rejects_a_server_name_entry_crossing_the_extension_boundary() {
        let mut input = &b"\x00\x00\x00\x05\x00\x04\x00\x00\x01a"[..];
        assert_eq!(
            ClientHelloExtension::decode(&mut input).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        assert_eq!(input, b"a");
    }

    #[test]
    fn rejects_empty_alpn_and_length_mismatches() {
        for mut input in [
            &b"\x00\x10\x00\x02\x00\x00"[..],
            &b"\x00\x10\x00\x06\x00\x03\x02h2\x00"[..],
        ] {
            assert_eq!(
                ClientHelloExtension::decode(&mut input).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn round_trips_max_fragment_lengths() -> io::Result<()> {
        for (code, length, bytes) in [
            (1, MaxFragmentLength::Bytes512, 512),
            (2, MaxFragmentLength::Bytes1024, 1024),
            (3, MaxFragmentLength::Bytes2048, 2048),
            (4, MaxFragmentLength::Bytes4096, 4096),
        ] {
            assert_eq!(length.fragment_length(), bytes);
            let extension = ClientHelloExtension::MaxFragmentLength(length);
            let mut encoded = Vec::new();
            extension.encode(&mut encoded)?;
            assert_eq!(encoded, [0x00, 0x01, 0x00, 0x01, code]);
            assert_eq!(
                ClientHelloExtension::decode(&mut encoded.as_slice())?,
                extension
            );
        }
        Ok(())
    }

    #[test]
    fn rejects_invalid_max_fragment_length_extensions() {
        for (mut input, expected) in [
            (&b"\x00\x01\x00\x00"[..], io::ErrorKind::UnexpectedEof),
            (&b"\x00\x01\x00\x01\x05"[..], io::ErrorKind::InvalidData),
            (&b"\x00\x01\x00\x02\x01\x00"[..], io::ErrorKind::InvalidData),
        ] {
            assert_eq!(
                ClientHelloExtension::decode(&mut input).unwrap_err().kind(),
                expected
            );
        }
    }

    #[test]
    fn rejects_nonempty_client_certificate_url() {
        let mut input = &b"\x00\x02\x00\x01\x00"[..];
        assert_eq!(
            ClientHelloExtension::decode(&mut input).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn rejects_an_oversized_payload_before_writing() {
        let extension = ClientHelloExtension::Raw {
            extension_type: ExtensionType::PADDING,
            data: vec![0; usize::from(u16::MAX) + 1],
        };
        let mut output = Vec::new();
        assert_eq!(
            extension.encode(&mut output).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(output.is_empty());
    }
}
