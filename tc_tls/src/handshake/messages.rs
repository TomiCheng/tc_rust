use std::io;

use tc_x509::cert::X509Certificate;

use super::extensions::Extensions;
use crate::codec::{Reader, put_vec8, put_vec16, put_vec24};
use crate::identity::Identity;
use crate::protocol::{
    AlertDescription, CertificateType, ExtensionType, NamedGroup, ProtocolName, SignatureScheme,
};
use crate::{CipherSuite, ProtocolVersion, TlsError, TlsRead};

const NAMED_CURVE: u8 = 3;

// PSK 加 ECDHE；不支援沒有前向保密的 psk_ke（RFC 8446 第 4.2.9 節）
pub(super) const PSK_DHE_KE: u8 = 1;

// SHA-256("HelloRetryRequest")：random 是它的 ServerHello 就是 HelloRetryRequest
// （RFC 8446 第 4.1.3 節）
pub(super) const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

// 支援 TLS 1.3 的伺服器協商到 TLS 1.2 時，random 的末 8 位元組（RFC 8446 第 4.1.3 節）
pub(super) const DOWNGRADE_TO_TLS12: [u8; 8] = *b"DOWNGRD\x01";
pub(super) const DOWNGRADE_BELOW_TLS12: [u8; 8] = *b"DOWNGRD\x00";

pub(super) struct ServerHello {
    pub(super) legacy_version: ProtocolVersion,
    pub(super) random: [u8; 32],
    pub(super) session_id: Vec<u8>,
    pub(super) cipher_suite: CipherSuite,
    pub(super) extensions: Extensions,
}

impl ServerHello {
    pub(super) fn decode(body: &[u8]) -> Result<Self, TlsError> {
        let mut reader = Reader::new(body);
        let legacy_version = ProtocolVersion::from_be_bytes(reader.array()?);
        let random = reader.array()?;
        let session_id = reader.vec8()?.to_vec();
        if session_id.len() > 32 {
            return Err(TlsError::decode("session ID exceeds 32 bytes"));
        }
        let cipher_suite = CipherSuite::from_be_bytes(reader.array()?);
        if reader.u8()? != 0 {
            return Err(TlsError::illegal("the server chose a compression method"));
        }
        // TLS 1.2 的伺服器沒有擴充時可以整塊省略
        let extensions = if reader.is_empty() {
            Extensions::default()
        } else {
            Extensions::decode(&mut reader)?
        };
        reader.finish()?;
        Ok(Self {
            legacy_version,
            random,
            session_id,
            cipher_suite,
            extensions,
        })
    }

    pub(super) fn encode(&self) -> Result<Vec<u8>, TlsError> {
        let mut out = self.legacy_version.to_be_bytes().to_vec();
        out.extend_from_slice(&self.random);
        put_vec8(&mut out, &self.session_id)?;
        out.extend(self.cipher_suite.to_be_bytes());
        out.push(0);
        if !self.extensions.is_empty() {
            self.extensions.encode(&mut out)?;
        }
        Ok(out)
    }
}

// 伺服器選定的 ALPN：清單裡恰好一個名稱（RFC 7301 第 3.1 節）
pub(super) fn decode_selected_protocol(data: &[u8]) -> Result<ProtocolName, TlsError> {
    let mut reader = Reader::new(data);
    let mut list = reader.vec16()?;
    reader.finish()?;
    let name = ProtocolName::decode(&mut list)
        .map_err(|_| TlsError::decode("malformed ALPN extension"))?;
    if !list.is_empty() {
        return Err(TlsError::decode("the server selected several protocols"));
    }
    Ok(name)
}

pub(super) fn encode_selected_protocol(name: &ProtocolName) -> Result<Vec<u8>, TlsError> {
    let mut entry = Vec::new();
    put_vec8(&mut entry, name.as_bytes())?;
    let mut data = Vec::new();
    put_vec16(&mut data, &entry)?;
    Ok(data)
}

pub(super) fn decode_schemes(reader: &mut Reader<'_>) -> Result<Vec<SignatureScheme>, TlsError> {
    let mut list = Reader::new(reader.vec16()?);
    if list.is_empty() {
        return Err(TlsError::decode("empty list of signature algorithms"));
    }
    let mut schemes = Vec::new();
    while !list.is_empty() {
        schemes.push(SignatureScheme::from_be_bytes(list.array()?));
    }
    Ok(schemes)
}

pub(super) fn encode_schemes(schemes: &[SignatureScheme]) -> Result<Vec<u8>, TlsError> {
    let list: Vec<u8> = schemes
        .iter()
        .flat_map(|scheme| scheme.to_be_bytes())
        .collect();
    let mut data = Vec::new();
    put_vec16(&mut data, &list)?;
    Ok(data)
}

fn decode_certificate(der: &[u8]) -> Result<X509Certificate, TlsError> {
    X509Certificate::decode(der).map_err(|error| {
        TlsError::fatal_with_source(
            AlertDescription::BAD_CERTIFICATE,
            "malformed certificate",
            error,
        )
    })
}

fn cannot_encode(error: io::Error) -> TlsError {
    TlsError::fatal_with_source(
        AlertDescription::INTERNAL_ERROR,
        "a certificate cannot be encoded",
        error,
    )
}

// 依序是每張憑證，或僅有的公鑰
fn encoded_entries(identity: &Identity) -> Result<Vec<Vec<u8>>, TlsError> {
    if identity.raw_public_key().is_some() {
        let key = identity.encode().map_err(cannot_encode)?;
        return Ok(key.into_iter().collect());
    }
    let chain = identity.chain().iter();
    chain
        .map(|certificate| certificate.encode().map_err(cannot_encode))
        .collect()
}

// 只有 OCSP 這一種憑證狀態（RFC 6066 第 8 節）
const OCSP: u8 = 1;

// CertificateStatus：TLS 1.2 是一則訊息，TLS 1.3 是伺服器憑證的擴充
pub(super) fn decode_ocsp_response(data: &[u8]) -> Result<Vec<u8>, TlsError> {
    let mut reader = Reader::new(data);
    if reader.u8()? != OCSP {
        return Err(TlsError::illegal(
            "certificate status that was not requested",
        ));
    }
    let response = reader.vec24()?.to_vec();
    reader.finish()?;
    if response.is_empty() {
        return Err(TlsError::decode("empty OCSP response"));
    }
    Ok(response)
}

pub(super) fn encode_ocsp_response(response: &[u8]) -> Result<Vec<u8>, TlsError> {
    let mut data = vec![OCSP];
    put_vec24(&mut data, response)?;
    Ok(data)
}

// TLS 1.2 的 Certificate；原始公鑰不是清單，直接就是內容（RFC 7250 第 3 節）
pub(super) fn decode_certificates(
    body: &[u8],
    certificate_type: CertificateType,
) -> Result<Identity, TlsError> {
    let mut reader = Reader::new(body);
    let content = reader.vec24()?;
    reader.finish()?;
    if certificate_type == CertificateType::RAW_PUBLIC_KEY && !content.is_empty() {
        return Identity::decode_raw_public_key(content);
    }
    let mut list = Reader::new(content);
    let mut chain = Vec::new();
    while !list.is_empty() {
        chain.push(decode_certificate(list.vec24()?)?);
    }
    Ok(Identity::from_chain(chain))
}

pub(super) fn encode_certificates(identity: &Identity) -> Result<Vec<u8>, TlsError> {
    let mut list = Vec::new();
    for entry in encoded_entries(identity)? {
        if identity.raw_public_key().is_some() {
            list = entry;
        } else {
            put_vec24(&mut list, &entry)?;
        }
    }
    let mut body = Vec::new();
    put_vec24(&mut body, &list)?;
    Ok(body)
}

// TLS 1.3 的 Certificate 多了 request context 與每張憑證的擴充（RFC 8446 第 4.4.2 節）
pub(super) struct Certificates13 {
    // 握手中一定是空的，握手後的驗證則和要求裡的相同
    pub(super) context: Vec<u8>,
    pub(super) identity: Identity,
    // 對方自己那張憑證的；中繼憑證的回應只檢查格式，不使用
    pub(super) ocsp_response: Option<Vec<u8>>,
}

impl Certificates13 {
    // OCSP 是唯一要求過的憑證擴充，沒有要求過的一律拒絕
    pub(super) fn decode(
        body: &[u8],
        certificate_type: CertificateType,
        ocsp_requested: bool,
    ) -> Result<Self, TlsError> {
        let mut reader = Reader::new(body);
        let context = reader.vec8()?.to_vec();
        let mut entries = Vec::new();
        let mut ocsp_response = None;
        let mut list = Reader::new(reader.vec24()?);
        reader.finish()?;
        while !list.is_empty() {
            let entry = list.vec24()?;
            let extensions = Extensions::decode(&mut list)?;
            if !extensions.contains_only(ocsp_requested.then_some(ExtensionType::STATUS_REQUEST)) {
                return Err(TlsError::fatal(
                    AlertDescription::UNSUPPORTED_EXTENSION,
                    "certificate extension that was not offered",
                ));
            }
            let response = extensions
                .get(ExtensionType::STATUS_REQUEST)
                .map(decode_ocsp_response)
                .transpose()?;
            if entries.is_empty() {
                ocsp_response = response;
            }
            entries.push(entry);
        }
        let identity = match entries[..] {
            [key] if certificate_type == CertificateType::RAW_PUBLIC_KEY => {
                Identity::decode_raw_public_key(key)?
            }
            [_, ..] if certificate_type == CertificateType::RAW_PUBLIC_KEY => {
                return Err(TlsError::decode("several raw public keys"));
            }
            _ => {
                let chain = entries.into_iter().map(decode_certificate);
                Identity::from_chain(chain.collect::<Result<_, _>>()?)
            }
        };
        Ok(Self {
            context,
            identity,
            ocsp_response,
        })
    }
}

pub(super) fn encode_certificates_13(
    context: &[u8],
    identity: &Identity,
    ocsp_response: Option<&[u8]>,
) -> Result<Vec<u8>, TlsError> {
    let mut list = Vec::new();
    let mut ocsp_response = ocsp_response;
    for entry in encoded_entries(identity)? {
        put_vec24(&mut list, &entry)?;
        let mut extensions = Extensions::default();
        // 只有第一張，也就是自己的憑證才有
        if let Some(response) = ocsp_response.take() {
            extensions.push(
                ExtensionType::STATUS_REQUEST,
                encode_ocsp_response(response)?,
            );
        }
        extensions.encode(&mut list)?;
    }
    let mut body = Vec::new();
    put_vec8(&mut body, context)?;
    put_vec24(&mut body, &list)?;
    Ok(body)
}

// TLS 1.3 的 CertificateRequest（RFC 8446 第 4.3.2 節）
pub(super) struct CertificateRequest13 {
    pub(super) context: Vec<u8>,
    // 對方驗得了的簽章演算法
    pub(super) schemes: Vec<SignatureScheme>,
}

impl CertificateRequest13 {
    // 其餘的擴充只是提示，忽略
    pub(super) fn decode(body: &[u8]) -> Result<Self, TlsError> {
        let mut reader = Reader::new(body);
        let context = reader.vec8()?.to_vec();
        let extensions = Extensions::decode(&mut reader)?;
        reader.finish()?;
        let data = extensions
            .get(ExtensionType::SIGNATURE_ALGORITHMS)
            .ok_or(TlsError::fatal(
                AlertDescription::MISSING_EXTENSION,
                "CertificateRequest without signature algorithms",
            ))?;
        let mut reader = Reader::new(data);
        let schemes = decode_schemes(&mut reader)?;
        reader.finish()?;
        Ok(Self { context, schemes })
    }

    // 不以 status_request 要求用戶端的 OCSP 回應，因為驗證用戶端的介面還不收它
    pub(super) fn encode(context: &[u8], schemes: &[SignatureScheme]) -> Result<Vec<u8>, TlsError> {
        let mut extensions = Extensions::default();
        extensions.push(
            ExtensionType::SIGNATURE_ALGORITHMS,
            encode_schemes(schemes)?,
        );
        let mut body = Vec::new();
        put_vec8(&mut body, context)?;
        extensions.encode(&mut body)?;
        Ok(body)
    }
}

// 簽章演算法加簽章：TLS 1.2 與 1.3 的 CertificateVerify 格式相同
pub(super) struct SignedData {
    pub(super) scheme: SignatureScheme,
    pub(super) signature: Vec<u8>,
}

impl SignedData {
    fn read(reader: &mut Reader<'_>) -> Result<Self, TlsError> {
        Ok(Self {
            scheme: SignatureScheme::from_be_bytes(reader.array()?),
            signature: reader.vec16()?.to_vec(),
        })
    }

    pub(super) fn decode(body: &[u8]) -> Result<Self, TlsError> {
        let mut reader = Reader::new(body);
        let signed = Self::read(&mut reader)?;
        reader.finish()?;
        Ok(signed)
    }

    pub(super) fn encode(&self, out: &mut Vec<u8>) -> Result<(), TlsError> {
        out.extend(self.scheme.to_be_bytes());
        put_vec16(out, &self.signature)
    }
}

// TLS 1.2 的 ECDHE ServerKeyExchange（RFC 8422 第 5.4 節）
pub(super) struct ServerKeyExchange {
    pub(super) group: NamedGroup,
    pub(super) public: Vec<u8>,
    // 被簽的參數原文
    pub(super) params: Vec<u8>,
    // PSK 的 suite 不簽章
    pub(super) signed: Option<SignedData>,
}

impl ServerKeyExchange {
    pub(super) fn encode_params(group: NamedGroup, public: &[u8]) -> Result<Vec<u8>, TlsError> {
        let mut params = vec![NAMED_CURVE];
        params.extend(group.to_be_bytes());
        put_vec8(&mut params, public)?;
        Ok(params)
    }

    // PSK 的 suite 開頭多了提示（RFC 5489 第 2 節）；用戶端自己知道要用哪一把，所以忽略
    pub(super) fn decode(body: &[u8], psk: bool) -> Result<Self, TlsError> {
        let mut reader = Reader::new(body);
        if psk {
            reader.vec16()?;
        }
        if reader.u8()? != NAMED_CURVE {
            return Err(TlsError::illegal("explicit curves are not supported"));
        }
        let group = NamedGroup::from_be_bytes(reader.array()?);
        let public = reader.vec8()?.to_vec();
        let params = Self::encode_params(group, &public)?;
        let signed = if psk {
            None
        } else {
            Some(SignedData::read(&mut reader)?)
        };
        reader.finish()?;
        Ok(Self {
            group,
            public,
            params,
            signed,
        })
    }
}

// TLS 1.3 的 NewSessionTicket（RFC 8446 第 4.6.1 節）
pub(crate) struct NewSessionTicket {
    pub(crate) lifetime: u32,
    pub(crate) age_add: u32,
    pub(crate) nonce: Vec<u8>,
    pub(crate) ticket: Vec<u8>,
    // early_data 擴充；沒有就是 0
    pub(crate) max_early_data: u32,
}

impl NewSessionTicket {
    pub(crate) fn decode(body: &[u8]) -> Result<Self, TlsError> {
        let mut reader = Reader::new(body);
        let mut ticket = Self {
            lifetime: reader.u32()?,
            age_add: reader.u32()?,
            nonce: reader.vec8()?.to_vec(),
            ticket: reader.vec16()?.to_vec(),
            max_early_data: 0,
        };
        let extensions = Extensions::decode(&mut reader)?;
        reader.finish()?;
        if let Some(data) = extensions.get(ExtensionType::EARLY_DATA) {
            let mut reader = Reader::new(data);
            ticket.max_early_data = reader.u32()?;
            reader.finish()?;
        }
        if ticket.ticket.is_empty() {
            return Err(TlsError::decode("empty session ticket"));
        }
        Ok(ticket)
    }

    pub(super) fn encode(&self) -> Result<Vec<u8>, TlsError> {
        let mut out = self.lifetime.to_be_bytes().to_vec();
        out.extend(self.age_add.to_be_bytes());
        put_vec8(&mut out, &self.nonce)?;
        put_vec16(&mut out, &self.ticket)?;
        let mut extensions = Extensions::default();
        if self.max_early_data > 0 {
            let data = self.max_early_data.to_be_bytes().to_vec();
            extensions.push(ExtensionType::EARLY_DATA, data);
        }
        extensions.encode(&mut out)?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert<T>(result: Result<T, TlsError>) -> AlertDescription {
        match result {
            Err(TlsError::FatalAlert { description, .. }) => description,
            _ => panic!("the message was accepted"),
        }
    }

    #[test]
    fn an_ocsp_response_round_trips_and_malformed_or_other_statuses_are_refused() {
        let encoded = encode_ocsp_response(&[7, 8]).unwrap();
        assert_eq!(encoded, [1, 0, 0, 2, 7, 8]);
        assert_eq!(decode_ocsp_response(&encoded).unwrap(), [7, 8]);
        for (data, expected) in [
            (&[2, 0, 0, 1, 7][..], AlertDescription::ILLEGAL_PARAMETER),
            (&[1, 0, 0, 0], AlertDescription::DECODE_ERROR),
            (&[1, 0, 0, 2, 7], AlertDescription::DECODE_ERROR),
            (&[1, 0, 0, 1, 7, 8], AlertDescription::DECODE_ERROR),
            (&[], AlertDescription::DECODE_ERROR),
        ] {
            assert_eq!(alert(decode_ocsp_response(data)), expected);
        }
    }

    #[test]
    fn a_ticket_carries_its_early_data_limit_only_when_there_is_one() {
        for (max_early_data, extensions) in [
            (0, &b"\x00\x00"[..]),
            (0x0102_0304, b"\x00\x08\x00\x2A\x00\x04\x01\x02\x03\x04"),
        ] {
            let ticket = NewSessionTicket {
                lifetime: 60,
                age_add: 7,
                nonce: vec![0],
                ticket: vec![9],
                max_early_data,
            };
            let encoded = ticket.encode().unwrap();
            assert!(encoded.ends_with(extensions));
            let decoded = NewSessionTicket::decode(&encoded).unwrap();
            assert_eq!(decoded.max_early_data, max_early_data);
        }
        // 用在 ticket 時擴充不能是空的
        let malformed = [&[0; 8][..], &[1, 0, 0, 1, 9], &[0, 4, 0, 42, 0, 0]].concat();
        assert_eq!(
            alert(NewSessionTicket::decode(&malformed)),
            AlertDescription::DECODE_ERROR
        );
    }

    #[test]
    fn a_certificate_request_keeps_its_context_and_needs_signature_algorithms() {
        let schemes = [SignatureScheme::ED25519];
        let encoded = CertificateRequest13::encode(&[5, 6], &schemes).unwrap();
        let request = CertificateRequest13::decode(&encoded).unwrap();
        assert_eq!(request.context, [5, 6]);
        assert_eq!(request.schemes, schemes);
        assert_eq!(
            alert(CertificateRequest13::decode(&[0, 0, 0])),
            AlertDescription::MISSING_EXTENSION
        );
    }
}
