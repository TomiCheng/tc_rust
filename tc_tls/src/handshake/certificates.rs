use std::io::Write;

use tc_asn1_x509::cert::SubjectPublicKeyInfo;

use super::handshake_layer::{HandshakeLayer, Message};
use super::messages::{CertificateRequest13, SignedData, encode_certificates_13};
#[cfg(feature = "legacy")]
use crate::crypto::implied_scheme;
use crate::crypto::{
    KeyKind, SignedBy, TlsCrypto, TlsHash, certificate_verify_content, sign, verify,
};
use crate::identity::Identity;
use crate::protocol::{AlertDescription, HandshakeType, SignatureScheme};
use crate::{ProtocolVersion, TlsCredentials, TlsError, TlsSettings};

const TLS_1_3: ProtocolVersion = ProtocolVersion::TLS_1_3;

// 對方接受、自己也允許，而且這份身分的金鑰簽得出來的第一個演算法，依對方的偏好。TLS 1.2 以前不協商，
// 由金鑰的種類決定，不看設定
pub(super) fn select_scheme(
    credentials: &TlsCredentials,
    settings: &TlsSettings,
    accepted: &[SignatureScheme],
    version: ProtocolVersion,
) -> Option<SignatureScheme> {
    let kind = key_kind(credentials)?;
    #[cfg(feature = "legacy")]
    if version.is_below_tls12() {
        return implied_scheme(kind).filter(|scheme| accepted.contains(scheme));
    }
    let tls13 = version == ProtocolVersion::TLS_1_3;
    accepted.iter().copied().find(|&scheme| {
        kind.allows(scheme, tls13) && settings.signature_schemes().contains(&scheme)
    })
}

pub(super) fn key_kind(credentials: &TlsCredentials) -> Option<KeyKind> {
    KeyKind::of(credentials.identity().public_key()?)
}

// 對方簽章用的演算法必須是自己提過的
pub(super) fn verify_signed(
    settings: &TlsSettings,
    public_key: &SubjectPublicKeyInfo,
    signed: &SignedData,
    version: ProtocolVersion,
    content: &[u8],
) -> Result<(), TlsError> {
    let scheme = match signed.scheme {
        Some(scheme) => Some(scheme).filter(|scheme| settings.signature_schemes().contains(scheme)),
        #[cfg(feature = "legacy")]
        None => KeyKind::of(public_key).and_then(implied_scheme),
        #[cfg(not(feature = "legacy"))]
        None => None,
    }
    .ok_or(TlsError::illegal(
        "the peer signed with an algorithm that was not offered",
    ))?;
    verify(
        settings.crypto(),
        scheme,
        public_key,
        version == ProtocolVersion::TLS_1_3,
        content,
        &signed.signature,
    )
}

// TLS 1.3 的 CertificateVerify，涵蓋到 Certificate 為止的 transcript
pub(super) fn queue_certificate_verify_13<S: Write>(
    layer: &mut HandshakeLayer<S>,
    crypto: &TlsCrypto,
    hash: TlsHash,
    signer: SignedBy,
    credentials: &TlsCredentials,
    scheme: SignatureScheme,
) -> Result<(), TlsError> {
    let content = certificate_verify_content(signer, &layer.transcript_hash(crypto, hash)?);
    let body = encode_certificate_verify(crypto, credentials, scheme, TLS_1_3, &content)?;
    layer.queue_message(HandshakeType::CERTIFICATE_VERIFY, &body)
}

// 用戶端回應 TLS 1.3 的 CertificateRequest；沒有合用的身分就給空的清單，不必簽章
pub(super) fn queue_client_authentication_13<S: Write>(
    layer: &mut HandshakeLayer<S>,
    settings: &TlsSettings,
    hash: TlsHash,
    credentials: Option<&TlsCredentials>,
    request: &CertificateRequest13,
) -> Result<(), TlsError> {
    let usable = credentials.and_then(|credentials| {
        select_scheme(credentials, settings, &request.schemes, TLS_1_3)
            .map(|scheme| (credentials, scheme))
    });
    let none = Identity::default();
    let identity = usable.map_or(&none, |(credentials, _)| credentials.identity());
    let body = encode_certificates_13(&request.context, identity, None)?;
    layer.queue_message(HandshakeType::CERTIFICATE, &body)?;
    match usable {
        Some((credentials, scheme)) => queue_certificate_verify_13(
            layer,
            settings.crypto(),
            hash,
            SignedBy::Client,
            credentials,
            scheme,
        ),
        None => Ok(()),
    }
}

// 驗證對方 TLS 1.3 的 CertificateVerify 並記入 transcript
pub(super) fn read_certificate_verify_13<S>(
    layer: &mut HandshakeLayer<S>,
    settings: &TlsSettings,
    hash: TlsHash,
    signer: SignedBy,
    public_key: &SubjectPublicKeyInfo,
    message: &Message,
) -> Result<(), TlsError> {
    let transcript_hash = layer.transcript_hash(settings.crypto(), hash)?;
    let content = certificate_verify_content(signer, &transcript_hash);
    let signed = SignedData::decode(message.body(), TLS_1_3)?;
    verify_signed(settings, public_key, &signed, TLS_1_3, &content)?;
    layer.record_message(message);
    Ok(())
}

// 簽章的線上格式，CertificateVerify 與 ServerKeyExchange 結尾的相同
pub(super) fn encode_certificate_verify(
    crypto: &TlsCrypto,
    credentials: &TlsCredentials,
    scheme: SignatureScheme,
    version: ProtocolVersion,
    content: &[u8],
) -> Result<Vec<u8>, TlsError> {
    let signature = sign(crypto, scheme, credentials.private_key(), content)?;
    let signed = SignedData {
        scheme: (!version.is_below_tls12()).then_some(scheme),
        signature,
    };
    let mut body = Vec::new();
    signed.encode(&mut body)?;
    Ok(body)
}

// 收到的 Finished：以常數時間比對，因為預期值是秘密推導出來的，洩漏就能逐位元組偽造
pub(super) fn check_finished(message: &Message, expected: &[u8]) -> Result<(), TlsError> {
    if tc_constant_time::fixed_time_eq(message.body(), expected) {
        Ok(())
    } else {
        Err(TlsError::fatal(
            AlertDescription::DECRYPT_ERROR,
            "the peer's Finished does not verify",
        ))
    }
}
