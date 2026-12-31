use tc_x509::cert::X509Certificate;

use super::handshake_layer::{HandshakeLayer, Message};
use super::messages::{SignedData, encode_certificates};
use crate::crypto::{
    KeyKind, SignedBy, TlsCrypto, TlsHash, certificate_verify_content, sign, verify,
};
use crate::protocol::{AlertDescription, HandshakeType, SignatureScheme};
use crate::{TlsCredentials, TlsError, TlsSettings};

// 對方接受、自己也允許，而且這份身分的金鑰簽得出來的第一個演算法，依對方的偏好
pub(super) fn select_scheme(
    credentials: &TlsCredentials,
    settings: &TlsSettings,
    accepted: &[SignatureScheme],
    tls13: bool,
) -> Option<SignatureScheme> {
    let kind = key_kind(credentials)?;
    accepted.iter().copied().find(|&scheme| {
        kind.allows(scheme, tls13) && settings.signature_schemes().contains(&scheme)
    })
}

pub(super) fn key_kind(credentials: &TlsCredentials) -> Option<KeyKind> {
    KeyKind::of(credentials.chain().first()?.subject_public_key_info())
}

// 對方簽章用的演算法必須是自己提過的
pub(super) fn verify_signed(
    settings: &TlsSettings,
    certificate: &X509Certificate,
    signed: &SignedData,
    tls13: bool,
    content: &[u8],
) -> Result<(), TlsError> {
    if !settings.signature_schemes().contains(&signed.scheme) {
        return Err(TlsError::illegal(
            "the peer signed with an algorithm that was not offered",
        ));
    }
    verify(
        settings.crypto(),
        signed.scheme,
        certificate.subject_public_key_info(),
        tls13,
        content,
        &signed.signature,
    )
}

// TLS 1.3 的 Certificate 加 CertificateVerify
pub(super) fn queue_authentication_13<S: std::io::Write>(
    layer: &mut HandshakeLayer<S>,
    crypto: &TlsCrypto,
    hash: TlsHash,
    signer: SignedBy,
    credentials: &TlsCredentials,
    scheme: SignatureScheme,
) -> Result<(), TlsError> {
    let body = encode_certificates(credentials.chain(), true)?;
    layer.queue_message(HandshakeType::CERTIFICATE, &body)?;
    let content = certificate_verify_content(signer, &layer.transcript_hash(crypto, hash)?);
    queue_certificate_verify(layer, crypto, credentials, scheme, &content)
}

pub(super) fn queue_certificate_verify<S: std::io::Write>(
    layer: &mut HandshakeLayer<S>,
    crypto: &TlsCrypto,
    credentials: &TlsCredentials,
    scheme: SignatureScheme,
    content: &[u8],
) -> Result<(), TlsError> {
    let signature = sign(crypto, scheme, credentials.private_key(), content)?;
    let mut body = Vec::new();
    SignedData { scheme, signature }.encode(&mut body)?;
    layer.queue_message(HandshakeType::CERTIFICATE_VERIFY, &body)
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
