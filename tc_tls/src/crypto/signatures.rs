use tc_algo::Params;
use tc_asn1::Asn1Object;
use tc_asn1_x509::cert::SubjectPublicKeyInfo;

use super::TlsCrypto;
use super::key_exchange::CURVES;
use crate::TlsError;
use crate::protocol::{AlertDescription, NamedGroup, SignatureScheme};

// 憑證公鑰的種類，決定哪些 SignatureScheme 能用
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum KeyKind {
    Rsa,
    RsaPss,
    // 曲線不是 TLS 認得的就是 None
    Ec(Option<NamedGroup>),
    Ed25519,
    Ed448,
    // 每個參數集只有一個代碼能用
    MlDsa(SignatureScheme),
}

impl KeyKind {
    pub(crate) fn of(spki: &SubjectPublicKeyInfo) -> Option<Self> {
        match spki.algorithm().algorithm().to_string().as_str() {
            "1.2.840.113549.1.1.1" => Some(Self::Rsa),
            "1.2.840.113549.1.1.10" => Some(Self::RsaPss),
            "1.2.840.10045.2.1" => {
                let curve = match spki.algorithm().parameters() {
                    Some(Asn1Object::Oid(oid)) => oid.to_string(),
                    _ => return None,
                };
                let group = CURVES.iter().find(|entry| entry.2 == curve);
                Some(Self::Ec(group.map(|entry| entry.0)))
            }
            "1.3.101.112" => Some(Self::Ed25519),
            "1.3.101.113" => Some(Self::Ed448),
            "2.16.840.1.101.3.4.3.17" => Some(Self::MlDsa(SignatureScheme::MLDSA44)),
            "2.16.840.1.101.3.4.3.18" => Some(Self::MlDsa(SignatureScheme::MLDSA65)),
            "2.16.840.1.101.3.4.3.19" => Some(Self::MlDsa(SignatureScheme::MLDSA87)),
            _ => None,
        }
    }

    // TLS 1.3 不准握手簽章用 PKCS#1 v1.5，並把 ECDSA 的曲線綁進代碼（RFC 8446 第 4.2.3 節）；
    // ML-DSA 只用在 TLS 1.3（draft-ietf-tls-mldsa）
    pub(crate) fn allows(self, scheme: SignatureScheme, tls13: bool) -> bool {
        type S = SignatureScheme;
        match scheme {
            S::RSA_PKCS1_SHA256 | S::RSA_PKCS1_SHA384 | S::RSA_PKCS1_SHA512 => {
                self == Self::Rsa && !tls13
            }
            S::RSA_PSS_RSAE_SHA256 | S::RSA_PSS_RSAE_SHA384 | S::RSA_PSS_RSAE_SHA512 => {
                self == Self::Rsa
            }
            S::RSA_PSS_PSS_SHA256 | S::RSA_PSS_PSS_SHA384 | S::RSA_PSS_PSS_SHA512 => {
                self == Self::RsaPss
            }
            S::ECDSA_SECP256R1_SHA256 => self.allows_ecdsa(NamedGroup::SECP256R1, tls13),
            S::ECDSA_SECP384R1_SHA384 => self.allows_ecdsa(NamedGroup::SECP384R1, tls13),
            S::ECDSA_SECP521R1_SHA512 => self.allows_ecdsa(NamedGroup::SECP521R1, tls13),
            S::ED25519 => self == Self::Ed25519,
            S::ED448 => self == Self::Ed448,
            S::MLDSA44 | S::MLDSA65 | S::MLDSA87 => tls13 && self == Self::MlDsa(scheme),
            _ => false,
        }
    }

    fn allows_ecdsa(self, curve: NamedGroup, tls13: bool) -> bool {
        match self {
            Self::Ec(group) => !tls13 || group == Some(curve),
            _ => false,
        }
    }

    pub(crate) fn is_rsa(self) -> bool {
        matches!(self, Self::Rsa | Self::RsaPss)
    }

    // TLS 1.2 的 ECDSA suite 也包括 EdDSA（RFC 8422）
    pub(crate) fn is_ecdsa(self) -> bool {
        matches!(self, Self::Ec(_) | Self::Ed25519 | Self::Ed448)
    }
}

fn algorithm(scheme: SignatureScheme) -> Option<&'static str> {
    type S = SignatureScheme;
    Some(match scheme {
        S::RSA_PKCS1_SHA256 => "SHA-256withRSA",
        S::RSA_PKCS1_SHA384 => "SHA-384withRSA",
        S::RSA_PKCS1_SHA512 => "SHA-512withRSA",
        S::RSA_PSS_RSAE_SHA256 | S::RSA_PSS_PSS_SHA256 => "SHA-256withRSAandMGF1",
        S::RSA_PSS_RSAE_SHA384 | S::RSA_PSS_PSS_SHA384 => "SHA-384withRSAandMGF1",
        S::RSA_PSS_RSAE_SHA512 | S::RSA_PSS_PSS_SHA512 => "SHA-512withRSAandMGF1",
        S::ECDSA_SECP256R1_SHA256 => "SHA-256withECDSA",
        S::ECDSA_SECP384R1_SHA384 => "SHA-384withECDSA",
        S::ECDSA_SECP521R1_SHA512 => "SHA-512withECDSA",
        S::ED25519 => "Ed25519",
        S::ED448 => "Ed448",
        // 沒有預先雜湊，context 是空的
        S::MLDSA44 => "ML-DSA-44",
        S::MLDSA65 => "ML-DSA-65",
        S::MLDSA87 => "ML-DSA-87",
        _ => return None,
    })
}

pub(crate) fn is_supported_scheme(scheme: SignatureScheme) -> bool {
    algorithm(scheme).is_some()
}

// 含 ML-DSA 的代碼不在 TLS 1.2 提出
pub(crate) fn is_tls12_scheme(scheme: SignatureScheme) -> bool {
    type S = SignatureScheme;
    !matches!(scheme, S::MLDSA44 | S::MLDSA65 | S::MLDSA87)
}

pub(crate) fn sign(
    crypto: &TlsCrypto,
    scheme: SignatureScheme,
    private_key: &dyn Params,
    message: &[u8],
) -> Result<Vec<u8>, TlsError> {
    let name = algorithm(scheme).ok_or(TlsError::internal("unsupported signature scheme"))?;
    let mut signer = crypto.algo().signer().get_by_name(name)?;
    signer.init(private_key)?;
    signer.update(message)?;
    Ok(signer.sign()?)
}

// 簽章的內容全是公開值，驗章不必是常數時間
pub(crate) fn verify(
    crypto: &TlsCrypto,
    scheme: SignatureScheme,
    spki: &SubjectPublicKeyInfo,
    tls13: bool,
    message: &[u8],
    signature: &[u8],
) -> Result<(), TlsError> {
    let kind = KeyKind::of(spki).ok_or(TlsError::fatal(
        AlertDescription::UNSUPPORTED_CERTIFICATE,
        "unsupported public key in the peer's certificate",
    ))?;
    let name = algorithm(scheme)
        .filter(|_| kind.allows(scheme, tls13))
        .ok_or(TlsError::illegal(
            "the signature scheme does not fit the peer's certificate",
        ))?;
    let bad_key = |error| {
        TlsError::fatal_with_source(
            AlertDescription::BAD_CERTIFICATE,
            "malformed public key in the peer's certificate",
            error,
        )
    };
    let key = crypto.x509().spki().decode(spki).map_err(bad_key)?;
    let mut signer = crypto.algo().signer().get_by_name(name)?;
    signer.init(key.as_ref())?;
    signer.update(message)?;
    // 長度或編碼不對的簽章是 Err，和驗不過一樣處理
    match signer.verify_signature(signature) {
        Ok(true) => Ok(()),
        _ => Err(TlsError::fatal(
            AlertDescription::DECRYPT_ERROR,
            "the peer's handshake signature does not verify",
        )),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SignedBy {
    Client,
    Server,
}

// RFC 8446 第 4.4.3 節：CertificateVerify 簽的內容
pub(crate) fn certificate_verify_content(signer: SignedBy, transcript_hash: &[u8]) -> Vec<u8> {
    let context: &[u8] = match signer {
        SignedBy::Client => b"TLS 1.3, client CertificateVerify",
        SignedBy::Server => b"TLS 1.3, server CertificateVerify",
    };
    [&[0x20; 64], context, &[0], transcript_hash].concat()
}
