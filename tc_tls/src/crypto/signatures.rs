use std::borrow::Cow;

use tc_algo::Params;
use tc_algo::params::signer::{Sm2PrivateKey, Sm2PublicKey, Sm2SignerParams};
use tc_asn1::Asn1Object;
use tc_asn1_x509::cert::SubjectPublicKeyInfo;

use super::TlsCrypto;
#[cfg(feature = "legacy")]
use super::TlsHash;
use super::key_exchange::Curve;
use crate::TlsError;
use crate::protocol::{AlertDescription, NamedGroup, SignatureScheme};

// RFC 8998 第 3.2.1 節：CertificateVerify 的 SM2 簽章以這個 user ID 計算
const SM2_USER_ID: &[u8] = b"TLSv1.3+GM+Cipher+Suite";

// 憑證公鑰的種類，決定哪些 SignatureScheme 能用
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum KeyKind {
    Rsa,
    RsaPss,
    // 曲線不是 TLS 認得的就是 None
    Ec(Option<&'static Curve>),
    Ed25519,
    Ed448,
    // 每個參數集只有一個代碼能用
    MlDsa(SignatureScheme),
    SlhDsa(SignatureScheme),
    #[cfg(feature = "legacy")]
    Dsa,
}

impl KeyKind {
    pub(crate) fn of(spki: &SubjectPublicKeyInfo) -> Option<Self> {
        let algorithm = spki.algorithm().algorithm().to_string();
        match algorithm.as_str() {
            "1.2.840.113549.1.1.1" => Some(Self::Rsa),
            "1.2.840.113549.1.1.10" => Some(Self::RsaPss),
            "1.2.840.10045.2.1" => {
                let oid = match spki.algorithm().parameters() {
                    Some(Asn1Object::Oid(oid)) => oid.to_string(),
                    _ => return None,
                };
                Some(Self::Ec(Curve::by_oid(&oid)))
            }
            #[cfg(feature = "legacy")]
            "1.2.840.10040.4.1" => Some(Self::Dsa),
            "1.3.101.112" => Some(Self::Ed25519),
            "1.3.101.113" => Some(Self::Ed448),
            "2.16.840.1.101.3.4.3.17" => Some(Self::MlDsa(SignatureScheme::MLDSA44)),
            "2.16.840.1.101.3.4.3.18" => Some(Self::MlDsa(SignatureScheme::MLDSA65)),
            "2.16.840.1.101.3.4.3.19" => Some(Self::MlDsa(SignatureScheme::MLDSA87)),
            // RFC 9909 的十二個參數集，順序和 TLS 的代碼一樣
            other => {
                let arc: u16 = other.strip_prefix("2.16.840.1.101.3.4.3.")?.parse().ok()?;
                let index = arc.checked_sub(20).filter(|index| *index < 12)?;
                let first = SignatureScheme::SLHDSA_SHA2_128S.as_u16();
                Some(Self::SlhDsa(SignatureScheme::from_u16(first + index)))
            }
        }
    }

    // TLS 1.3 不准握手簽章用 PKCS#1 v1.5，並把 ECDSA 的曲線綁進代碼（RFC 8446 第 4.2.3 節）；
    // 後量子的只用在 TLS 1.3（draft-ietf-tls-mldsa 與 draft-reddy-tls-slhdsa）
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
            S::ECDSA_BRAINPOOLP256R1_TLS13_SHA256 => {
                self.is_on(NamedGroup::BRAINPOOLP256R1_TLS13, tls13)
            }
            S::ECDSA_BRAINPOOLP384R1_TLS13_SHA384 => {
                self.is_on(NamedGroup::BRAINPOOLP384R1_TLS13, tls13)
            }
            S::ECDSA_BRAINPOOLP512R1_TLS13_SHA512 => {
                self.is_on(NamedGroup::BRAINPOOLP512R1_TLS13, tls13)
            }
            S::SM2SIG_SM3 => self.is_on(NamedGroup::CURVE_SM2, tls13),
            S::ED25519 => self == Self::Ed25519,
            S::ED448 => self == Self::Ed448,
            #[cfg(feature = "legacy")]
            S::RSA_PKCS1_SHA1 | S::RSA_PKCS1_MD5_SHA1 => self == Self::Rsa && !tls13,
            #[cfg(feature = "legacy")]
            S::DSA_SHA1 | S::DSA_SHA256 => self == Self::Dsa && !tls13,
            #[cfg(feature = "legacy")]
            S::ECDSA_SHA1 => !tls13 && self.allows_ecdsa(NamedGroup::SECP256R1, false),
            S::MLDSA44 | S::MLDSA65 | S::MLDSA87 => tls13 && self == Self::MlDsa(scheme),
            _ => tls13 && self == Self::SlhDsa(scheme),
        }
    }

    // TLS 1.2 的代碼只指定 hash，不指定曲線；SM2 的金鑰不拿來做 ECDSA
    fn allows_ecdsa(self, group: NamedGroup, tls13: bool) -> bool {
        match self {
            Self::Ec(_) if tls13 => self.is_on(group, true),
            Self::Ec(curve) => curve.is_none_or(|curve| curve.group(false).is_some()),
            _ => false,
        }
    }

    // TLS 1.3 的這條曲線
    fn is_on(self, group: NamedGroup, tls13: bool) -> bool {
        matches!(self, Self::Ec(Some(curve)) if tls13 && curve.group(true) == Some(group))
    }

    pub(crate) fn is_rsa(self) -> bool {
        matches!(self, Self::Rsa | Self::RsaPss)
    }

    // TLS 1.2 的 ECDSA suite 也包括 EdDSA（RFC 8422）
    pub(crate) fn is_ecdsa(self) -> bool {
        matches!(self, Self::Ec(_) | Self::Ed25519 | Self::Ed448)
    }
}

// TLS 1.2 以前不協商簽章演算法，由金鑰的種類決定（RFC 4346 第 7.4.3 節與 RFC 8422 第 5.4 節）；
// None 是那時還沒有定義
#[cfg(feature = "legacy")]
pub(crate) fn implied_scheme(kind: KeyKind) -> Option<SignatureScheme> {
    IMPLIED_SCHEMES
        .into_iter()
        .find(|&scheme| kind.allows(scheme, false))
}

#[cfg(feature = "legacy")]
pub(crate) const IMPLIED_SCHEMES: [SignatureScheme; 3] = [
    SignatureScheme::RSA_PKCS1_MD5_SHA1,
    SignatureScheme::DSA_SHA1,
    SignatureScheme::ECDSA_SHA1,
];

fn algorithm(scheme: SignatureScheme) -> Option<&'static str> {
    type S = SignatureScheme;
    Some(match scheme {
        S::RSA_PKCS1_SHA256 => "SHA-256withRSA",
        S::RSA_PKCS1_SHA384 => "SHA-384withRSA",
        S::RSA_PKCS1_SHA512 => "SHA-512withRSA",
        S::RSA_PSS_RSAE_SHA256 | S::RSA_PSS_PSS_SHA256 => "SHA-256withRSAandMGF1",
        S::RSA_PSS_RSAE_SHA384 | S::RSA_PSS_PSS_SHA384 => "SHA-384withRSAandMGF1",
        S::RSA_PSS_RSAE_SHA512 | S::RSA_PSS_PSS_SHA512 => "SHA-512withRSAandMGF1",
        S::ECDSA_SECP256R1_SHA256 | S::ECDSA_BRAINPOOLP256R1_TLS13_SHA256 => "SHA-256withECDSA",
        S::ECDSA_SECP384R1_SHA384 | S::ECDSA_BRAINPOOLP384R1_TLS13_SHA384 => "SHA-384withECDSA",
        S::ECDSA_SECP521R1_SHA512 | S::ECDSA_BRAINPOOLP512R1_TLS13_SHA512 => "SHA-512withECDSA",
        S::SM2SIG_SM3 => "SM3withSM2",
        S::ED25519 => "Ed25519",
        S::ED448 => "Ed448",
        // 沒有預先雜湊，context 是空的
        S::MLDSA44 => "ML-DSA-44",
        S::MLDSA65 => "ML-DSA-65",
        S::MLDSA87 => "ML-DSA-87",
        S::SLHDSA_SHA2_128S => "SLH-DSA-SHA2-128S",
        S::SLHDSA_SHA2_128F => "SLH-DSA-SHA2-128F",
        S::SLHDSA_SHA2_192S => "SLH-DSA-SHA2-192S",
        S::SLHDSA_SHA2_192F => "SLH-DSA-SHA2-192F",
        S::SLHDSA_SHA2_256S => "SLH-DSA-SHA2-256S",
        S::SLHDSA_SHA2_256F => "SLH-DSA-SHA2-256F",
        S::SLHDSA_SHAKE_128S => "SLH-DSA-SHAKE-128S",
        S::SLHDSA_SHAKE_128F => "SLH-DSA-SHAKE-128F",
        S::SLHDSA_SHAKE_192S => "SLH-DSA-SHAKE-192S",
        S::SLHDSA_SHAKE_192F => "SLH-DSA-SHAKE-192F",
        S::SLHDSA_SHAKE_256S => "SLH-DSA-SHAKE-256S",
        S::SLHDSA_SHAKE_256F => "SLH-DSA-SHAKE-256F",
        #[cfg(feature = "legacy")]
        S::RSA_PKCS1_SHA1 => "SHA-1withRSA",
        // 簽的是兩個 hash 本身，沒有 DigestInfo
        #[cfg(feature = "legacy")]
        S::RSA_PKCS1_MD5_SHA1 => "NONEwithRSA",
        #[cfg(feature = "legacy")]
        S::DSA_SHA1 => "SHA-1withDSA",
        #[cfg(feature = "legacy")]
        S::DSA_SHA256 => "SHA-256withDSA",
        #[cfg(feature = "legacy")]
        S::ECDSA_SHA1 => "SHA-1withECDSA",
        _ => return None,
    })
}

// 交給演算法的內容
fn signed_content<'a>(
    crypto: &TlsCrypto,
    scheme: SignatureScheme,
    message: &'a [u8],
) -> Result<Cow<'a, [u8]>, TlsError> {
    #[cfg(feature = "legacy")]
    if scheme == SignatureScheme::RSA_PKCS1_MD5_SHA1 {
        return Ok(Cow::Owned(TlsHash::Md5Sha1.digest(crypto, message)?));
    }
    let _ = (crypto, scheme);
    Ok(Cow::Borrowed(message))
}

pub(crate) fn is_supported_scheme(scheme: SignatureScheme) -> bool {
    #[cfg(feature = "legacy")]
    if scheme == SignatureScheme::RSA_PKCS1_MD5_SHA1 {
        return false;
    }
    algorithm(scheme).is_some()
}

// RFC 5246 與 8422 定義的，和 TLS 1.3 也能用的 RSA-PSS；其餘的代碼不在 TLS 1.2 提出
pub(crate) fn is_tls12_scheme(scheme: SignatureScheme) -> bool {
    [
        KeyKind::Rsa,
        KeyKind::RsaPss,
        KeyKind::Ec(None),
        KeyKind::Ed25519,
        KeyKind::Ed448,
        #[cfg(feature = "legacy")]
        KeyKind::Dsa,
    ]
    .iter()
    .any(|kind| kind.allows(scheme, false))
}

pub(crate) fn sign(
    crypto: &TlsCrypto,
    scheme: SignatureScheme,
    private_key: &dyn Params,
    message: &[u8],
) -> Result<Vec<u8>, TlsError> {
    let name = algorithm(scheme).ok_or(TlsError::internal("unsupported signature scheme"))?;
    let mut signer = crypto.algo().signer().get_by_name(name)?;
    match private_key.as_any().downcast_ref::<Sm2PrivateKey>() {
        Some(key) if scheme == SignatureScheme::SM2SIG_SM3 => {
            signer.init(&Sm2SignerParams::new(key.clone()).with_user_id(SM2_USER_ID.to_vec()))?;
        }
        _ => signer.init(private_key)?,
    }
    signer.update(&signed_content(crypto, scheme, message)?)?;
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
    match key.as_any().downcast_ref::<Sm2PublicKey>() {
        Some(key) if scheme == SignatureScheme::SM2SIG_SM3 => {
            signer.init(&Sm2SignerParams::new(key.clone()).with_user_id(SM2_USER_ID.to_vec()))?;
        }
        _ => signer.init(key.as_ref())?,
    }
    signer.update(&signed_content(crypto, scheme, message)?)?;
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
