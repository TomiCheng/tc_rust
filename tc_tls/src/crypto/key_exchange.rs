use tc_algo::Params;
use tc_algo::generate::KeyPair;
use tc_algo::params::generate::EcKeyGenParams;
use tc_algo::params::key::{X448PublicKey, X25519PublicKey};
use tc_asn1::{Asn1BitString, Asn1Object, Asn1Oid};
use tc_asn1_x509::alg::AlgorithmIdentifier;
use tc_asn1_x509::cert::SubjectPublicKeyInfo;

use super::{Secret, TlsCrypto};
use crate::TlsError;
use crate::protocol::NamedGroup;

const ID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";

// NIST 曲線的名稱、X.509 的 OID 與未壓縮點的長度
pub(super) const CURVES: &[(NamedGroup, &str, &str, usize)] = &[
    (
        NamedGroup::SECP256R1,
        "secp256r1",
        "1.2.840.10045.3.1.7",
        65,
    ),
    (NamedGroup::SECP384R1, "secp384r1", "1.3.132.0.34", 97),
    (NamedGroup::SECP521R1, "secp521r1", "1.3.132.0.35", 133),
];

pub(crate) fn is_supported_group(group: NamedGroup) -> bool {
    matches!(group, NamedGroup::X25519 | NamedGroup::X448) || curve(group).is_some()
}

fn curve(group: NamedGroup) -> Option<&'static (NamedGroup, &'static str, &'static str, usize)> {
    CURVES.iter().find(|curve| curve.0 == group)
}

// 一次性的金鑰對；私鑰在 drop 時由金鑰型別自行清除
pub(crate) struct EphemeralKey {
    group: NamedGroup,
    pair: KeyPair,
    public: Vec<u8>,
}

impl EphemeralKey {
    pub(crate) fn generate(crypto: &TlsCrypto, group: NamedGroup) -> Result<Self, TlsError> {
        let generators = crypto.algo().key_pair_generator();
        let unsupported = TlsError::internal("unsupported key exchange group");
        let pair = match group {
            NamedGroup::X25519 => generators.generate_by_name("X25519")?,
            NamedGroup::X448 => generators.generate_by_name("X448")?,
            _ => {
                let (_, name, ..) = curve(group).ok_or(unsupported)?;
                generators.generate_by_name_with("EC", &EcKeyGenParams::new(*name))?
            }
        };
        let public = encode_public(crypto, pair.public())?;
        Ok(Self {
            group,
            pair,
            public,
        })
    }

    pub(crate) fn group(&self) -> NamedGroup {
        self.group
    }

    // 公鑰的線上編碼：NIST 曲線是未壓縮點，X25519 與 X448 是 u 座標
    pub(crate) fn public(&self) -> &[u8] {
        &self.public
    }

    // 取走自己，一把金鑰只能用一次。NIST 曲線得到定長的 x 座標，前導零保留
    pub(crate) fn agree(self, crypto: &TlsCrypto, peer: &[u8]) -> Result<Secret, TlsError> {
        let peer = decode_public(crypto, self.group, peer)?;
        let name = match self.group {
            NamedGroup::X25519 => "X25519",
            NamedGroup::X448 => "X448",
            _ => "ECDH",
        };
        let mut agreement = crypto.algo().agreement().get_by_name(name)?;
        agreement.init(self.pair.private())?;
        let mut secret = Secret::new(vec![0; agreement.agreement_size()]);
        // X25519 與 X448 的低階點會得到全零的秘密，由演算法拒絕（RFC 8446 第 7.4.2 節）
        agreement
            .calculate_agreement(peer.as_ref(), &mut secret)
            .map_err(|error| {
                TlsError::fatal_with_source(
                    crate::protocol::AlertDescription::ILLEGAL_PARAMETER,
                    "the peer's key share is not usable",
                    error,
                )
            })?;
        Ok(secret)
    }
}

fn encode_public(crypto: &TlsCrypto, key: &dyn Params) -> Result<Vec<u8>, TlsError> {
    if let Some(key) = key.as_any().downcast_ref::<X25519PublicKey>() {
        return Ok(key.u().to_vec());
    }
    if let Some(key) = key.as_any().downcast_ref::<X448PublicKey>() {
        return Ok(key.u().to_vec());
    }
    // EC 公鑰的 SubjectPublicKeyInfo，BIT STRING 內容就是 TLS 用的未壓縮點
    let spki = crypto.x509().spki().encode(key)?;
    Ok(spki.subject_public_key().as_bytes().to_vec())
}

fn decode_public(
    crypto: &TlsCrypto,
    group: NamedGroup,
    bytes: &[u8],
) -> Result<Box<dyn Params>, TlsError> {
    let invalid = || TlsError::illegal("malformed key share");
    match group {
        NamedGroup::X25519 => Ok(Box::new(X25519PublicKey::new(
            bytes.try_into().map_err(|_| invalid())?,
        ))),
        NamedGroup::X448 => Ok(Box::new(X448PublicKey::new(
            bytes.try_into().map_err(|_| invalid())?,
        ))),
        _ => {
            let (_, _, oid, len) = curve(group).ok_or_else(invalid)?;
            // 只收未壓縮點（RFC 8446 第 4.2.8.2 節）；點在曲線上由解碼驗證
            if bytes.len() != *len || bytes[0] != 4 {
                return Err(invalid());
            }
            let spki = SubjectPublicKeyInfo::new(
                AlgorithmIdentifier::with_parameters(
                    ID_EC_PUBLIC_KEY.parse::<Asn1Oid>().expect("a valid OID"),
                    Asn1Object::Oid(oid.parse().expect("a valid OID")),
                ),
                Asn1BitString::from_bytes(bytes),
            );
            crypto.x509().spki().decode(&spki).map_err(|_| invalid())
        }
    }
}
