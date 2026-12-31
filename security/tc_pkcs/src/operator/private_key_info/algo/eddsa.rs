use tc_algo::Params;
use tc_algo::params::key::{Ed448PrivateKey, Ed25519PrivateKey};
use tc_asn1::{Asn1BitString, Asn1OctetString, Encode, EncodingOptions, NamedOid};
use tc_asn1_pkcs::PrivateKeyInfo;
use tc_asn1_x509::alg::AlgorithmIdentifier;
use tc_zeroize::Zeroizing;

use super::decode_all;
use crate::operator::private_key_info::PrivateKeyInfoEntry;
use crate::{DefaultPkcsOperatorContext, PkcsError};

// RFC 8410 的 id-Ed25519 與 id-Ed448
const ID_ED25519: NamedOid = NamedOid::new(&[0x2b, 0x65, 0x70], "1.3.101.112", "id-Ed25519");
const ID_ED448: NamedOid = NamedOid::new(&[0x2b, 0x65, 0x71], "1.3.101.113", "id-Ed448");

// Ed25519 與 Ed448 的列，認得 Ed25519PrivateKey 與 Ed448PrivateKey
pub(super) fn eddsa(_context: &DefaultPkcsOperatorContext) -> Vec<Box<dyn PrivateKeyInfoEntry>> {
    vec![Box::new(Ed25519), Box::new(Ed448)]
}

struct Ed25519;

impl PrivateKeyInfoEntry for Ed25519 {
    fn encode(&self, key: &dyn Params) -> Option<Result<PrivateKeyInfo, PkcsError>> {
        let key = key.as_any().downcast_ref::<Ed25519PrivateKey>()?;
        Some(info(ID_ED25519, key.k(), key.generate_public_key().a()))
    }

    fn decode(&self, info: &PrivateKeyInfo) -> Option<Result<Box<dyn Params>, PkcsError>> {
        decode(ID_ED25519, info, |k| Box::new(Ed25519PrivateKey::new(k)))
    }
}

struct Ed448;

impl PrivateKeyInfoEntry for Ed448 {
    fn encode(&self, key: &dyn Params) -> Option<Result<PrivateKeyInfo, PkcsError>> {
        let key = key.as_any().downcast_ref::<Ed448PrivateKey>()?;
        Some(info(ID_ED448, key.k(), key.generate_public_key().a()))
    }

    fn decode(&self, info: &PrivateKeyInfo) -> Option<Result<Box<dyn Params>, PkcsError>> {
        decode(ID_ED448, info, |k| Box::new(Ed448PrivateKey::new(k)))
    }
}

// 沒有參數，種子放在自己的 OCTET STRING 裡，並附上公鑰，也就是 RFC 5958 的第 2 版，
// 與 Bouncy Castle 的 PrivateKeyInfoFactory 寫出的相同
fn info(oid: NamedOid, k: &[u8], public: &[u8]) -> Result<PrivateKeyInfo, PkcsError> {
    let inner = Zeroizing::new(Asn1OctetString::new(k).encode_to_vec(&EncodingOptions::DER)?);
    Ok(PrivateKeyInfo::new(
        AlgorithmIdentifier::new(oid.oid()),
        Asn1OctetString::new(&inner),
    )
    .with_public_key(Asn1BitString::from_bytes(public)))
}

// 和 Bouncy Castle 的 PrivateKeyFactory 一樣只收內層有 OCTET STRING 的寫法；附上的公鑰不看，
// 公鑰一律由種子算出
fn decode<const N: usize>(
    oid: NamedOid,
    info: &PrivateKeyInfo,
    key: impl FnOnce([u8; N]) -> Box<dyn Params>,
) -> Option<Result<Box<dyn Params>, PkcsError>> {
    if oid != *info.algorithm().algorithm() {
        return None;
    }
    Some(seed(info).map(|k| key(*k)))
}

fn seed<const N: usize>(info: &PrivateKeyInfo) -> Result<Zeroizing<[u8; N]>, PkcsError> {
    let inner: Asn1OctetString = decode_all(info.private_key().as_bytes())?;
    let inner = Zeroizing::new(inner.as_bytes().to_vec());
    let k = inner[..]
        .try_into()
        .map_err(|_| PkcsError::InvalidPrivateKey)?;
    Ok(Zeroizing::new(k))
}
