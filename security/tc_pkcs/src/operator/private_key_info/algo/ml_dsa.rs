use tc_algo::Params;
use tc_algo::params::key::{MlDsaParameters, MlDsaPrivateKey};
use tc_asn1::{Asn1OctetString, Asn1SequenceOf, Encode, EncodingOptions, NamedOid};
use tc_asn1_pkcs::PrivateKeyInfo;
use tc_asn1_x509::alg::AlgorithmIdentifier;
use tc_constant_time::fixed_time_eq;
use tc_zeroize::Zeroizing;

use super::decode_all;
use crate::operator::private_key_info::PrivateKeyInfoEntry;
use crate::{DefaultPkcsOperatorContext, PkcsError};

// FIPS 204 的參數集與它們在 RFC 9881 的 OID
const SETS: [(MlDsaParameters, NamedOid); 3] = [
    (
        MlDsaParameters::ML_DSA_44,
        NamedOid::new(
            &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11],
            "2.16.840.1.101.3.4.3.17",
            "id-ml-dsa-44",
        ),
    ),
    (
        MlDsaParameters::ML_DSA_65,
        NamedOid::new(
            &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12],
            "2.16.840.1.101.3.4.3.18",
            "id-ml-dsa-65",
        ),
    ),
    (
        MlDsaParameters::ML_DSA_87,
        NamedOid::new(
            &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13],
            "2.16.840.1.101.3.4.3.19",
            "id-ml-dsa-87",
        ),
    ),
];

const SEED_LEN: usize = 32;

// ML-DSA 的列，認得三個參數集的 MlDsaPrivateKey
pub(super) fn ml_dsa(_context: &DefaultPkcsOperatorContext) -> Vec<Box<dyn PrivateKeyInfoEntry>> {
    vec![Box::new(MlDsa)]
}

struct MlDsa;

impl PrivateKeyInfoEntry for MlDsa {
    // 與 Bouncy Castle 的 PrivateKeyInfoFactory 一樣，知道種子就連同展開的金鑰一起寫，否則只寫展開的。
    // 沒有參數，也不附公鑰，因為私鑰算得出來
    fn encode(&self, key: &dyn Params) -> Option<Result<PrivateKeyInfo, PkcsError>> {
        let key = key.as_any().downcast_ref::<MlDsaPrivateKey>()?;
        let (_, oid) = SETS.iter().find(|(set, _)| *set == key.params())?;
        Some(private_key(key).map(|inner| {
            PrivateKeyInfo::new(
                AlgorithmIdentifier::new(oid.oid()),
                Asn1OctetString::new(&inner),
            )
        }))
    }

    fn decode(&self, info: &PrivateKeyInfo) -> Option<Result<Box<dyn Params>, PkcsError>> {
        let algorithm = info.algorithm().algorithm();
        let (set, _) = SETS.iter().find(|(_, oid)| *oid == *algorithm)?;
        Some(read(*set, info.private_key().as_bytes()).map(|key| Box::new(key) as Box<dyn Params>))
    }
}

fn private_key(key: &MlDsaPrivateKey) -> Result<Zeroizing<Vec<u8>>, PkcsError> {
    key.validate().map_err(|_| PkcsError::InvalidPrivateKey)?;
    let inner = match key.seed() {
        Some(seed) => {
            let both = [seed, key.encoding()].map(Asn1OctetString::new);
            Zeroizing::new(Asn1SequenceOf::new(both.into())).encode_to_vec(&EncodingOptions::DER)
        }
        None => Zeroizing::new(Asn1OctetString::new(key.encoding()))
            .encode_to_vec(&EncodingOptions::DER),
    };
    Ok(Zeroizing::new(inner?))
}

// RFC 9881 第 6 節的三種寫法：[0] IMPLICIT 的種子、OCTET STRING 的展開金鑰，或兩者的 SEQUENCE。
// 沒有外層編碼的種子或展開金鑰是定案之前的寫法，Bouncy Castle 還收，這裡也收。
// 依公開的長度與標籤分支，不看金鑰的內容
fn read(set: MlDsaParameters, inner: &[u8]) -> Result<MlDsaPrivateKey, PkcsError> {
    const INVALID: PkcsError = PkcsError::InvalidPrivateKey;
    let from_seed = |seed: &[u8]| {
        let seed: [u8; SEED_LEN] = seed.try_into().map_err(|_| INVALID)?;
        Ok(MlDsaPrivateKey::from_seed(set, *Zeroizing::new(seed)))
    };
    let from_encoding = |encoding: &[u8]| {
        let key = MlDsaPrivateKey::from_encoding(set, encoding.to_vec());
        key.validate().map(|()| key).map_err(|_| INVALID)
    };
    if inner.len() == SEED_LEN {
        return from_seed(inner);
    }
    if inner.len() == set.private_key_length() {
        return from_encoding(inner);
    }
    match inner {
        [0x80, len, seed @ ..] if usize::from(*len) == seed.len() => from_seed(seed),
        [0x04, ..] => {
            let encoding: Zeroizing<Asn1OctetString> = Zeroizing::new(decode_all(inner)?);
            from_encoding(encoding.as_bytes())
        }
        [0x30, ..] => {
            let both: Zeroizing<Asn1SequenceOf<Asn1OctetString>> =
                Zeroizing::new(decode_all(inner)?);
            let [seed, encoding] = both.elements() else {
                return Err(INVALID);
            };
            // 兩者不一致就是壞掉的金鑰（RFC 9881 第 8.2 節）
            let key = from_seed(seed.as_bytes())?;
            if fixed_time_eq(key.encoding(), encoding.as_bytes()) {
                Ok(key)
            } else {
                Err(INVALID)
            }
        }
        _ => Err(INVALID),
    }
}
