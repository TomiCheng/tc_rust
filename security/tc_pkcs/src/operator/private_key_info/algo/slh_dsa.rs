use tc_algo::Params;
use tc_algo::params::key::{SlhDsaParameters, SlhDsaPrivateKey};
use tc_asn1::{Asn1OctetString, Asn1Oid};
use tc_asn1_pkcs::PrivateKeyInfo;
use tc_asn1_x509::alg::AlgorithmIdentifier;
use tc_zeroize::Zeroizing;

use super::decode_all;
use crate::operator::private_key_info::PrivateKeyInfoEntry;
use crate::{DefaultPkcsOperatorContext, PkcsError};

// FIPS 205 的參數集，依它們在 RFC 9909 的 OID 2.16.840.1.101.3.4.3.20 到 31 排序
const SETS: [SlhDsaParameters; 12] = [
    SlhDsaParameters::SHA2_128S,
    SlhDsaParameters::SHA2_128F,
    SlhDsaParameters::SHA2_192S,
    SlhDsaParameters::SHA2_192F,
    SlhDsaParameters::SHA2_256S,
    SlhDsaParameters::SHA2_256F,
    SlhDsaParameters::SHAKE_128S,
    SlhDsaParameters::SHAKE_128F,
    SlhDsaParameters::SHAKE_192S,
    SlhDsaParameters::SHAKE_192F,
    SlhDsaParameters::SHAKE_256S,
    SlhDsaParameters::SHAKE_256F,
];

fn oid(index: usize) -> Asn1Oid {
    format!("2.16.840.1.101.3.4.3.{}", 20 + index)
        .parse()
        .expect("a valid OID")
}

// SLH-DSA 的列，認得十二個參數集的 SlhDsaPrivateKey
pub(super) fn slh_dsa(_context: &DefaultPkcsOperatorContext) -> Vec<Box<dyn PrivateKeyInfoEntry>> {
    vec![Box::new(SlhDsa {
        oids: core::array::from_fn(oid),
    })]
}

struct SlhDsa {
    oids: [Asn1Oid; SETS.len()],
}

impl PrivateKeyInfoEntry for SlhDsa {
    // 金鑰本身直接放進 PrivateKeyInfo 的 OCTET STRING，沒有參數（RFC 9909 第 6 節）；公鑰已經在裡面，
    // 不另外附
    fn encode(&self, key: &dyn Params) -> Option<Result<PrivateKeyInfo, PkcsError>> {
        let key = key.as_any().downcast_ref::<SlhDsaPrivateKey>()?;
        let index = SETS.iter().position(|set| *set == key.params())?;
        Some(match key.validate() {
            Ok(()) => Ok(PrivateKeyInfo::new(
                AlgorithmIdentifier::new(self.oids[index].clone()),
                Asn1OctetString::new(key.encoding()),
            )),
            Err(_) => Err(PkcsError::InvalidPrivateKey),
        })
    }

    fn decode(&self, info: &PrivateKeyInfo) -> Option<Result<Box<dyn Params>, PkcsError>> {
        let algorithm = info.algorithm().algorithm();
        let index = self.oids.iter().position(|oid| oid == algorithm)?;
        let key = read(SETS[index], info.private_key().as_bytes());
        Some(key.map(|key| Box::new(key) as Box<dyn Params>))
    }
}

// 多包一層 OCTET STRING 的是定案之前的寫法，Bouncy Castle 還收，這裡也收。依公開的長度分支，
// 不看金鑰的內容
fn read(set: SlhDsaParameters, inner: &[u8]) -> Result<SlhDsaPrivateKey, PkcsError> {
    let key = if inner.len() > set.private_key_length() {
        let wrapped: Zeroizing<Asn1OctetString> = Zeroizing::new(decode_all(inner)?);
        SlhDsaPrivateKey::from_encoding(set, wrapped.as_bytes().to_vec())
    } else {
        SlhDsaPrivateKey::from_encoding(set, inner.to_vec())
    };
    key.validate()
        .map(|()| key)
        .map_err(|_| PkcsError::InvalidPrivateKey)
}
