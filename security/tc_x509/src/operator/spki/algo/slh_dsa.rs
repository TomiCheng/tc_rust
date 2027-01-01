use tc_algo::Params;
use tc_algo::params::key::{SlhDsaParameters, SlhDsaPublicKey};
use tc_asn1::{Asn1BitString, Asn1Oid};
use tc_asn1_x509::alg::AlgorithmIdentifier;
use tc_asn1_x509::cert::SubjectPublicKeyInfo;

use crate::operator::spki::SpkiEntry;
use crate::{DefaultX509OperatorContext, X509Error};

// The parameter sets of FIPS 205 that RFC 9909 puts in certificates, by the last arc of their OIDs
// 2.16.840.1.101.3.4.3.20 to 31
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

// The row of SLH-DSA, which knows an SlhDsaPublicKey of the twelve parameter sets
pub(super) fn slh_dsa(_context: &DefaultX509OperatorContext) -> Vec<Box<dyn SpkiEntry>> {
    vec![Box::new(SlhDsa {
        oids: core::array::from_fn(oid),
    })]
}

struct SlhDsa {
    oids: [Asn1Oid; SETS.len()],
}

impl SpkiEntry for SlhDsa {
    // The OID of the parameter set with no parameters, and the key as it is in the BIT STRING, as
    // RFC 9909 and Bouncy Castle's SubjectPublicKeyInfoFactory write it
    fn encode(&self, key: &dyn Params) -> Option<Result<SubjectPublicKeyInfo, X509Error>> {
        let key = key.as_any().downcast_ref::<SlhDsaPublicKey>()?;
        let index = SETS.iter().position(|set| *set == key.params())?;
        Some(match key.validate() {
            Ok(()) => Ok(SubjectPublicKeyInfo::new(
                AlgorithmIdentifier::new(self.oids[index].clone()),
                Asn1BitString::from_bytes(key.encoding()),
            )),
            Err(_) => Err(X509Error::InvalidPublicKey),
        })
    }

    // RFC 9909 has the parameters absent; any, or a key of another length, is refused. The keys
    // Bouncy Castle still reads from its older versions, wrapped in an OCTET STRING, are too
    fn decode(&self, spki: &SubjectPublicKeyInfo) -> Option<Result<Box<dyn Params>, X509Error>> {
        let algorithm = spki.algorithm();
        let index = self
            .oids
            .iter()
            .position(|oid| oid == algorithm.algorithm())?;
        let bits = spki.subject_public_key();
        let key = SlhDsaPublicKey::from_encoding(SETS[index], bits.as_bytes().to_vec());
        let valid =
            algorithm.parameters().is_none() && bits.unused_bits() == 0 && key.validate().is_ok();
        Some(if valid {
            Ok(Box::new(key))
        } else {
            Err(X509Error::InvalidPublicKey)
        })
    }
}
