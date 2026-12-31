use tc_algo::Params;
use tc_algo::params::key::{MlDsaParameters, MlDsaPublicKey};
use tc_asn1::{Asn1BitString, NamedOid};
use tc_asn1_x509::alg::AlgorithmIdentifier;
use tc_asn1_x509::cert::SubjectPublicKeyInfo;

use crate::operator::spki::SpkiEntry;
use crate::{DefaultX509OperatorContext, X509Error};

// The parameter sets of FIPS 204 and their OIDs in RFC 9881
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

// The row of ML-DSA, which knows an MlDsaPublicKey of the three parameter sets
pub(super) fn ml_dsa(_context: &DefaultX509OperatorContext) -> Vec<Box<dyn SpkiEntry>> {
    vec![Box::new(MlDsa)]
}

struct MlDsa;

impl SpkiEntry for MlDsa {
    // The OID of the parameter set with no parameters, and the key as it is in the BIT STRING, as
    // RFC 9881 and Bouncy Castle's SubjectPublicKeyInfoFactory write it
    fn encode(&self, key: &dyn Params) -> Option<Result<SubjectPublicKeyInfo, X509Error>> {
        let key = key.as_any().downcast_ref::<MlDsaPublicKey>()?;
        let (_, oid) = SETS.iter().find(|(set, _)| *set == key.params())?;
        Some(match key.validate() {
            Ok(()) => Ok(SubjectPublicKeyInfo::new(
                AlgorithmIdentifier::new(oid.oid()),
                Asn1BitString::from_bytes(key.encoding()),
            )),
            Err(_) => Err(X509Error::InvalidPublicKey),
        })
    }

    // RFC 9881 has the parameters absent; any, or a key of another length, is refused. The keys
    // Bouncy Castle still reads from its older versions, wrapped in an OCTET STRING, are too
    fn decode(&self, spki: &SubjectPublicKeyInfo) -> Option<Result<Box<dyn Params>, X509Error>> {
        let algorithm = spki.algorithm();
        let (set, _) = SETS
            .iter()
            .find(|(_, oid)| *oid == *algorithm.algorithm())?;
        let bits = spki.subject_public_key();
        let key = MlDsaPublicKey::from_encoding(*set, bits.as_bytes().to_vec());
        let valid =
            algorithm.parameters().is_none() && bits.unused_bits() == 0 && key.validate().is_ok();
        Some(if valid {
            Ok(Box::new(key))
        } else {
            Err(X509Error::InvalidPublicKey)
        })
    }
}
