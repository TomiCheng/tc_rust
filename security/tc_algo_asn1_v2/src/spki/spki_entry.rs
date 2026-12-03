use tc_algo_v2::Params;
use tc_asn1_x509_v2::cert::SubjectPublicKeyInfo;

use crate::AlgoAsn1Error;

pub trait SpkiEntry: Send + Sync {
    // None when the key is not one this row knows, so that the next row is tried
    fn encode(&self, key: &dyn Params) -> Option<Result<SubjectPublicKeyInfo, AlgoAsn1Error>>;

    // None when the algorithm is not one this row knows, so that the next row is tried
    fn decode(&self, spki: &SubjectPublicKeyInfo)
    -> Option<Result<Box<dyn Params>, AlgoAsn1Error>>;
}
