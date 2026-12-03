use tc_algo_v2::Params;
use tc_asn1_pkcs_v2::PrivateKeyInfo;

use crate::PkcsError;

pub trait PrivateKeyInfoEntry: Send + Sync {
    // None when the key is not one this row knows, so that the next row is tried
    fn encode(&self, key: &dyn Params) -> Option<Result<PrivateKeyInfo, PkcsError>>;

    // None when the algorithm is not one this row knows, so that the next row is tried
    fn decode(&self, info: &PrivateKeyInfo) -> Option<Result<Box<dyn Params>, PkcsError>>;
}
