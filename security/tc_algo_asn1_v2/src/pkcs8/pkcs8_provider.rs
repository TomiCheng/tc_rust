use tc_algo_v2::Params;
use tc_asn1_pkcs_v2::PrivateKeyInfo;

use crate::AlgoAsn1Error;

pub trait Pkcs8Provider: Send + Sync {
    // The first row that knows the key decides; UnknownPrivateKey when none does
    fn encode(&self, key: &dyn Params) -> Result<PrivateKeyInfo, AlgoAsn1Error>;

    // The first row that knows the algorithm decides; UnknownPrivateKey when none does
    fn decode(&self, info: &PrivateKeyInfo) -> Result<Box<dyn Params>, AlgoAsn1Error>;
}
