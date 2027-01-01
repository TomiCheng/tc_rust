use tc_asn1_x509::alg::AlgorithmIdentifier;

use super::{ByOid, oid};
use crate::DefaultX509OperatorContext;
use crate::operator::signer::SignerEntry;

// SM2 over SM3 of GM/T 0003, with no parameters, as Bouncy Castle's X509Utilities writes it. The
// signer is under the default user ID of GM/T 0009, 1234567812345678, which certificates use
pub(super) fn sm2(_context: &DefaultX509OperatorContext) -> Vec<Box<dyn SignerEntry>> {
    vec![ByOid::boxed(
        "SM3withSM2",
        &[],
        AlgorithmIdentifier::new(oid("1.2.156.10197.1.501")),
    )]
}
