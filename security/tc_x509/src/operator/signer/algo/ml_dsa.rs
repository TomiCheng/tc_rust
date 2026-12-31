use tc_asn1_x509::alg::AlgorithmIdentifier;

use super::{ByOid, oid};
use crate::DefaultX509OperatorContext;
use crate::operator::signer::SignerEntry;

// ML-DSA of RFC 9881, whose parameters are absent. HashML-DSA has no row: the RFC keeps it out of
// certificates
pub(super) fn ml_dsa(_context: &DefaultX509OperatorContext) -> Vec<Box<dyn SignerEntry>> {
    [
        ("ML-DSA-44", "2.16.840.1.101.3.4.3.17"),
        ("ML-DSA-65", "2.16.840.1.101.3.4.3.18"),
        ("ML-DSA-87", "2.16.840.1.101.3.4.3.19"),
    ]
    .map(|(name, dotted)| ByOid::boxed(name, &[], AlgorithmIdentifier::new(oid(dotted))))
    .into()
}
