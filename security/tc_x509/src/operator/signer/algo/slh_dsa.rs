use tc_asn1_x509::alg::AlgorithmIdentifier;

use super::{ByOid, oid};
use crate::DefaultX509OperatorContext;
use crate::operator::signer::SignerEntry;

// SLH-DSA of RFC 9909, whose parameters are absent. HashSLH-DSA has no row: the RFC keeps it out of
// certificates
pub(super) fn slh_dsa(_context: &DefaultX509OperatorContext) -> Vec<Box<dyn SignerEntry>> {
    [
        ("SLH-DSA-SHA2-128S", "2.16.840.1.101.3.4.3.20"),
        ("SLH-DSA-SHA2-128F", "2.16.840.1.101.3.4.3.21"),
        ("SLH-DSA-SHA2-192S", "2.16.840.1.101.3.4.3.22"),
        ("SLH-DSA-SHA2-192F", "2.16.840.1.101.3.4.3.23"),
        ("SLH-DSA-SHA2-256S", "2.16.840.1.101.3.4.3.24"),
        ("SLH-DSA-SHA2-256F", "2.16.840.1.101.3.4.3.25"),
        ("SLH-DSA-SHAKE-128S", "2.16.840.1.101.3.4.3.26"),
        ("SLH-DSA-SHAKE-128F", "2.16.840.1.101.3.4.3.27"),
        ("SLH-DSA-SHAKE-192S", "2.16.840.1.101.3.4.3.28"),
        ("SLH-DSA-SHAKE-192F", "2.16.840.1.101.3.4.3.29"),
        ("SLH-DSA-SHAKE-256S", "2.16.840.1.101.3.4.3.30"),
        ("SLH-DSA-SHAKE-256F", "2.16.840.1.101.3.4.3.31"),
    ]
    .map(|(name, dotted)| ByOid::boxed(name, &[], AlgorithmIdentifier::new(oid(dotted))))
    .into()
}
