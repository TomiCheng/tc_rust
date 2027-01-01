mod dsa;
mod ec;
mod eddsa;
mod ml_dsa;
mod rsa;
mod slh_dsa;
mod x25519;

use crate::DefaultX509OperatorContext;
use crate::operator::spki::SpkiEntry;

pub(crate) type CreateRows = fn(&DefaultX509OperatorContext) -> Vec<Box<dyn SpkiEntry>>;

// What DefaultX509OperatorBuilder starts with. These are always on, as a certificate needs them
pub(crate) const BUILT_IN: &[CreateRows] = &[
    rsa::rsa,
    ec::ec,
    x25519::x25519,
    eddsa::eddsa,
    ml_dsa::ml_dsa,
    slh_dsa::slh_dsa,
    dsa::dsa,
];
