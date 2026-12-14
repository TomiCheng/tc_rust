#[cfg(feature = "key-wrap")]
mod block;
#[cfg(any(feature = "des-wrap", feature = "rc2-wrap"))]
mod rfc3217;
#[cfg(any(feature = "key-wrap", feature = "des-wrap", feature = "rc2-wrap"))]
mod row;

use super::WrapperEntry;

pub(crate) type CreateRows = fn(&crate::DefaultAlgoContext) -> Vec<Box<dyn WrapperEntry>>;

// What DefaultAlgoBuilder starts with: the rows of the wrappers whose features are on
pub(crate) const BUILT_IN: &[CreateRows] = &[
    #[cfg(feature = "key-wrap")]
    block::block,
    #[cfg(any(feature = "des-wrap", feature = "rc2-wrap"))]
    rfc3217::rfc3217,
];
