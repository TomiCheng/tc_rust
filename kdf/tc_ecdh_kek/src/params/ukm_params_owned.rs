use std::vec::Vec;

use crate::UkmParams;

/// Owned [`UkmParams`]: the parameters of the agreement underneath and the
/// UKM. It is a container alone; `init` reads it.
#[derive(Clone)]
pub struct UkmParamsOwned<P> {
    params: P,
    ukm: Vec<u8>,
}

impl<P> UkmParamsOwned<P> {
    /// Parameters without a UKM, as Bouncy Castle without `ParametersWithUkm`.
    /// Constant time.
    pub fn new(params: P) -> Self {
        Self {
            params,
            ukm: Vec::new(),
        }
    }

    /// Sets the UKM; an empty one means none. Constant time.
    pub fn with_ukm(mut self, ukm: Vec<u8>) -> Self {
        self.ukm = ukm;
        self
    }
}

impl<P> UkmParams for UkmParamsOwned<P> {
    type Params = P;

    /// Constant time: returns the reference without reading it.
    fn params(&self) -> &P {
        &self.params
    }

    /// Constant time: returns the slice without reading it.
    fn ukm(&self) -> &[u8] {
        &self.ukm
    }
}
