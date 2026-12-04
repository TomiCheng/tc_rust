use crate::UkmParams;

/// Borrowed [`UkmParams`]: the parameters of the agreement underneath and the
/// UKM, owned by the caller. It is a container alone; `init` reads it.
pub struct UkmParamsRef<'a, P: ?Sized> {
    params: &'a P,
    ukm: &'a [u8],
}

impl<'a, P: ?Sized> UkmParamsRef<'a, P> {
    /// Parameters without a UKM, as Bouncy Castle without `ParametersWithUkm`.
    /// Constant time.
    pub const fn new(params: &'a P) -> Self {
        Self { params, ukm: &[] }
    }

    /// Sets the UKM; an empty one means none. Constant time.
    pub const fn with_ukm(mut self, ukm: &'a [u8]) -> Self {
        self.ukm = ukm;
        self
    }
}

impl<P: ?Sized> Clone for UkmParamsRef<'_, P> {
    /// Copies the references. Constant time.
    fn clone(&self) -> Self {
        *self
    }
}

impl<P: ?Sized> Copy for UkmParamsRef<'_, P> {}

impl<P: ?Sized> UkmParams for UkmParamsRef<'_, P> {
    type Params = P;

    /// Constant time: returns the reference without reading it.
    fn params(&self) -> &P {
        self.params
    }

    /// Constant time: returns the slice without reading it.
    fn ukm(&self) -> &[u8] {
        self.ukm
    }
}
