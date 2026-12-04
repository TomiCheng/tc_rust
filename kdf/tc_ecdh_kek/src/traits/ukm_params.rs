/// Bouncy Castle's `ParametersWithUkm`: the parameters of the agreement
/// underneath, and the sender's UKM (user keying material), which goes into
/// the KDF's `entityUInfo`.
pub trait UkmParams {
    /// The parameters of the agreement underneath, such as its private key.
    type Params: ?Sized;

    /// The parameters of the agreement underneath.
    fn params(&self) -> &Self::Params;

    /// The UKM; empty when there is none.
    fn ukm(&self) -> &[u8];
}
