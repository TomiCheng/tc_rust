use rand_core::TryCryptoRng;

use crate::{AlgoError, Params};

// A random source in its own right: try_next_u64 and try_fill_bytes are those of TryCryptoRng, and
// UnwrapErr makes it a CryptoRng where one is wanted, panicking on an error. It is seeded when it is
// created, so it works without init. It reseeds by itself when it must, as Bouncy Castle's
// SP800SecureRandom does
pub trait Drbg: TryCryptoRng<Error = AlgoError> {
    // Seeds it again with what the params give, such as a nonce or a personalization string
    fn init(&mut self, params: &dyn Params) -> Result<(), AlgoError>;

    // Draws new entropy from the random source of DefaultAlgoBuilder, mixed with the input
    fn reseed(&mut self, additional_input: &[u8]) -> Result<(), AlgoError>;
}
