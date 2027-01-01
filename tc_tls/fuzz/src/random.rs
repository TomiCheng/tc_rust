use std::cell::Cell;
use std::sync::Arc;

use rand::SeedableRng;
use rand::rngs::StdRng;
use rand_core::CryptoRng;
use tc_algo::{Algo, AlgoBuilder, DefaultAlgoBuilder};
use tc_tls::TlsCrypto;
use tc_x509::{DefaultX509OperatorBuilder, X509OperatorBuilder};

thread_local! {
    static COUNTER: Cell<u64> = const { Cell::new(0) };
}

fn source() -> Box<dyn CryptoRng> {
    let seed = COUNTER.replace(COUNTER.get() + 1);
    Box::new(StdRng::seed_from_u64(seed))
}

// 之後這個執行緒上的亂數由 seed 決定
pub fn reset_random(seed: u64) {
    COUNTER.set(seed << 32);
}

// 一條連線的兩端各用各的亂數，這樣只重播其中一端的時候，它看到的和錄下來的時候一樣
pub struct Random(u64);

impl Random {
    pub const CLIENT: u64 = 8;
    pub const SERVER: u64 = 7;

    pub fn new(seed: u64) -> Self {
        Self(seed << 32)
    }

    pub fn scope<T>(&mut self, action: impl FnOnce() -> T) -> T {
        COUNTER.set(self.0);
        let result = action();
        self.0 = COUNTER.get();
        result
    }
}

pub fn crypto() -> TlsCrypto {
    let mut builder = DefaultAlgoBuilder::default();
    builder.set_rand(source);
    let algo: Arc<dyn Algo> = builder.build().into();
    let mut x509 = DefaultX509OperatorBuilder::default();
    x509.set_algo(algo.clone());
    TlsCrypto::new(algo, x509.build().into())
}
