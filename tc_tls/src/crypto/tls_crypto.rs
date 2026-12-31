use std::sync::Arc;

use tc_algo::params::generate::KeyLength;
use tc_algo::params::key::{KeyOwned, KeyParams};
use tc_algo::{Algo, AlgoBuilder, DefaultAlgoBuilder};
use tc_x509::{DefaultX509OperatorBuilder, X509Operator, X509OperatorBuilder};

use crate::TlsError;

/// TLS 用到的演算法與 X.509 操作，對應 Bouncy Castle 的 `TlsCrypto`。
///
/// 亂數也來自演算法工廠：要換亂數來源，用 `DefaultAlgoBuilder::set_rand`。
#[derive(Clone)]
pub struct TlsCrypto {
    algo: Arc<dyn Algo>,
    x509: Arc<dyn X509Operator>,
}

impl TlsCrypto {
    /// 以指定的演算法工廠與 X.509 操作建立。常數時間。
    pub fn new(algo: Arc<dyn Algo>, x509: Arc<dyn X509Operator>) -> Self {
        Self { algo, x509 }
    }

    /// 演算法工廠。常數時間。
    pub fn algo(&self) -> &dyn Algo {
        &*self.algo
    }

    /// X.509 操作。常數時間。
    pub fn x509(&self) -> &Arc<dyn X509Operator> {
        &self.x509
    }

    pub(crate) fn random(&self) -> Result<[u8; 32], TlsError> {
        let key = self
            .algo
            .key_generator()
            .generate_by_name_with("KEY", &KeyLength::new(32))?;
        key.as_any()
            .downcast_ref::<KeyOwned>()
            .and_then(|key| key.key().try_into().ok())
            .ok_or(TlsError::internal(
                "the KEY generator gave something else than 32 bytes",
            ))
    }
}

impl Default for TlsCrypto {
    fn default() -> Self {
        let algo: Arc<dyn Algo> = DefaultAlgoBuilder::default().build().into();
        let mut x509 = DefaultX509OperatorBuilder::default();
        x509.set_algo(algo.clone());
        Self {
            algo,
            x509: x509.build().into(),
        }
    }
}
