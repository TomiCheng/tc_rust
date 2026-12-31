use std::sync::Arc;

use tc_algo::Params;
use tc_x509::cert::X509Certificate;

/// 證明自己身分的憑證鏈與私鑰。
///
/// 憑證鏈由自己的憑證開始，往上依序是簽發者；根憑證可以省略。私鑰是 `tc_algo` 的金鑰型別，
/// 例如 PKCS#8 解出來的那一個。兩者是否相配在握手時才看得出來：對方會驗不過簽章。
#[derive(Clone)]
pub struct TlsCredentials {
    chain: Vec<X509Certificate>,
    private_key: Arc<dyn Params>,
}

impl TlsCredentials {
    /// 以憑證鏈與私鑰建立。常數時間。
    pub fn new(chain: Vec<X509Certificate>, private_key: Arc<dyn Params>) -> Self {
        Self { chain, private_key }
    }

    /// 憑證鏈。常數時間。
    pub fn chain(&self) -> &[X509Certificate] {
        &self.chain
    }

    pub(crate) fn private_key(&self) -> &dyn Params {
        &*self.private_key
    }
}
