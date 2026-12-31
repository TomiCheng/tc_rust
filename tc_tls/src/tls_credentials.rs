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
    ocsp_response: Option<Vec<u8>>,
}

impl TlsCredentials {
    /// 以憑證鏈與私鑰建立。常數時間。
    pub fn new(chain: Vec<X509Certificate>, private_key: Arc<dyn Params>) -> Self {
        Self {
            chain,
            private_key,
            ocsp_response: None,
        }
    }

    /// 附上 CA 對自己憑證的 OCSP 回應，DER 編碼；伺服器在用戶端要求時送出（OCSP stapling）。
    ///
    /// 內容不檢查，原樣送出。回應幾天就會過期，過期的會讓用戶端拒絕連線，所以要定期向 responder
    /// 取得新的，再以新的身分重建伺服器的參數。用戶端的身分不用它。常數時間。
    pub fn with_ocsp_response(mut self, ocsp_response: Vec<u8>) -> Self {
        self.ocsp_response = Some(ocsp_response);
        self
    }

    /// 憑證鏈。常數時間。
    pub fn chain(&self) -> &[X509Certificate] {
        &self.chain
    }

    /// 要附上的 OCSP 回應。常數時間。
    pub fn ocsp_response(&self) -> Option<&[u8]> {
        self.ocsp_response.as_deref()
    }

    pub(crate) fn private_key(&self) -> &dyn Params {
        &*self.private_key
    }
}
