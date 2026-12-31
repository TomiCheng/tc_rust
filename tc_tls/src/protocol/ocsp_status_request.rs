/// status_request 擴充裡對 OCSP 回應的要求（RFC 6066 第 8 節）。
///
/// 兩者都是空的，表示由伺服器決定用哪個 responder 的回應。內容不檢查。
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct OcspStatusRequest {
    /// 用戶端信任的 responder，每一個都是 DER 編碼的 `ResponderID`。
    pub responder_ids: Vec<Vec<u8>>,
    /// DER 編碼的 OCSP 請求擴充。
    pub request_extensions: Vec<u8>,
}

impl OcspStatusRequest {
    pub(super) fn encoded_len(&self) -> usize {
        let responder_ids = self.responder_ids.iter().map(|id| 2 + id.len());
        5 + responder_ids.sum::<usize>() + self.request_extensions.len()
    }
}
