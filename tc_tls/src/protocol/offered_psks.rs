use super::PskIdentity;

/// 用戶端 pre_shared_key 擴充的內容（RFC 8446 第 4.2.11 節）。
///
/// 兩份清單依序對應；數量是否相同由握手檢查。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OfferedPsks {
    /// 提出的金鑰，依偏好排序。
    pub identities: Vec<PskIdentity>,
    /// 證明持有各把金鑰的 MAC，32 到 255 位元組。
    pub binders: Vec<Vec<u8>>,
}

impl OfferedPsks {
    // binder 清單的編碼長度；計算 binder 時，ClientHello 只算到這之前
    pub(crate) fn binders_len(&self) -> usize {
        2 + self
            .binders
            .iter()
            .map(|binder| 1 + binder.len())
            .sum::<usize>()
    }

    pub(super) fn encoded_len(&self) -> usize {
        let identities = self.identities.iter().map(|entry| 6 + entry.identity.len());
        2 + identities.sum::<usize>() + self.binders_len()
    }
}
