use crate::SlhDsaParameters;

/// BC 的 `SlhDsaKeyGenerationParameters`，不含亂數來源：亂數來源在產生器建構時給。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlhDsaKeyGenerationParams {
    params: SlhDsaParameters,
}

impl SlhDsaKeyGenerationParams {
    /// 參數組。常數時間。
    pub fn new(params: SlhDsaParameters) -> Self {
        Self { params }
    }

    /// 參數組。常數時間。
    pub fn params(&self) -> SlhDsaParameters {
        self.params
    }
}
