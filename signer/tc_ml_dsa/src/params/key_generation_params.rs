use crate::MlDsaParameters;

/// BC 的 `MLDsaKeyGenerationParameters`，不含亂數來源：亂數來源在產生器建構時給。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MlDsaKeyGenerationParams {
    params: MlDsaParameters,
}

impl MlDsaKeyGenerationParams {
    /// 參數組。常數時間。
    pub fn new(params: MlDsaParameters) -> Self {
        Self { params }
    }

    /// 參數組。常數時間。
    pub fn params(&self) -> MlDsaParameters {
        self.params
    }
}
