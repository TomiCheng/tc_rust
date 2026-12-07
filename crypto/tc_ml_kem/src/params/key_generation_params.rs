use crate::MlKemParameters;

/// BC 的 `MLKemKeyGenerationParameters`，不含亂數來源：亂數來源在產生器建構時給。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MlKemKeyGenerationParams {
    params: MlKemParameters,
}

impl MlKemKeyGenerationParams {
    /// 參數組。常數時間。
    pub fn new(params: MlKemParameters) -> Self {
        Self { params }
    }

    /// 參數組。常數時間。
    pub fn params(&self) -> MlKemParameters {
        self.params
    }
}
