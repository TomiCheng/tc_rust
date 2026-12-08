use core::fmt;

/// `GenericSigner` 的錯誤：`E` 是非對稱區塊加密的錯誤。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GenericSignerError<E> {
    /// 在 `init` 之前就使用。
    NotInitialized,
    /// 以公鑰初始化，卻要求簽章。
    NotForSigning,
    /// 以私鑰初始化，卻要求驗證。
    NotForVerifying,
    /// 簽章的輸出空間不足。
    OutputTooShort,
    /// 非對稱區塊加密失敗，例如雜湊放不進區塊。
    Cipher(E),
}

impl<E: fmt::Display> fmt::Display for GenericSignerError<E> {
    /// 寫出錯誤訊息，盡量沿用 BC 的措辭。常數時間；輸出時間取決於 formatter。
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotInitialized => f.write_str("the signer is not initialized"),
            Self::NotForSigning => f.write_str("signing requires a private key"),
            Self::NotForVerifying => f.write_str("verification requires a public key"),
            Self::OutputTooShort => f.write_str("the signature output buffer is too short"),
            Self::Cipher(error) => error.fmt(f),
        }
    }
}

impl<E: core::error::Error> core::error::Error for GenericSignerError<E> {}
