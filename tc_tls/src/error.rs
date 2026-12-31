use core::error::Error;
use core::fmt;
use std::io;

use tc_algo::AlgoError;
use tc_x509::X509Error;

use crate::protocol::AlertDescription;

type Source = Box<dyn Error + Send + Sync>;

/// 握手或連線失敗的原因。
#[derive(Debug)]
#[non_exhaustive]
pub enum TlsError {
    /// 本端發現的錯誤；`description` 是送給對方的警示。
    FatalAlert {
        /// 送給對方的警示。
        description: AlertDescription,
        /// 給人看的說明，不會送給對方。
        message: &'static str,
        /// 底層的錯誤。
        source: Option<Source>,
    },
    /// 對方送來的致命警示。
    FatalAlertReceived(AlertDescription),
    /// 底層傳輸的錯誤。
    Io(io::Error),
}

impl TlsError {
    /// 以警示與說明建立錯誤，讓外部的憑證驗證器也能指定要送出的警示。常數時間。
    pub const fn fatal(description: AlertDescription, message: &'static str) -> Self {
        Self::FatalAlert {
            description,
            message,
            source: None,
        }
    }

    /// 同 [`fatal`](Self::fatal)，並帶上底層的錯誤。常數時間。
    pub fn fatal_with_source(
        description: AlertDescription,
        message: &'static str,
        source: impl Into<Source>,
    ) -> Self {
        Self::FatalAlert {
            description,
            message,
            source: Some(source.into()),
        }
    }

    pub(crate) const fn internal(message: &'static str) -> Self {
        Self::fatal(AlertDescription::INTERNAL_ERROR, message)
    }

    pub(crate) const fn decode(message: &'static str) -> Self {
        Self::fatal(AlertDescription::DECODE_ERROR, message)
    }

    pub(crate) const fn illegal(message: &'static str) -> Self {
        Self::fatal(AlertDescription::ILLEGAL_PARAMETER, message)
    }

    pub(crate) const fn unexpected(message: &'static str) -> Self {
        Self::fatal(AlertDescription::UNEXPECTED_MESSAGE, message)
    }

    pub(crate) const fn failure(message: &'static str) -> Self {
        Self::fatal(AlertDescription::HANDSHAKE_FAILURE, message)
    }
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FatalAlert {
                description,
                message,
                ..
            } => write!(f, "{message} ({description})"),
            Self::FatalAlertReceived(description) => {
                write!(f, "the peer sent a fatal alert: {description}")
            }
            Self::Io(_) => f.write_str("transport failure"),
        }
    }
}

impl Error for TlsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::FatalAlert { source, .. } => source.as_deref().map(|source| source as _),
            Self::FatalAlertReceived(_) => None,
            Self::Io(error) => Some(error),
        }
    }
}

impl From<io::Error> for TlsError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

// 演算法在金鑰與長度都由本 crate 備妥時才會失敗，因此視為內部錯誤；
// 對方的輸入造成的失敗由呼叫處改用對應的警示
impl From<AlgoError> for TlsError {
    fn from(error: AlgoError) -> Self {
        Self::fatal_with_source(AlertDescription::INTERNAL_ERROR, "algorithm failure", error)
    }
}

impl From<X509Error> for TlsError {
    fn from(error: X509Error) -> Self {
        Self::fatal_with_source(AlertDescription::INTERNAL_ERROR, "X.509 failure", error)
    }
}

impl From<TlsError> for io::Error {
    fn from(error: TlsError) -> Self {
        match error {
            TlsError::Io(error) => error,
            TlsError::FatalAlertReceived(_) => Self::new(io::ErrorKind::ConnectionAborted, error),
            TlsError::FatalAlert { .. } => Self::new(io::ErrorKind::InvalidData, error),
        }
    }
}
