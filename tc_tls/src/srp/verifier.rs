use std::fmt;
use std::sync::Arc;

use super::{SrpCredentials, SrpGroup};
use crate::crypto::{Secret, TlsHash, srp_verifier};
use crate::{TlsCrypto, TlsError};

// 和多數實作產生的一樣長
const SALT_LEN: usize = 16;

/// 伺服器替一個帳號存的資料，由密碼算出（RFC 5054）；對應 Bouncy Castle 的 `TlsSrpLoginParameters`。
///
/// 外洩的話，攻擊者可以離線猜密碼，也可以冒充伺服器，所以要當成密碼保管。計算只用一次 SHA-1，猜起來很快。
#[derive(Clone)]
pub struct SrpVerifier {
    identity: Vec<u8>,
    group: SrpGroup,
    salt: Vec<u8>,
    verifier: Arc<Secret>,
}

impl SrpVerifier {
    /// 由存起來的資料建立；`verifier` 是大端序的整數。常數時間。
    pub fn new(
        identity: impl Into<Vec<u8>>,
        group: SrpGroup,
        salt: impl Into<Vec<u8>>,
        verifier: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            identity: identity.into(),
            group,
            salt: salt.into(),
            verifier: Arc::new(Secret::new(verifier.into())),
        }
    }

    /// 設定密碼時用，salt 是新的亂數。對密碼的內容是常數時間，密碼的長度看得出來。
    pub fn from_password(
        crypto: &TlsCrypto,
        group: SrpGroup,
        credentials: &SrpCredentials,
    ) -> Result<Self, TlsError> {
        let salt = crypto.random()?[..SALT_LEN].to_vec();
        let identity = credentials.identity();
        let verifier = srp_verifier(crypto, group, &salt, identity, credentials.password())?;
        Ok(Self {
            identity: identity.to_vec(),
            group,
            salt,
            verifier: Arc::new(verifier),
        })
    }

    /// 帳號。常數時間。
    pub fn identity(&self) -> &[u8] {
        &self.identity
    }

    /// 群組。常數時間。
    pub fn group(&self) -> SrpGroup {
        self.group
    }

    /// 算出它時用的 salt，握手時以明文傳送。常數時間。
    pub fn salt(&self) -> &[u8] {
        &self.salt
    }

    /// 大端序的整數；要存起來的是它，不是密碼。常數時間。
    pub fn verifier(&self) -> &[u8] {
        &self.verifier
    }

    // 裝得進線上的長度，也不超過質數
    pub(crate) fn is_usable(&self) -> bool {
        (1..=255).contains(&self.salt.len())
            && (1..=self.group.bits() as usize / 8).contains(&self.verifier.len())
    }

    // 不存在的帳號也照樣回應，salt 每次相同，對方就看不出來（RFC 5054 第 2.5.1.3 節）。verifier 也由 seed
    // 算出，沒有人知道它對應的密碼；不做次方，時間才和真的帳號一樣
    pub(crate) fn decoy(
        crypto: &TlsCrypto,
        group: SrpGroup,
        seed: &[u8],
        identity: &[u8],
    ) -> Result<Self, TlsError> {
        let expand = |label: &[u8], len: usize| {
            let mut output = Secret::new(Vec::with_capacity(len + 32));
            for counter in 0_u8.. {
                if output.len() >= len {
                    break;
                }
                let input = [label, &[counter], identity].concat();
                output.extend_from_slice(&TlsHash::Sha256.hmac(crypto, seed, &input)?);
            }
            output.truncate(len);
            Ok::<_, TlsError>(output)
        };
        Ok(Self {
            identity: identity.to_vec(),
            group,
            salt: expand(b"salt", SALT_LEN)?.to_vec(),
            verifier: Arc::new(expand(b"verifier", group.bits() as usize / 8)?),
        })
    }
}

impl fmt::Debug for SrpVerifier {
    // 不印出 verifier
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SrpVerifier")
            .field("identity", &self.identity)
            .field("group", &self.group)
            .finish_non_exhaustive()
    }
}

/// 伺服器依帳號找 [`SrpVerifier`] 的地方，對應 Bouncy Castle 的 `TlsSrpIdentityManager`。
///
/// 固定的幾個帳號可以直接用 `Vec<SrpVerifier>`；放在資料庫裡的就自己實作。
pub trait SrpVerifierStore: Send + Sync {
    /// 用戶端給的帳號對應的資料。變動時間，只能用於公開值：帳號以明文傳送。
    fn find(&self, identity: &[u8]) -> Option<SrpVerifier>;
}

impl SrpVerifierStore for Vec<SrpVerifier> {
    fn find(&self, identity: &[u8]) -> Option<SrpVerifier> {
        let mut verifiers = self.iter();
        verifiers
            .find(|verifier| verifier.identity() == identity)
            .cloned()
    }
}
