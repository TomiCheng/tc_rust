use super::key_schedule::{derive_secret, expand_label};
use super::prf::prf;
use super::{Secret, TlsCrypto, TlsHash};
use crate::TlsError;
use crate::codec::put_vec16;

// 握手結束後留下來匯出金鑰材料的秘密
pub(crate) enum Exporter {
    // RFC 8446 第 7.5 節
    Tls13(Secret),
    // RFC 5705
    Tls12 {
        master_secret: Secret,
        client_random: [u8; 32],
        server_random: [u8; 32],
        extended_master_secret: bool,
    },
}

impl Exporter {
    // 匯出的值是否專屬於這條連線
    pub(crate) fn is_unique(&self) -> bool {
        match self {
            Self::Tls13(_) => true,
            Self::Tls12 {
                extended_master_secret,
                ..
            } => *extended_master_secret,
        }
    }

    pub(crate) fn export(
        &self,
        crypto: &TlsCrypto,
        hash: TlsHash,
        label: &str,
        context: Option<&[u8]>,
        len: usize,
    ) -> Result<Secret, TlsError> {
        match self {
            Self::Tls13(secret) => {
                let empty = hash.digest(crypto, b"")?;
                let secret = derive_secret(crypto, hash, secret, label.as_bytes(), &empty)?;
                let context = hash.digest(crypto, context.unwrap_or_default())?;
                expand_label(crypto, hash, &secret, b"exporter", &context, len)
            }
            Self::Tls12 {
                master_secret,
                client_random,
                server_random,
                ..
            } => {
                // 沒有 RFC 7627，兩條連線可以有同樣的 master secret，匯出的值就不專屬於這條連線；
                // Bouncy Castle 同樣拒絕
                if !self.is_unique() {
                    return Err(TlsError::internal(
                        "cannot export keying material without extended_master_secret",
                    ));
                }
                let mut seed = [*client_random, *server_random].concat();
                if let Some(context) = context {
                    put_vec16(&mut seed, context)?;
                }
                prf(crypto, hash, master_secret, label.as_bytes(), &seed, len)
            }
        }
    }
}
