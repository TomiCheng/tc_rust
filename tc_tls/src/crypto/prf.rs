#[cfg(feature = "legacy")]
use super::tls_hash::hmac;
use super::{CipherSuiteInfo, RecordCipher, Secret, TlsCrypto, TlsHash};
use crate::codec::put_vec16;
use crate::{ProtocolVersion, TlsError};

const MASTER_SECRET_LEN: usize = 48;
const VERIFY_DATA_LEN: usize = 12;

// RFC 5246 第 5 節的 PRF：P_hash(secret, label + seed)
pub(super) fn prf(
    crypto: &TlsCrypto,
    hash: TlsHash,
    secret: &[u8],
    label: &[u8],
    seed: &[u8],
    len: usize,
) -> Result<Secret, TlsError> {
    let seed = [label, seed].concat();
    #[cfg(feature = "legacy")]
    if hash == TlsHash::Md5Sha1 {
        // RFC 2246 第 5 節：前後兩半各用一種 hash，長度是奇數時中間那個位元組共用
        let half = secret.len().div_ceil(2);
        let md5 = |key: &[u8], input: &[u8]| hmac(crypto, "HMAC-MD5", key, input);
        let sha1 = |key: &[u8], input: &[u8]| hmac(crypto, "HMAC-SHA1", key, input);
        let mut output = p_hash(md5, &secret[..half], &seed, len)?;
        let mask = p_hash(sha1, &secret[secret.len() - half..], &seed, len)?;
        for (byte, mask) in output.iter_mut().zip(mask.iter()) {
            *byte ^= mask;
        }
        return Ok(output);
    }
    p_hash(
        |key, input| hash.hmac(crypto, key, input),
        secret,
        &seed,
        len,
    )
}

fn p_hash(
    hmac: impl Fn(&[u8], &[u8]) -> Result<Secret, TlsError>,
    secret: &[u8],
    seed: &[u8],
    len: usize,
) -> Result<Secret, TlsError> {
    let mut a = hmac(secret, seed)?;
    // 先配足容量，之後不會搬移而留下未清除的複本
    let mut output = Secret::new(Vec::with_capacity(len + a.len()));
    while output.len() < len {
        let input = Secret::new([a.as_slice(), seed].concat());
        output.extend_from_slice(&hmac(secret, &input)?);
        a = hmac(secret, &a)?;
    }
    output.truncate(len);
    Ok(output)
}

// 有 session hash 時照 RFC 7627 的 extended master secret，否則照 RFC 5246 第 8.1 節
pub(crate) fn master_secret(
    crypto: &TlsCrypto,
    hash: TlsHash,
    pre_master_secret: &[u8],
    session_hash: Option<&[u8]>,
    client_random: &[u8; 32],
    server_random: &[u8; 32],
) -> Result<Secret, TlsError> {
    let randoms;
    let (label, seed): (&[u8], &[u8]) = match session_hash {
        Some(session_hash) => (b"extended master secret", session_hash),
        None => {
            randoms = [*client_random, *server_random].concat();
            (b"master secret", &randoms)
        }
    };
    prf(
        crypto,
        hash,
        pre_master_secret,
        label,
        seed,
        MASTER_SECRET_LEN,
    )
}

// RFC 4279 第 2 節：另一個秘密與 PSK 各帶 16 位元長度串接
pub(crate) fn psk_pre_master_secret(shared_secret: &[u8], psk: &[u8]) -> Result<Secret, TlsError> {
    let mut output = Secret::new(Vec::with_capacity(4 + shared_secret.len() + psk.len()));
    put_vec16(&mut output, shared_secret)?;
    put_vec16(&mut output, psk)?;
    Ok(output)
}

pub(crate) fn finished_verify_data_12(
    crypto: &TlsCrypto,
    hash: TlsHash,
    master_secret: &[u8],
    from_client: bool,
    transcript_hash: &[u8],
) -> Result<Secret, TlsError> {
    let label: &[u8] = if from_client {
        b"client finished"
    } else {
        b"server finished"
    };
    prf(
        crypto,
        hash,
        master_secret,
        label,
        transcript_hash,
        VERIFY_DATA_LEN,
    )
}

// RFC 5246 第 6.3 節的 key block，切成兩個方向的記錄加密
pub(crate) struct KeyBlock {
    pub(crate) client_write: RecordCipher,
    pub(crate) server_write: RecordCipher,
}

impl KeyBlock {
    pub(crate) fn derive(
        crypto: &TlsCrypto,
        protection: Protection,
        master_secret: &[u8],
        client_random: &[u8; 32],
        server_random: &[u8; 32],
    ) -> Result<Self, TlsError> {
        // 依序是兩邊的 MAC 金鑰、加密金鑰與 IV；AEAD 沒有 MAC 金鑰
        let suite = protection.suite;
        let lengths = [protection.mac_key_len(), suite.key_len, protection.iv_len()];
        let block = prf(
            crypto,
            protection.hash(),
            master_secret,
            b"key expansion",
            &[*server_random, *client_random].concat(),
            2 * lengths.iter().sum::<usize>(),
        )?;
        let cipher = |index: usize| {
            let mut start = 0;
            let [mac_key, key, iv] = lengths.map(|len| {
                let part = &block[start + index * len..][..len];
                start += 2 * len;
                Secret::new(part.to_vec())
            });
            RecordCipher::tls12(crypto, protection, mac_key, key, iv)
        };
        Ok(Self {
            client_write: cipher(0),
            server_write: cipher(1),
        })
    }
}

// TLS 1.2 以下的記錄怎麼保護，由握手協商
#[derive(Clone, Copy)]
pub(crate) struct Protection {
    pub(crate) version: ProtocolVersion,
    pub(crate) suite: &'static CipherSuiteInfo,
    // CBC 先加密再算 MAC（RFC 7366）
    #[cfg(feature = "legacy")]
    encrypt_then_mac: bool,
}

impl Protection {
    pub(crate) fn new(
        version: ProtocolVersion,
        suite: &'static CipherSuiteInfo,
        encrypt_then_mac: bool,
    ) -> Self {
        #[cfg(not(feature = "legacy"))]
        debug_assert!(!encrypt_then_mac);
        Self {
            version,
            suite,
            #[cfg(feature = "legacy")]
            encrypt_then_mac,
        }
    }

    #[cfg(feature = "legacy")]
    pub(super) fn encrypt_then_mac(&self) -> bool {
        self.encrypt_then_mac
    }

    // transcript 與 PRF 的 hash
    pub(crate) fn hash(&self) -> TlsHash {
        self.suite.hash_for(self.version)
    }

    fn mac_key_len(&self) -> usize {
        #[cfg(feature = "legacy")]
        if let Some(mac) = self.suite.cbc {
            return mac.size();
        }
        0
    }

    fn iv_len(&self) -> usize {
        // TLS 1.1 起 CBC 的 IV 放在記錄裡，不由這裡來
        #[cfg(feature = "legacy")]
        if self.suite.cbc.is_some() {
            return match self.version {
                ProtocolVersion::TLS_1_0 => self.suite.cbc_block_len(),
                _ => 0,
            };
        }
        self.suite.fixed_iv_len_12()
    }
}
