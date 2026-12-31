use super::{CipherSuiteInfo, RecordCipher, Secret, TlsCrypto, TlsHash};
use crate::TlsError;
use crate::codec::put_vec16;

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
    let mut a = hash.hmac(crypto, secret, &seed)?;
    // 先配足容量，之後不會搬移而留下未清除的複本
    let mut output = Secret::new(Vec::with_capacity(len + hash.size()));
    while output.len() < len {
        let input = Secret::new([a.as_slice(), &seed].concat());
        output.extend_from_slice(&hash.hmac(crypto, secret, &input)?);
        a = hash.hmac(crypto, secret, &a)?;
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

// RFC 5489 第 2 節：ECDHE 的秘密與 PSK 各帶 16 位元長度串接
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

// RFC 5246 第 6.3 節的 key block，切成兩個方向的記錄加密；AEAD 沒有 MAC 金鑰
pub(crate) struct KeyBlock {
    pub(crate) client_write: RecordCipher,
    pub(crate) server_write: RecordCipher,
}

impl KeyBlock {
    pub(crate) fn derive(
        crypto: &TlsCrypto,
        suite: &'static CipherSuiteInfo,
        master_secret: &[u8],
        client_random: &[u8; 32],
        server_random: &[u8; 32],
    ) -> Result<Self, TlsError> {
        let iv_len = suite.fixed_iv_len_12();
        let block = prf(
            crypto,
            suite.hash,
            master_secret,
            b"key expansion",
            &[*server_random, *client_random].concat(),
            2 * (suite.key_len + iv_len),
        )?;
        let (keys, ivs) = block.split_at(2 * suite.key_len);
        let (client_key, server_key) = keys.split_at(suite.key_len);
        let (client_iv, server_iv) = ivs.split_at(iv_len);
        let cipher = |key: &[u8], iv: &[u8]| {
            RecordCipher::tls12(
                crypto,
                suite,
                Secret::new(key.to_vec()),
                Secret::new(iv.to_vec()),
            )
        };
        Ok(Self {
            client_write: cipher(client_key, client_iv),
            server_write: cipher(server_key, server_iv),
        })
    }
}
