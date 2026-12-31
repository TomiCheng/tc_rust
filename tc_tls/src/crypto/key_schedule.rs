use tc_algo::params::kdf::HkdfParamsOwned;

use super::{CipherSuiteInfo, RecordCipher, Secret, TlsCrypto, TlsHash};
use crate::TlsError;
use crate::codec::put_vec8;

// RFC 8446 第 7.1 節的 HKDF-Expand-Label
pub(super) fn expand_label(
    crypto: &TlsCrypto,
    hash: TlsHash,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    len: usize,
) -> Result<Secret, TlsError> {
    let mut info = u16::try_from(len)
        .map_err(|_| TlsError::internal("HKDF output is too long"))?
        .to_be_bytes()
        .to_vec();
    put_vec8(&mut info, &[b"tls13 ", label].concat())?;
    put_vec8(&mut info, context)?;

    let mut kdf = crypto.algo().kdf().get_by_name(hash.hkdf_name())?;
    kdf.init(&HkdfParamsOwned::expand_only(secret.to_vec(), info))?;
    let mut output = Secret::new(vec![0; len]);
    kdf.generate_bytes(&mut output)?;
    Ok(output)
}

// RFC 8446 第 7.1 節的 Derive-Secret，訊息以算好的 transcript hash 給定
pub(crate) fn derive_secret(
    crypto: &TlsCrypto,
    hash: TlsHash,
    secret: &[u8],
    label: &[u8],
    transcript_hash: &[u8],
) -> Result<Secret, TlsError> {
    expand_label(crypto, hash, secret, label, transcript_hash, hash.size())
}

// RFC 8446 第 7.1 節的金鑰排程；沒有 PSK 時由全零的輸入開始
pub(crate) struct KeySchedule {
    crypto: TlsCrypto,
    hash: TlsHash,
    secret: Secret,
}

impl KeySchedule {
    pub(crate) fn early(
        crypto: &TlsCrypto,
        hash: TlsHash,
        psk: Option<&[u8]>,
    ) -> Result<Self, TlsError> {
        let zeros = vec![0; hash.size()];
        Ok(Self {
            crypto: crypto.clone(),
            hash,
            secret: hash.hmac(crypto, &zeros, psk.unwrap_or(&zeros))?,
        })
    }

    // 往下一階段：以 Derive-Secret(., "derived", "") 為 salt，萃取新的輸入
    fn advance(self, input: &[u8]) -> Result<Self, TlsError> {
        let empty = self.hash.digest(&self.crypto, b"")?;
        let salt = self.derive(b"derived", &empty)?;
        let secret = self.hash.hmac(&self.crypto, &salt, input)?;
        Ok(Self { secret, ..self })
    }

    pub(crate) fn into_handshake(self, shared_secret: &[u8]) -> Result<Self, TlsError> {
        self.advance(shared_secret)
    }

    pub(crate) fn into_master(self) -> Result<Self, TlsError> {
        let zeros = vec![0; self.hash.size()];
        self.advance(&zeros)
    }

    pub(crate) fn derive(&self, label: &[u8], transcript_hash: &[u8]) -> Result<Secret, TlsError> {
        derive_secret(
            &self.crypto,
            self.hash,
            &self.secret,
            label,
            transcript_hash,
        )
    }
}

// RFC 8446 第 7.3 節：由 traffic secret 得到一個方向的金鑰與 IV
pub(crate) fn traffic_cipher(
    crypto: &TlsCrypto,
    suite: &'static CipherSuiteInfo,
    secret: &[u8],
) -> Result<RecordCipher, TlsError> {
    let key = expand_label(crypto, suite.hash, secret, b"key", b"", suite.key_len)?;
    let iv = expand_label(crypto, suite.hash, secret, b"iv", b"", 12)?;
    Ok(RecordCipher::tls13(crypto, suite, key, iv))
}

// RFC 8446 第 7.2 節：KeyUpdate 之後的下一個 traffic secret
pub(crate) fn next_traffic_secret(
    crypto: &TlsCrypto,
    hash: TlsHash,
    secret: &[u8],
) -> Result<Secret, TlsError> {
    expand_label(crypto, hash, secret, b"traffic upd", b"", hash.size())
}

// RFC 8446 第 4.4.4 節
pub(crate) fn finished_verify_data(
    crypto: &TlsCrypto,
    hash: TlsHash,
    traffic_secret: &[u8],
    transcript_hash: &[u8],
) -> Result<Secret, TlsError> {
    let key = expand_label(crypto, hash, traffic_secret, b"finished", b"", hash.size())?;
    hash.hmac(crypto, &key, transcript_hash)
}

// RFC 8446 第 4.2.11.2 節：證明持有 PSK 的 MAC，涵蓋截到 binder 之前的 ClientHello
pub(crate) fn psk_binder(
    crypto: &TlsCrypto,
    hash: TlsHash,
    psk: &[u8],
    external: bool,
    transcript_hash: &[u8],
) -> Result<Secret, TlsError> {
    let label: &[u8] = if external {
        b"ext binder"
    } else {
        b"res binder"
    };
    let empty = hash.digest(crypto, b"")?;
    let key = KeySchedule::early(crypto, hash, Some(psk))?.derive(label, &empty)?;
    finished_verify_data(crypto, hash, &key, transcript_hash)
}

// RFC 8446 第 4.6.1 節：每張 ticket 以自己的 nonce 得到不同的 PSK
pub(crate) fn resumption_psk(
    crypto: &TlsCrypto,
    hash: TlsHash,
    resumption_master_secret: &[u8],
    nonce: &[u8],
) -> Result<Secret, TlsError> {
    expand_label(
        crypto,
        hash,
        resumption_master_secret,
        b"resumption",
        nonce,
        hash.size(),
    )
}
