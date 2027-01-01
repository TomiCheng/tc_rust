use super::TlsHash;
use crate::{CipherSuite, ProtocolVersion};

#[cfg(feature = "legacy")]
mod legacy;

// 金鑰怎麼交換
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum KeyExchange {
    // TLS 1.3 的 suite 不指定
    Tls13,
    Ecdhe,
    #[cfg(feature = "legacy")]
    Dhe,
    // 以伺服器憑證裡的金鑰做 ECDH
    #[cfg(feature = "legacy")]
    Ecdh,
    // 用戶端選的秘密以伺服器憑證的 RSA 公鑰加密
    #[cfg(feature = "legacy")]
    Rsa,
    // 只有預先共享金鑰
    #[cfg(feature = "legacy")]
    Psk,
    #[cfg(feature = "legacy")]
    Srp,
}

// TLS 1.2 的 suite 限定伺服器怎麼證明身分；TLS 1.3 不限
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SuiteAuthentication {
    Any,
    // RFC 8422 起也包含 EdDSA
    Ecdsa,
    Rsa,
    // 預先共享金鑰（RFC 4279、5489 與 8442）；只有 RSA_PSK 還有憑證
    Psk,
    #[cfg(feature = "legacy")]
    Dss,
    // 沒有憑證：匿名的 suite，與只靠密碼的 SRP
    #[cfg(feature = "legacy")]
    Anonymous,
}

// CBC 的 suite 用的 HMAC
#[cfg(feature = "legacy")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CbcMac {
    Sha1,
    Sha256,
    Sha384,
}

// 記錄怎麼加密，與 TLS 1.2 起的 PRF 用的 hash
#[derive(Clone, Copy, Debug)]
struct Bulk {
    cipher: &'static str,
    key_len: usize,
    tag_len: usize,
    hash: TlsHash,
    #[cfg(feature = "legacy")]
    cbc: Option<CbcMac>,
}

impl Bulk {
    const fn aead(cipher: &'static str, key_len: usize, tag_len: usize, hash: TlsHash) -> Self {
        Self {
            cipher,
            key_len,
            tag_len,
            hash,
            #[cfg(feature = "legacy")]
            cbc: None,
        }
    }

    #[cfg(feature = "legacy")]
    const fn cbc(cipher: &'static str, key_len: usize, hash: TlsHash, mac: CbcMac) -> Self {
        Self {
            cipher,
            key_len,
            tag_len: 0,
            hash,
            cbc: Some(mac),
        }
    }
}

#[derive(Debug)]
pub(crate) struct CipherSuiteInfo {
    pub(crate) suite: CipherSuite,
    pub(crate) key_exchange: KeyExchange,
    pub(crate) authentication: SuiteAuthentication,
    pub(crate) hash: TlsHash,
    // tc_algo 裡的名稱
    pub(crate) cipher: &'static str,
    pub(crate) key_len: usize,
    // CBC 的 suite 沒有標籤，是 0
    pub(crate) tag_len: usize,
    #[cfg(feature = "legacy")]
    pub(crate) cbc: Option<CbcMac>,
}

impl CipherSuiteInfo {
    const fn new(
        suite: CipherSuite,
        key_exchange: KeyExchange,
        authentication: SuiteAuthentication,
        bulk: Bulk,
    ) -> Self {
        Self {
            suite,
            key_exchange,
            authentication,
            hash: bulk.hash,
            cipher: bulk.cipher,
            key_len: bulk.key_len,
            tag_len: bulk.tag_len,
            #[cfg(feature = "legacy")]
            cbc: bulk.cbc,
        }
    }

    pub(crate) fn is_tls13(&self) -> bool {
        self.key_exchange == KeyExchange::Tls13
    }

    // 能不能用在這個版本
    pub(crate) fn fits(&self, version: ProtocolVersion) -> bool {
        self.is_tls13() == (version == ProtocolVersion::TLS_1_3)
            && (!version.is_below_tls12() || self.fits_below_tls12())
    }

    // AEAD 與大部分 SHA-2 的 suite 從 TLS 1.2 才有；RFC 5487 的 PSK 例外
    #[cfg(feature = "legacy")]
    fn fits_below_tls12(&self) -> bool {
        match self.cbc {
            None => false,
            Some(CbcMac::Sha1) => true,
            Some(_) => {
                self.authentication == SuiteAuthentication::Psk && !self.cipher.starts_with("ARIA")
            }
        }
    }

    #[cfg(not(feature = "legacy"))]
    fn fits_below_tls12(&self) -> bool {
        false
    }

    // transcript 與 PRF 的 hash：TLS 1.2 起由 suite 決定，之前固定是 MD5 與 SHA-1 並用
    pub(crate) fn hash_for(&self, version: ProtocolVersion) -> TlsHash {
        #[cfg(feature = "legacy")]
        if version.is_below_tls12() {
            return TlsHash::Md5Sha1;
        }
        let _ = version;
        self.hash
    }

    // 伺服器要有憑證
    pub(crate) fn needs_certificate(&self) -> bool {
        #[cfg(feature = "legacy")]
        if self.key_exchange == KeyExchange::Rsa {
            return true;
        }
        #[cfg(feature = "legacy")]
        if self.authentication == SuiteAuthentication::Anonymous {
            return false;
        }
        self.authentication != SuiteAuthentication::Psk
    }

    // 伺服器以簽過的 ServerKeyExchange 證明自己持有憑證的私鑰；其餘有憑證的靠解密或 ECDH 證明
    pub(crate) fn is_signed(&self) -> bool {
        #[cfg(feature = "legacy")]
        if matches!(self.key_exchange, KeyExchange::Rsa | KeyExchange::Ecdh) {
            return false;
        }
        self.needs_certificate()
    }

    pub(crate) fn uses_psk(&self) -> bool {
        self.authentication == SuiteAuthentication::Psk
    }

    // 任何人都能冒充伺服器；SRP 的有密碼，不算
    #[cfg(feature = "legacy")]
    pub(crate) fn is_anonymous(&self) -> bool {
        self.authentication == SuiteAuthentication::Anonymous && !self.uses_srp()
    }

    #[cfg(feature = "legacy")]
    pub(crate) fn uses_srp(&self) -> bool {
        self.key_exchange == KeyExchange::Srp
    }

    // 匿名的沒有身分可以沿用，SRP 的恢復時帳號可能已經撤掉，都不恢復
    pub(crate) fn is_resumable(&self) -> bool {
        #[cfg(feature = "legacy")]
        return !self.is_anonymous() && !self.uses_srp();
        #[cfg(not(feature = "legacy"))]
        true
    }

    // 伺服器可不可以要求用戶端的憑證；以 PSK 或密碼驗證的就不再看憑證
    pub(crate) fn can_request_certificate(&self) -> bool {
        self.needs_certificate() && !self.uses_psk() && self.is_resumable()
    }

    // 用得到 supported_groups 裡的橢圓曲線
    pub(crate) fn uses_curves(&self) -> bool {
        self.is_tls13()
            || matches!(
                self.authentication,
                SuiteAuthentication::Ecdsa | SuiteAuthentication::Any
            )
            || self.uses_static_ecdh()
            || self.key_exchange == KeyExchange::Ecdhe
    }

    pub(crate) fn uses_static_ecdh(&self) -> bool {
        #[cfg(feature = "legacy")]
        return self.key_exchange == KeyExchange::Ecdh;
        #[cfg(not(feature = "legacy"))]
        false
    }

    pub(crate) fn uses_cbc(&self) -> bool {
        #[cfg(feature = "legacy")]
        return self.cbc.is_some();
        #[cfg(not(feature = "legacy"))]
        false
    }

    #[cfg(feature = "legacy")]
    pub(crate) fn cbc_block_len(&self) -> usize {
        if self.cipher.starts_with("DESEDE") {
            8
        } else {
            16
        }
    }

    // TLS 1.2 由 key block 取得的固定 IV：GCM 與 CCM 是 4 位元組的 salt，其餘 8 位元組放在記錄裡
    // （RFC 5288）；ChaCha20-Poly1305 整個 12 位元組都是固定的（RFC 7905）
    pub(crate) fn fixed_iv_len_12(&self) -> usize {
        if self.cipher == CHACHA { 12 } else { 4 }
    }
}

macro_rules! suites {
    ($visibility:vis static $name:ident; $(
        $key_exchange:ident, $authentication:ident { $($suite:ident: $bulk:ident,)* }
    )*) => {
        $visibility static $name: &[CipherSuiteInfo] = &[$($(
            CipherSuiteInfo::new($crate::CipherSuite::$suite, $key_exchange, $authentication, $bulk),
        )*)*];
    };
}
#[cfg(feature = "legacy")]
use suites;

pub(crate) fn find_suite(suite: CipherSuite) -> Option<&'static CipherSuiteInfo> {
    let suites = SUITES.iter();
    #[cfg(feature = "legacy")]
    let suites = suites.chain(legacy::SUITES);
    suites.into_iter().find(|info| info.suite == suite)
}

use KeyExchange::{Ecdhe, Tls13};
use SuiteAuthentication::{Any, Ecdsa, Psk, Rsa};
use TlsHash::{Sha256, Sha384, Sm3};

const CHACHA: &str = "CHACHA20-POLY1305";
const GCM: &str = "AES/GCM/NOPADDING";
const CCM: &str = "AES/CCM/NOPADDING";

const AES_128_GCM: Bulk = Bulk::aead(GCM, 16, 16, Sha256);
const AES_256_GCM: Bulk = Bulk::aead(GCM, 32, 16, Sha384);
const CHACHA20_POLY1305: Bulk = Bulk::aead(CHACHA, 32, 16, Sha256);
const AES_128_CCM: Bulk = Bulk::aead(CCM, 16, 16, Sha256);
const AES_256_CCM: Bulk = Bulk::aead(CCM, 32, 16, Sha256);
const AES_128_CCM_8: Bulk = Bulk::aead(CCM, 16, 8, Sha256);
const AES_256_CCM_8: Bulk = Bulk::aead(CCM, 32, 8, Sha256);
const SM4_GCM: Bulk = Bulk::aead("SM4/GCM/NOPADDING", 16, 16, Sm3);
const SM4_CCM: Bulk = Bulk::aead("SM4/CCM/NOPADDING", 16, 16, Sm3);

// 只收 AEAD 加上前向保密的 suite
suites! { static SUITES;
    Tls13, Any {
        TLS_AES_128_GCM_SHA256: AES_128_GCM,
        TLS_AES_256_GCM_SHA384: AES_256_GCM,
        TLS_CHACHA20_POLY1305_SHA256: CHACHA20_POLY1305,
        TLS_AES_128_CCM_SHA256: AES_128_CCM,
        TLS_AES_128_CCM_8_SHA256: AES_128_CCM_8,
        TLS_SM4_GCM_SM3: SM4_GCM,
        TLS_SM4_CCM_SM3: SM4_CCM,
    }
    Ecdhe, Ecdsa {
        TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: AES_128_GCM,
        TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384: AES_256_GCM,
        TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256: CHACHA20_POLY1305,
        TLS_ECDHE_ECDSA_WITH_AES_128_CCM: AES_128_CCM,
        TLS_ECDHE_ECDSA_WITH_AES_256_CCM: AES_256_CCM,
        TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8: AES_128_CCM_8,
        TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8: AES_256_CCM_8,
    }
    Ecdhe, Rsa {
        TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256: AES_128_GCM,
        TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384: AES_256_GCM,
        TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256: CHACHA20_POLY1305,
    }
    Ecdhe, Psk {
        TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256: AES_128_GCM,
        TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384: AES_256_GCM,
        TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256: CHACHA20_POLY1305,
        TLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256: AES_128_CCM,
        TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256: AES_128_CCM_8,
    }
}

#[cfg(feature = "legacy")]
impl CbcMac {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Sha1 => "HMAC-SHA1",
            Self::Sha256 => "HMAC-SHA256",
            Self::Sha384 => "HMAC-SHA384",
        }
    }

    // 金鑰與輸出一樣長
    pub(crate) const fn size(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }
}
