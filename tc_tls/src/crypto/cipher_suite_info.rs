use super::TlsHash;
use crate::CipherSuite;

// TLS 1.2 的 suite 限定伺服器金鑰的種類；TLS 1.3 不限
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SuiteAuthentication {
    Any,
    // RFC 8422 起也包含 EdDSA
    Ecdsa,
    Rsa,
    // ECDHE 加預先共享金鑰，沒有憑證（RFC 5489 與 8442）
    Psk,
}

#[derive(Debug)]
pub(crate) struct CipherSuiteInfo {
    pub(crate) suite: CipherSuite,
    pub(crate) authentication: SuiteAuthentication,
    pub(crate) hash: TlsHash,
    // tc_algo 裡 AEAD 的名稱
    pub(crate) cipher: &'static str,
    pub(crate) key_len: usize,
    pub(crate) tag_len: usize,
}

impl CipherSuiteInfo {
    pub(crate) fn is_tls13(&self) -> bool {
        self.authentication == SuiteAuthentication::Any
    }

    // TLS 1.2 由 key block 取得的固定 IV：GCM 與 CCM 是 4 位元組的 salt，其餘 8 位元組放在記錄裡
    // （RFC 5288）；ChaCha20-Poly1305 整個 12 位元組都是固定的（RFC 7905）
    pub(crate) fn fixed_iv_len_12(&self) -> usize {
        if self.cipher == CHACHA { 12 } else { 4 }
    }
}

const GCM: &str = "AES/GCM/NOPADDING";
const CCM: &str = "AES/CCM/NOPADDING";
const SM4_GCM: &str = "SM4/GCM/NOPADDING";
const SM4_CCM: &str = "SM4/CCM/NOPADDING";
const CHACHA: &str = "CHACHA20-POLY1305";

const fn row(
    suite: CipherSuite,
    authentication: SuiteAuthentication,
    hash: TlsHash,
    cipher: &'static str,
    key_len: usize,
    tag_len: usize,
) -> CipherSuiteInfo {
    CipherSuiteInfo {
        suite,
        authentication,
        hash,
        cipher,
        key_len,
        tag_len,
    }
}

pub(crate) fn find_suite(suite: CipherSuite) -> Option<&'static CipherSuiteInfo> {
    SUITES.iter().find(|info| info.suite == suite)
}

use SuiteAuthentication::{Any, Ecdsa, Psk, Rsa};
use TlsHash::{Sha256, Sha384, Sm3};

type S = CipherSuite;

// 只收 AEAD 加上前向保密的 suite
static SUITES: &[CipherSuiteInfo] = &[
    row(S::TLS_AES_128_GCM_SHA256, Any, Sha256, GCM, 16, 16),
    row(S::TLS_AES_256_GCM_SHA384, Any, Sha384, GCM, 32, 16),
    row(S::TLS_CHACHA20_POLY1305_SHA256, Any, Sha256, CHACHA, 32, 16),
    row(S::TLS_AES_128_CCM_SHA256, Any, Sha256, CCM, 16, 16),
    row(S::TLS_AES_128_CCM_8_SHA256, Any, Sha256, CCM, 16, 8),
    row(S::TLS_SM4_GCM_SM3, Any, Sm3, SM4_GCM, 16, 16),
    row(S::TLS_SM4_CCM_SM3, Any, Sm3, SM4_CCM, 16, 16),
    row(
        S::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        Ecdsa,
        Sha256,
        GCM,
        16,
        16,
    ),
    row(
        S::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        Ecdsa,
        Sha384,
        GCM,
        32,
        16,
    ),
    row(
        S::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        Ecdsa,
        Sha256,
        CHACHA,
        32,
        16,
    ),
    row(
        S::TLS_ECDHE_ECDSA_WITH_AES_128_CCM,
        Ecdsa,
        Sha256,
        CCM,
        16,
        16,
    ),
    row(
        S::TLS_ECDHE_ECDSA_WITH_AES_256_CCM,
        Ecdsa,
        Sha256,
        CCM,
        32,
        16,
    ),
    row(
        S::TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8,
        Ecdsa,
        Sha256,
        CCM,
        16,
        8,
    ),
    row(
        S::TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8,
        Ecdsa,
        Sha256,
        CCM,
        32,
        8,
    ),
    row(
        S::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        Rsa,
        Sha256,
        GCM,
        16,
        16,
    ),
    row(
        S::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        Rsa,
        Sha384,
        GCM,
        32,
        16,
    ),
    row(
        S::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        Rsa,
        Sha256,
        CHACHA,
        32,
        16,
    ),
    row(
        S::TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256,
        Psk,
        Sha256,
        GCM,
        16,
        16,
    ),
    row(
        S::TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384,
        Psk,
        Sha384,
        GCM,
        32,
        16,
    ),
    row(
        S::TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256,
        Psk,
        Sha256,
        CHACHA,
        32,
        16,
    ),
    row(
        S::TLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256,
        Psk,
        Sha256,
        CCM,
        16,
        16,
    ),
    row(
        S::TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256,
        Psk,
        Sha256,
        CCM,
        16,
        8,
    ),
];
