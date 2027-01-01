mod cipher_suite_info;
mod exporter;
mod key_exchange;
mod key_schedule;
mod prf;
mod record_cipher;
mod signatures;
mod tls_crypto;
mod tls_hash;

pub(crate) use cipher_suite_info::{CipherSuiteInfo, SuiteAuthentication, find_suite};
pub(crate) use exporter::Exporter;
pub(crate) use key_exchange::{
    EphemeralKey, is_classical_group, is_supported_group, is_tls12_group, is_tls13_group, respond,
};
pub(crate) use key_schedule::{
    KeySchedule, finished_verify_data, next_traffic_secret, psk_binder, resumption_psk,
    traffic_cipher,
};
pub(crate) use prf::{KeyBlock, finished_verify_data_12, master_secret, psk_pre_master_secret};
pub(crate) use record_cipher::RecordCipher;
pub(crate) use signatures::{
    KeyKind, SignedBy, certificate_verify_content, is_supported_scheme, is_tls12_scheme, sign,
    verify,
};
pub use tls_crypto::TlsCrypto;
pub(crate) use tls_hash::TlsHash;

// 秘密一律放在會清除的容器裡
pub(crate) type Secret = tc_zeroize::Zeroizing<Vec<u8>>;

#[cfg(test)]
mod tests;
