mod cipher_suite_info;
#[cfg(feature = "legacy")]
mod dhe;
mod exporter;
mod key_exchange;
mod key_schedule;
mod prf;
mod record_cipher;
#[cfg(feature = "legacy")]
mod rsa_transport;
mod signatures;
#[cfg(feature = "legacy")]
mod srp;
mod tls_crypto;
mod tls_hash;

#[cfg(feature = "legacy")]
pub(crate) use cipher_suite_info::CbcMac;
pub(crate) use cipher_suite_info::{CipherSuiteInfo, KeyExchange, SuiteAuthentication, find_suite};
#[cfg(feature = "legacy")]
pub(crate) use dhe::{DEFAULT_DH_GROUP, DhGroup, DhKey, is_dh_group};
pub(crate) use exporter::Exporter;
#[cfg(feature = "legacy")]
pub(crate) use key_exchange::static_agree;
pub(crate) use key_exchange::{
    EphemeralKey, is_classical_group, is_supported_group, is_tls12_group, is_tls13_group, respond,
};
pub(crate) use key_schedule::{
    KeySchedule, finished_verify_data, next_traffic_secret, psk_binder, resumption_psk,
    traffic_cipher,
};
pub(crate) use prf::{
    KeyBlock, Protection, finished_verify_data_12, master_secret, psk_pre_master_secret,
};
pub(crate) use record_cipher::RecordCipher;
#[cfg(feature = "legacy")]
pub(crate) use rsa_transport::{decrypt_pre_master_secret, encrypt_pre_master_secret};
#[cfg(feature = "legacy")]
pub(crate) use signatures::{IMPLIED_SCHEMES, implied_scheme};
pub(crate) use signatures::{
    KeyKind, SignedBy, certificate_verify_content, is_supported_scheme, is_tls12_scheme, sign,
    verify,
};
#[cfg(feature = "legacy")]
pub(crate) use srp::{SrpKey, group_prime, srp_client, srp_verifier};
pub use tls_crypto::TlsCrypto;
pub(crate) use tls_hash::TlsHash;

// 秘密一律放在會清除的容器裡
pub(crate) type Secret = tc_zeroize::Zeroizing<Vec<u8>>;

// 大整數的最短編碼；長度因此看得出秘密的前導零
#[cfg(feature = "legacy")]
fn without_leading_zeros(bytes: &[u8]) -> Secret {
    let start = bytes.iter().position(|&byte| byte != 0);
    Secret::new(bytes[start.unwrap_or(bytes.len())..].to_vec())
}

#[cfg(test)]
mod tests;
