//! TLS 1.3（RFC 8446）與 TLS 1.2（RFC 5246）的用戶端與伺服器，以 Bouncy Castle 的
//! `Org.BouncyCastle.Tls` 為對照基準。
//!
//! [`TlsStream::connect`] 與 [`TlsStream::accept`] 在任何 `Read + Write` 的傳輸上握手，成功後以
//! `Read` 與 `Write` 收送應用資料。伺服器身分以 [`CertificateVerifier`] 驗證，
//! [`PkixCertificateVerifier`] 是以信任錨做 RFC 5280 路徑驗證的實作。
//!
//! # 支援範圍
//!
//! 只有以 AEAD 加密並有前向保密的 cipher suite：TLS 1.3 的五個，與 TLS 1.2 以 ECDHE 搭配 ECDSA、
//! EdDSA 或 RSA 簽章的 GCM、CCM 與 ChaCha20-Poly1305。群組有 X25519、X448 與 P-256、P-384、P-521。
//!
//! 沒有 SSL 3.0 到 TLS 1.1、DTLS、CBC 與 RSA 金鑰傳輸、PSK、SRP、session 恢復與 0-RTT、
//! 重新協商、握手後的用戶端驗證、OCSP stapling，以及後量子的群組。
//!
//! # 側通道
//!
//! 秘密的運算都交給 `tc_algo`，Finished 以常數時間比對。下面幾項攔不住：
//!
//! - 記錄的長度與時間點看得出應用資料的長度與節奏；送出的記錄不補零。
//! - 收到 TLS 1.3 記錄時，去掉補零的時間隨補零的長度而變。
//! - 協商、憑證與簽章驗證的時間隨公開的內容而變。
//! - 演算法工廠取得的參數與輸出有些是一般的 `Vec`，不保證清除。

mod cipher_suite;
mod client_hello;
mod codec;
mod crypto;
mod error;
mod handshake;
pub mod protocol;
mod protocol_version;
mod record_stream;
mod tls_client_params;
mod tls_credentials;
mod tls_server_params;
mod tls_settings;
mod traits;
mod transport;
mod verifier;

pub use cipher_suite::CipherSuite;
pub use client_hello::ClientHello;
pub use crypto::TlsCrypto;
pub use error::TlsError;
pub use protocol_version::ProtocolVersion;
pub use tls_client_params::TlsClientParams;
pub use tls_credentials::TlsCredentials;
pub use tls_server_params::TlsServerParams;
pub use tls_settings::TlsSettings;
pub use traits::{TlsRead, TlsWrite};
pub use transport::{TlsListener, TlsStream};
pub use verifier::{CertificateVerifier, PkixCertificateVerifier};
