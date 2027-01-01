//! TLS 1.3（RFC 8446）、TLS 1.2（RFC 5246）與 DTLS 1.2（RFC 6347）的用戶端與伺服器，以
//! Bouncy Castle 的 `Org.BouncyCastle.Tls` 為對照基準。更舊的協定在 `legacy` feature 後面，預設沒有。
//!
//! [`TlsStream::connect`] 與 [`TlsStream::accept`] 在任何 `Read + Write` 的傳輸上握手，成功後以
//! `Read` 與 `Write` 收送應用資料。伺服器身分以 [`CertificateVerifier`] 驗證，
//! [`PkixCertificateVerifier`] 是以信任錨做 RFC 5280 路徑驗證的實作。
//!
//! 不能阻塞的環境用 [`TlsHandshake`]：它在記憶體的 [`TlsBuffer`] 上握手，網路的收送由呼叫者自己做。
//!
//! # DTLS
//!
//! [`DtlsTransport::connect`] 與 [`DtlsTransport::accept`] 在 [`DatagramTransport`] 上握手，已連線的
//! `UdpSocket` 可以直接用；之後一次 `send` 就是對方的一次 `receive`。握手遺失的部分會重送，應用資料則和
//! UDP 一樣可能遺失或亂序，但同一筆不會交付兩次。解不開的資料包安靜地丟掉，不會中斷連線。
//!
//! 對外的伺服器應該先以 [`DtlsVerifier`] 確認來源位址，再以 [`DtlsTransport::accept_verified`] 握手，
//! 否則偽造來源的一個小封包就能讓伺服器配置狀態，並把大得多的回應送給受害者。
//!
//! 除了傳輸不同，設定、憑證、PSK 與 session 的恢復都和 TLS 1.2 相同；TLS 與 DTLS 的 session 不互通。
//!
//! 位址會變的對方可以用 connection ID（RFC 9146）辨認，以 [`TlsSettings::with_dtls_connection_id`] 開啟。
//! 這裡只負責在記錄上加減與檢查它；依它找出連線、換掉送出的位址，是 [`DatagramTransport`] 的事。
//! [`TlsSettings::with_srtp_protection_profiles`] 協商 SRTP（RFC 5764）的參數，金鑰以
//! [`DtlsTransport::export_keying_material`] 取得；SRTP 封包本身不在這裡處理。
//!
//! # 支援範圍
//!
//! 只有以 AEAD 加密並有前向保密的 cipher suite：TLS 1.3 的五個，與 (D)TLS 1.2 以 ECDHE 搭配 ECDSA、
//! EdDSA、RSA 簽章或預先共享金鑰的 GCM、CCM 與 ChaCha20-Poly1305。群組有 X25519、X448 與 P-256、
//! P-384、P-521；TLS 1.3 另有 ML-KEM，單獨使用或與 X25519、P-256、P-384 混合。預設優先使用
//! X25519MLKEM768，現在錄下的連線之後才不會被量子電腦解開。TLS 1.3 的身分還可以用 ML-DSA 或 SLH-DSA 的
//! 憑證；伺服器可以同時放一份傳統的憑證排在它後面，給不支援的用戶端。
//!
//! 預設不提、要在 [`TlsSettings`] 自己列出來的有：Brainpool 的三條曲線（RFC 7027 與 8734）、國密的 SM2 與
//! SM4（RFC 8998，只有 TLS 1.3），以及 SLH-DSA。
//!
//! 身分以憑證、原始公鑰（RFC 7250）或 [`PreSharedKey`] 證明。原始公鑰沒有簽發者可以查，對方的以
//! [`RawPublicKeyVerifier`] 列出，自己的以 [`TlsCredentials::from_raw_public_key`] 設定。[`TlsClientSessions`] 與 [`TlsServerSessions`] 讓之後的連線
//! 恢復 session：TLS 1.3 用 ticket，TLS 1.2 用 session ID，用戶端另外支援 RFC 5077 的 ticket。
//! TLS 1.3 恢復時一律再做一次 ECDHE；TLS 1.2 的恢復沿用原本的 master secret，沒有新的前向保密。
//!
//! 用戶端會請伺服器附上憑證的 OCSP 回應（OCSP stapling）並檢查，
//! 伺服器以 [`TlsCredentials::with_ocsp_response`] 附上。只涵蓋伺服器自己的憑證：不含中繼憑證，也不含
//! 用戶端的憑證，而且不會自己去問 responder。TLS 1.3 的伺服器可以在握手之後才以
//! [`TlsStream::request_client_certificate`] 要求用戶端憑證，用戶端要先表示願意。
//!
//! TLS 1.3 恢復 session 時可以有早期資料（0-RTT），預設關閉：伺服器以
//! [`TlsServerParams::with_early_data`] 開啟，用戶端以 [`TlsStream::connect_with_early_data`] 送出，
//! [`TlsStream::accept_early`] 讓伺服器在握手完成之前就處理。早期資料沒有前向保密，也可能被重複執行，
//! 使用前先看 [`TlsEarlyStream`]。外部的預先共享金鑰本身不能帶早期資料，由它建立的 session 可以。
//!
//! 上層的驗證可以用 [`ChannelBinding`] 綁定到這條連線。
//!
//! 沒有 SSL 3.0、DTLS 1.3、重新協商、`status_request_v2`、早期資料的 exporter、heartbeat，以及 ML-DSA 與
//! 傳統演算法合成的簽章。
//!
//! # 舊的協定
//!
//! 換不掉的舊系統才需要的東西在 `legacy` feature 後面：
//!
//! - TLS 1.0、TLS 1.1 與 DTLS 1.0。
//! - CBC 加上 HMAC 的 AES、3DES、Camellia、ARIA 與 SEED，以及 Camellia 與 ARIA 的 GCM；對方支援就改用
//!   Encrypt-then-MAC（RFC 7366）。
//! - DHE、RSA 金鑰傳輸、靜態 ECDH、沒有 ECDHE 的 PSK、匿名的金鑰交換，以及用帳號密碼的 SRP（RFC 5054）。
//! - DSA 的憑證，以及 SHA-1 的簽章。
//!
//! 打開 feature 不會改變預設的行為，版本、cipher suite 與簽章演算法都要在 [`TlsSettings`] 自己列出來。它們
//! 各有各的弱點：RSA 金鑰傳輸、靜態 ECDH、純 PSK 沒有前向保密，伺服器的金鑰外洩，以前錄下的連線就都能解開；
//! 匿名的 suite 不驗證對方，擋不住中間人；3DES 的區塊太小，同一把金鑰加密幾十 GB 之後就會洩漏內容，
//! 又沒有辦法中途換金鑰。
//!
//! 就算開了也沒有的是靜態 DH，以及已經擋不住任何人的 NULL、RC4、DES、RC2、IDEA 與出口等級的加密。
//!
//! # 資源的上限
//!
//! 對方不必通過驗證就能送東西過來，所以它能讓這邊做多少事都有上限，超過就結束連線：
//!
//! - 憑證鏈的張數，可以用 [`TlsSettings::with_max_certificate_chain_length`] 調整；[`PkixCertificateVerifier`]
//!   尋找路徑時另有嘗試次數的上限，同名的假憑證再多也不能讓它一直驗簽章。
//! - 握手訊息的長度，以及 DTLS 同時重組的訊息數與碎片數。
//! - 連續收到的警示與空記錄，以及兩段應用資料之間的握手後訊息。
//!
//! 慢慢送、或者連上了什麼都不送的對方，TLS 這一層看不出來；讀取的期限要由呼叫者設在傳輸上。DTLS 的握手
//! 則有自己的期限。
//!
//! # 側通道
//!
//! 秘密的運算都交給 `tc_algo`，Finished、PSK 的 binder 與 DTLS 的 cookie 以常數時間比對。下面幾項攔不住：
//!
//! - 記錄的長度與時間點看得出應用資料的長度與節奏；送出的記錄不補零。
//! - DTLS 的資料包看得出握手訊息的長度、分段與重送的時間，connection ID 則讓換了位址的連線仍認得出是同一條；丟掉偽造資料包的時間看得出解密是否成功。
//! - 收到 TLS 1.3 或帶 connection ID 的記錄時，去掉補零的時間隨補零的長度而變。
//! - 查 session 與預先共享金鑰的時間，看得出名稱是否存在；TLS 1.3 的警示也看得出來。
//! - 伺服器是否接受早期資料，看得出 ticket 是否已經用過。
//! - ML-DSA 的簽章要重試幾次隨秘密而變，簽章的時間看得出次數；每次簽章都混入新的亂數。
//! - 協商、憑證與簽章驗證的時間隨公開的內容而變。
//! - `legacy` 的 CBC 沒有協商到 Encrypt-then-MAC 時，解密後要依秘密的填補長度找出 MAC。這裡讓 hash 處理的
//!   區塊數固定，但緩衝與記憶體的存取仍有細微的差異，不能完全擋住 Lucky Thirteen 之類的攻擊。
//! - `legacy` 的 DHE 與 SRP 依規定去掉共享秘密的前導零，時間看得出它的長度；每次握手的金鑰都是新的，
//!   所以 Raccoon 攻擊用不上。
//! - `legacy` 的 SRP 查帳號的時間看得出帳號是否存在，除非查詢的實作自己避免。
//! - 演算法工廠取得的參數與輸出有些是一般的 `Vec`，不保證清除。

mod channel_binding;
mod cipher_suite;
mod client_hello;
mod codec;
mod crypto;
mod dtls_records;
mod error;
#[cfg(fuzzing)]
pub mod fuzzing;
mod handshake;
mod identity;
mod pre_shared_key;
pub mod protocol;
mod protocol_version;
mod record_stream;
mod sessions;
#[cfg(feature = "legacy")]
mod srp;
mod tls_client_params;
mod tls_credentials;
mod tls_server_params;
mod tls_settings;
mod traits;
mod transport;
mod verifier;

pub use channel_binding::ChannelBinding;
pub use cipher_suite::CipherSuite;
pub use client_hello::ClientHello;
pub use crypto::TlsCrypto;
pub use error::TlsError;
pub use pre_shared_key::{PreSharedKey, PreSharedKeyStore};
pub use protocol_version::ProtocolVersion;
pub use sessions::{TlsClientSessions, TlsServerSessions};
#[cfg(feature = "legacy")]
pub use srp::{SrpCredentials, SrpGroup, SrpVerifier, SrpVerifierStore};
pub use tls_client_params::TlsClientParams;
pub use tls_credentials::TlsCredentials;
pub use tls_server_params::TlsServerParams;
pub use tls_settings::TlsSettings;
pub use traits::{TlsRead, TlsWrite};
pub use transport::{
    DatagramTransport, DtlsRequest, DtlsTransport, DtlsVerification, DtlsVerifier, TlsBuffer,
    TlsEarlyStream, TlsHandshake, TlsListener, TlsStream,
};
pub use verifier::{CertificateVerifier, PkixCertificateVerifier, RawPublicKeyVerifier};
