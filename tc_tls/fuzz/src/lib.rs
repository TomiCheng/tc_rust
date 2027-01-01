//! 各個模糊測試共用的部分：固定的亂數與身分，以及各種設定下的一對連線。
//!
//! 亂數是固定的，所以錄下來的一段真實握手每次重播都走得完，從它開始變異才到得了握手的深處。

mod cases;
mod datagrams;
mod identities;
mod random;
mod session;

pub use cases::{CASES, Case, DTLS_CASES};
pub use datagrams::{accept, connect, record_datagrams, verify};
pub use identities::{HOST, IDENTITIES, Identities, issue};
pub use random::{Random, crypto, reset_random};
pub use session::{Operations, connect_tls, record_streams, run, serve_tls};
