mod certificate_types;
mod certificates;
mod channel;
mod client;
mod client12;
mod client13;
mod dtls_extensions;
mod dtls_layer;
mod extensions;
mod handshake_layer;
mod key_exchange12;
mod messages;
mod post_handshake;
mod secrets12;
mod server;
mod server12;
mod server13;
mod session;
mod unfinished;

use std::pin::pin;
use std::task::{Context, Poll, Waker};

use crate::TlsError;

pub(crate) use client::{connect, connect_dtls};
pub(crate) use dtls_layer::{DtlsEvent, DtlsLayer, FragmentHeader};
pub(crate) use handshake_layer::{Event, HandshakeLayer, Message};
pub(crate) use messages::NewSessionTicket;
pub(crate) use post_handshake::PostHandshake;
pub(crate) use server::{accept, accept_dtls};
pub(crate) use session::Session;
pub(crate) use unfinished::Unfinished;

// 讀取寫成 async，握手才能停在任何一則訊息等待更多輸入。傳輸是阻塞式的時候永遠不會讓出，輪詢一次就做完
pub(crate) fn run<T>(future: impl Future<Output = Result<T, TlsError>>) -> Result<T, TlsError> {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(result) => result,
        Poll::Pending => Err(TlsError::internal("a blocking transport did not block")),
    }
}
