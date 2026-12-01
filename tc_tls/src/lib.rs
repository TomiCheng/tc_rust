use core::marker::PhantomData;

mod cipher_suite;
mod client_hello;
mod protocol_version;

pub use cipher_suite::CipherSuite;
pub use client_hello::{ClientHello, ClientHelloExtension};
pub use protocol_version::ProtocolVersion;

pub struct TlsStream<S> {
    transport: PhantomData<S>,
}

pub struct TlsListener {}
