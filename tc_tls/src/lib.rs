use core::marker::PhantomData;

mod cipher_suite;
mod client_hello;
mod extension;
mod protocol_version;
mod traits;

pub use cipher_suite::CipherSuite;
pub use client_hello::{ClientHello, ClientHelloExtension};
pub use extension::{ExtensionType, NameType, ServerName};
pub use protocol_version::ProtocolVersion;
pub use traits::{TlsRead, TlsWrite};

pub struct TlsStream<S> {
    transport: PhantomData<S>,
}

pub struct TlsListener {}
