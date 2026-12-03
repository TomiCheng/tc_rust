use core::marker::PhantomData;

pub struct TlsStream<S> {
    transport: PhantomData<S>,
}

pub struct TlsListener {}
