use std::io::Read;

use crate::DecodingOptions;

pub struct Asn1Reader<R: Read> {
    inner: R,
    options: DecodingOptions,
}

impl<R: Read> Asn1Reader<R> {
    pub fn new(inner: R, options: DecodingOptions) -> Self {
        Self { inner, options }
    }

    pub fn into_inner(self) -> R {
        self.inner
    }
}
