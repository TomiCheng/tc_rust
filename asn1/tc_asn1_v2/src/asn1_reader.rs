use std::io::BufRead;

use crate::DecodingOptions;

pub struct Asn1Reader<R: BufRead> {
    inner: R,
    options: DecodingOptions,
}

impl<R: BufRead> Asn1Reader<R> {
    pub fn new(inner: R, options: DecodingOptions) -> Self {
        Self { inner, options }
    }

    pub fn into_inner(self) -> R {
        self.inner
    }
}
