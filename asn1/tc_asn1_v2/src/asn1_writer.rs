use std::io::Write;

use crate::EncodingOptions;

pub struct Asn1Writer<W: Write> {
    inner: W,
    options: EncodingOptions,
}

impl<W: Write> Asn1Writer<W> {
    pub fn new(inner: W, options: EncodingOptions) -> Self {
        Self { inner, options }
    }

    pub fn into_inner(self) -> W {
        self.inner
    }
}
