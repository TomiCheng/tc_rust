use std::io::Read;

use tc_asn1::DecodingOptions;
use tc_asn1::io::{Asn1Read, Asn1Reader};

pub struct EnvelopedDataReader<T: Asn1Read> {
    reader: T,
}

impl<R: Read> EnvelopedDataReader<Asn1Reader<R>> {
    pub fn from_read(inner: R, options: DecodingOptions) -> Self {
        Self::new(Asn1Reader::new(inner, options))
    }
}

impl<T: Asn1Read> EnvelopedDataReader<T> {
    pub fn new(reader: T) -> Self {
        Self { reader }
    }
}
