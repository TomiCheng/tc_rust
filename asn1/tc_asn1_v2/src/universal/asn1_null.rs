use std::fmt::{Display, Formatter};
use std::io::{self, Write};

use crate::{Asn1Writer, EncodeContent, EncodeTagged, EncodingOptions};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub struct Asn1Null;

impl Asn1Null {
    pub const TAG: &'static [u8] = super::tag::NULL;
}

impl EncodeContent for Asn1Null {
    fn encode_content<W: Write>(
        &self,
        _rules: &EncodingOptions,
        _out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        Ok(())
    }

    fn content_len(&self, _rules: &EncodingOptions) -> u64 {
        0
    }
}

impl EncodeTagged for Asn1Null {}

impl Display for Asn1Null {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("NULL")
    }
}
