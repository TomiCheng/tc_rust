use std::io::{self, Write};

use crate::{Asn1Writer, EncodeTagged, EncodingOptions};

pub trait Encode: EncodeTagged {
    fn encode_to_vec(&self, rules: &EncodingOptions) -> io::Result<Vec<u8>> {
        let mut writer = Asn1Writer::new(Vec::new());
        self.encode(rules, &mut writer)?;
        Ok(writer.into_inner())
    }

    fn encoded_len(&self, rules: &EncodingOptions) -> u64;

    fn encode<W: Write>(&self, rules: &EncodingOptions, out: &mut Asn1Writer<W>) -> io::Result<()>;
}
