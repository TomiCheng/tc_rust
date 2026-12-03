//! RFC 7292 C `pkcs-12PbeParams`, the parameters of the PKCS #12 password-based
//! encryption schemes.
//!
//! ```text
//! pkcs-12PbeParams ::= SEQUENCE {
//!     salt       OCTET STRING,
//!     iterations INTEGER }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Integer, Asn1OctetString, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Tagged, tag,
};

/// A salt and an iteration count.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Pkcs12PbeParams {
    salt: Asn1OctetString,
    iterations: Asn1Integer,
}

impl Pkcs12PbeParams {
    /// The salt and the iteration count.
    /// Variable time: branches only on the encoding structure.
    pub fn new(salt: Asn1OctetString, iterations: Asn1Integer) -> Self {
        Self { salt, iterations }
    }

    /// Returns the salt.
    /// Variable time: branches only on the encoding structure.
    pub fn salt(&self) -> &Asn1OctetString {
        &self.salt
    }

    /// Returns the iteration count.
    /// Variable time: branches only on the encoding structure.
    pub fn iterations(&self) -> &Asn1Integer {
        &self.iterations
    }
}

impl DecodeContent for Pkcs12PbeParams {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let salt = fields.field(context)?;
        let iterations = fields.field(context)?;
        fields.finish()?;
        let value = Self { salt, iterations };
        Ok(value)
    }
}

impl DecodeInner for Pkcs12PbeParams {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for Pkcs12PbeParams {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.salt.encoded_len(rules) + self.iterations.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.salt.encode_to_writer(rules, out)?;
        self.iterations.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for Pkcs12PbeParams {}

impl Tagged for Pkcs12PbeParams {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for Pkcs12PbeParams {}

impl Encode for Pkcs12PbeParams {
    /// Variable time: branches only on the encoding structure.
    fn encoded_len(&self, rules: &EncodingOptions) -> u64 {
        self.encoded_len_tagged(Self::TAG, rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.encode_tagged_to_writer(Self::TAG, rules, out)
    }
}
