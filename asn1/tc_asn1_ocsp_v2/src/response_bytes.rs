//! RFC 6960 §4.2.1 `ResponseBytes`, a typed response in an OCTET STRING.
//!
//! ```text
//! ResponseBytes ::= SEQUENCE {
//!     responseType OBJECT IDENTIFIER,
//!     response     OCTET STRING }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1OctetString, Asn1Oid, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Tagged, tag,
};

/// The response type, such as `id-pkix-ocsp-basic`, and the encoded response.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct ResponseBytes {
    response_type: Asn1Oid,
    response: Asn1OctetString,
}

impl ResponseBytes {
    /// The response type and the encoded response.
    /// Variable time: branches only on the encoding structure.
    pub fn new(response_type: Asn1Oid, response: Asn1OctetString) -> Self {
        Self {
            response_type,
            response,
        }
    }

    /// Returns the response type.
    /// Variable time: branches only on the encoding structure.
    pub fn response_type(&self) -> &Asn1Oid {
        &self.response_type
    }

    /// Returns the encoded response, a `BasicOCSPResponse` for `id-pkix-ocsp-basic`.
    /// Variable time: branches only on the encoding structure.
    pub fn response(&self) -> &Asn1OctetString {
        &self.response
    }
}

impl DecodeContent for ResponseBytes {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let response_type = fields.field(context)?;
        let response = fields.field(context)?;
        fields.finish()?;
        let value = Self {
            response_type,
            response,
        };
        Ok(value)
    }
}

impl DecodeInner for ResponseBytes {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for ResponseBytes {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.response_type.encoded_len(rules) + self.response.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.response_type.encode_to_writer(rules, out)?;
        self.response.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for ResponseBytes {}

impl Tagged for ResponseBytes {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for ResponseBytes {}

impl Encode for ResponseBytes {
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
