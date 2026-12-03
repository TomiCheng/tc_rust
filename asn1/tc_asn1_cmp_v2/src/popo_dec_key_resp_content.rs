//! RFC 4210 §5.2.8 `POPODecKeyRespContent`, the body of a POP response.
//!
//! ```text
//! POPODecKeyRespContent ::= SEQUENCE OF INTEGER
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use std::vec::Vec;

use tc_asn1_v2::Asn1Integer;
use tc_asn1_v2::{
    Asn1SequenceOf, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};

/// The decrypted random integers, one per challenge.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct PopoDecKeyRespContent {
    responses: Asn1SequenceOf<Asn1Integer>,
}

impl PopoDecKeyRespContent {
    /// The elements, in order.
    /// Variable time: branches only on the encoding structure.
    pub fn new(elements: Vec<Asn1Integer>) -> Self {
        Self {
            responses: Asn1SequenceOf::new(elements),
        }
    }

    /// Returns the elements in order.
    /// Variable time: branches only on the encoding structure.
    pub fn responses(&self) -> &[Asn1Integer] {
        self.responses.elements()
    }
}

impl DecodeContent for PopoDecKeyRespContent {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let responses = Asn1SequenceOf::decode_content_from_reader(reader, context)?;
        Ok(Self { responses })
    }
}

impl DecodeInner for PopoDecKeyRespContent {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for PopoDecKeyRespContent {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.responses.content_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.responses.encode_content_to_writer(rules, out)
    }
}

impl Decode for PopoDecKeyRespContent {}

impl Tagged for PopoDecKeyRespContent {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for PopoDecKeyRespContent {}

impl Encode for PopoDecKeyRespContent {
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
