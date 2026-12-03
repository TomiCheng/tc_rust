//! RFC 4210 §5.3.22 `PollRepContent`, the body of a polling response.
//!
//! ```text
//! PollRepContent ::= SEQUENCE OF SEQUENCE {
//!     certReqId  INTEGER,
//!     checkAfter INTEGER,
//!     reason     PKIFreeText OPTIONAL }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use std::vec::Vec;

use tc_asn1_v2::{
    Asn1SequenceOf, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};

use crate::PollRep;

/// One answer per request polled.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct PollRepContent {
    responses: Asn1SequenceOf<PollRep>,
}

impl PollRepContent {
    /// The elements, in order.
    /// Variable time: branches only on the encoding structure.
    pub fn new(elements: Vec<PollRep>) -> Self {
        Self {
            responses: Asn1SequenceOf::new(elements),
        }
    }

    /// Returns the elements in order.
    /// Variable time: branches only on the encoding structure.
    pub fn responses(&self) -> &[PollRep] {
        self.responses.elements()
    }
}

impl DecodeContent for PollRepContent {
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

impl DecodeInner for PollRepContent {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for PollRepContent {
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

impl Decode for PollRepContent {}

impl Tagged for PollRepContent {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for PollRepContent {}

impl Encode for PollRepContent {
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
