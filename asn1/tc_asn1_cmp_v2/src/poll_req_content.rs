//! RFC 4210 §5.3.22 `PollReqContent`, the body of a polling request.
//!
//! ```text
//! PollReqContent ::= SEQUENCE OF SEQUENCE {
//!     certReqId INTEGER }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use std::vec::Vec;

use tc_asn1_v2::{
    Asn1SequenceOf, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};

use crate::PollReq;

/// The requests to ask about.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct PollReqContent {
    requests: Asn1SequenceOf<PollReq>,
}

impl PollReqContent {
    /// The elements, in order.
    /// Variable time: branches only on the encoding structure.
    pub fn new(elements: Vec<PollReq>) -> Self {
        Self {
            requests: Asn1SequenceOf::new(elements),
        }
    }

    /// Returns the elements in order.
    /// Variable time: branches only on the encoding structure.
    pub fn requests(&self) -> &[PollReq] {
        self.requests.elements()
    }
}

impl DecodeContent for PollReqContent {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let requests = Asn1SequenceOf::decode_content_from_reader(reader, context)?;
        Ok(Self { requests })
    }
}

impl DecodeInner for PollReqContent {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for PollReqContent {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.requests.content_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.requests.encode_content_to_writer(rules, out)
    }
}

impl Decode for PollReqContent {}

impl Tagged for PollReqContent {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for PollReqContent {}

impl Encode for PollReqContent {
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
