//! RFC 4210 §5.3.9 `RevReqContent`, the body of a revocation request.
//!
//! ```text
//! RevReqContent ::= SEQUENCE OF RevDetails
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use std::vec::Vec;

use tc_asn1_v2::{
    Asn1SequenceOf, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};

use crate::RevDetails;

/// The certificates to revoke.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct RevReqContent {
    details: Asn1SequenceOf<RevDetails>,
}

impl RevReqContent {
    /// The elements, in order.
    /// Variable time: branches only on the encoding structure.
    pub fn new(elements: Vec<RevDetails>) -> Self {
        Self {
            details: Asn1SequenceOf::new(elements),
        }
    }

    /// Returns the elements in order.
    /// Variable time: branches only on the encoding structure.
    pub fn details(&self) -> &[RevDetails] {
        self.details.elements()
    }
}

impl DecodeContent for RevReqContent {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let details = Asn1SequenceOf::decode_content_from_reader(reader, context)?;
        Ok(Self { details })
    }
}

impl DecodeInner for RevReqContent {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for RevReqContent {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.details.content_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.details.encode_content_to_writer(rules, out)
    }
}

impl Decode for RevReqContent {}

impl Tagged for RevReqContent {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for RevReqContent {}

impl Encode for RevReqContent {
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
