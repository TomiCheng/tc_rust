//! RFC 4210 §5.3.19 `GenMsgContent`, the body of a general message.
//!
//! ```text
//! GenMsgContent ::= SEQUENCE OF InfoTypeAndValue
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use std::vec::Vec;

use tc_asn1_v2::{
    Asn1SequenceOf, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};

use crate::InfoTypeAndValue;

/// The information asked for or sent.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct GenMsgContent {
    items: Asn1SequenceOf<InfoTypeAndValue>,
}

impl GenMsgContent {
    /// The elements, in order.
    /// Variable time: branches only on the encoding structure.
    pub fn new(elements: Vec<InfoTypeAndValue>) -> Self {
        Self {
            items: Asn1SequenceOf::new(elements),
        }
    }

    /// Returns the elements in order.
    /// Variable time: branches only on the encoding structure.
    pub fn items(&self) -> &[InfoTypeAndValue] {
        self.items.elements()
    }
}

impl DecodeContent for GenMsgContent {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let items = Asn1SequenceOf::decode_content_from_reader(reader, context)?;
        Ok(Self { items })
    }
}

impl DecodeInner for GenMsgContent {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for GenMsgContent {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.items.content_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.items.encode_content_to_writer(rules, out)
    }
}

impl Decode for GenMsgContent {}

impl Tagged for GenMsgContent {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for GenMsgContent {}

impl Encode for GenMsgContent {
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
