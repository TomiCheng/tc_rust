//! RFC 4210 §5.2.8 `POPODecKeyChallContent`, the body of a POP challenge.
//!
//! ```text
//! POPODecKeyChallContent ::= SEQUENCE OF Challenge
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use std::vec::Vec;

use tc_asn1_v2::{
    Asn1SequenceOf, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};

use crate::Challenge;

/// One challenge per encryption key requested.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct PopoDecKeyChallContent {
    challenges: Asn1SequenceOf<Challenge>,
}

impl PopoDecKeyChallContent {
    /// The elements, in order.
    /// Variable time: branches only on the encoding structure.
    pub fn new(elements: Vec<Challenge>) -> Self {
        Self {
            challenges: Asn1SequenceOf::new(elements),
        }
    }

    /// Returns the elements in order.
    /// Variable time: branches only on the encoding structure.
    pub fn challenges(&self) -> &[Challenge] {
        self.challenges.elements()
    }
}

impl DecodeContent for PopoDecKeyChallContent {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let challenges = Asn1SequenceOf::decode_content_from_reader(reader, context)?;
        Ok(Self { challenges })
    }
}

impl DecodeInner for PopoDecKeyChallContent {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for PopoDecKeyChallContent {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.challenges.content_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.challenges.encode_content_to_writer(rules, out)
    }
}

impl Decode for PopoDecKeyChallContent {}

impl Tagged for PopoDecKeyChallContent {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for PopoDecKeyChallContent {}

impl Encode for PopoDecKeyChallContent {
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
