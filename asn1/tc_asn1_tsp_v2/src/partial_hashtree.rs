//! RFC 4998 §4.2 `PartialHashtree`, one level of a reduced hash tree.
//!
//! ```text
//! PartialHashtree ::= SEQUENCE OF OCTET STRING
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use std::vec::Vec;

use tc_asn1_v2::Asn1OctetString;
use tc_asn1_v2::{
    Asn1SequenceOf, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};

/// The hash values on one level of the tree.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct PartialHashtree {
    values: Asn1SequenceOf<Asn1OctetString>,
}

impl PartialHashtree {
    /// The elements, in order.
    /// Variable time: branches only on the encoding structure.
    pub fn new(elements: Vec<Asn1OctetString>) -> Self {
        Self {
            values: Asn1SequenceOf::new(elements),
        }
    }

    /// Returns the elements in order.
    /// Variable time: branches only on the encoding structure.
    pub fn values(&self) -> &[Asn1OctetString] {
        self.values.elements()
    }
}

impl DecodeContent for PartialHashtree {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let values = Asn1SequenceOf::decode_content_from_reader(reader, context)?;
        Ok(Self { values })
    }
}

impl DecodeInner for PartialHashtree {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for PartialHashtree {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.values.content_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.values.encode_content_to_writer(rules, out)
    }
}

impl Decode for PartialHashtree {}

impl Tagged for PartialHashtree {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for PartialHashtree {}

impl Encode for PartialHashtree {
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
