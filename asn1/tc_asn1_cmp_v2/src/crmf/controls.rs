//! RFC 4211 §6 `Controls`, controls that affect issuance.
//!
//! ```text
//! Controls ::= SEQUENCE SIZE (1..MAX) OF AttributeTypeAndValue
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use std::vec::Vec;

use tc_asn1_v2::{
    Asn1Error, Asn1SequenceOf, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Tagged, tag,
};

use crate::crmf::AttributeTypeAndValue;

/// One or more controls, such as a registration token.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Controls {
    controls: Asn1SequenceOf<AttributeTypeAndValue>,
}

impl Controls {
    /// The elements, in order. None is `MalformedValue`.
    /// Variable time: branches only on the encoding structure.
    pub fn new(elements: Vec<AttributeTypeAndValue>) -> Result<Self, Asn1Error> {
        if elements.is_empty() {
            return Err(Asn1Error::MalformedValue);
        }
        Ok(Self {
            controls: Asn1SequenceOf::new(elements),
        })
    }

    /// Returns the elements in order.
    /// Variable time: branches only on the encoding structure.
    pub fn controls(&self) -> &[AttributeTypeAndValue] {
        self.controls.elements()
    }
}

impl DecodeContent for Controls {
    const CONSTRUCTED: bool = true;
    /// An empty sequence is `MalformedValue`.
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let controls = Asn1SequenceOf::decode_content_from_reader(reader, context)?;
        if controls.elements().is_empty() {
            return Err(Asn1Error::MalformedValue.into());
        }
        Ok(Self { controls })
    }
}

impl DecodeInner for Controls {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for Controls {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.controls.content_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.controls.encode_content_to_writer(rules, out)
    }
}

impl Decode for Controls {}

impl Tagged for Controls {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for Controls {}

impl Encode for Controls {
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
