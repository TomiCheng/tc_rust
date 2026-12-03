//! RFC 4211 §6 `AttributeTypeAndValue`, a registration control or information item.
//!
//! ```text
//! AttributeTypeAndValue ::= SEQUENCE {
//!     type  OBJECT IDENTIFIER,
//!     value ANY DEFINED BY type }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Any, Asn1Oid, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};

/// A control or registration item by type, its value kept as found.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct AttributeTypeAndValue {
    attribute_type: Asn1Oid,
    value: Asn1Any,
}

impl AttributeTypeAndValue {
    /// The type and its value.
    /// Variable time: branches only on the encoding structure.
    pub fn new(attribute_type: Asn1Oid, value: Asn1Any) -> Self {
        Self {
            attribute_type,
            value,
        }
    }

    /// Returns the type, often from `CrmfId`.
    /// Variable time: branches only on the encoding structure.
    pub fn attribute_type(&self) -> &Asn1Oid {
        &self.attribute_type
    }

    /// Returns the value.
    /// Variable time: branches only on the encoding structure.
    pub fn value(&self) -> &Asn1Any {
        &self.value
    }
}

impl DecodeContent for AttributeTypeAndValue {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let attribute_type = fields.field(context)?;
        let value = fields.field(context)?;
        fields.finish()?;
        let value = Self {
            attribute_type,
            value,
        };
        Ok(value)
    }
}

impl DecodeInner for AttributeTypeAndValue {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for AttributeTypeAndValue {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.attribute_type.encoded_len(rules) + self.value.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.attribute_type.encode_to_writer(rules, out)?;
        self.value.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for AttributeTypeAndValue {}

impl Tagged for AttributeTypeAndValue {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for AttributeTypeAndValue {}

impl Encode for AttributeTypeAndValue {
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
