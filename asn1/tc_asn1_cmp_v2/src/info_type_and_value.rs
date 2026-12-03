//! RFC 4210 §5.3.19 `InfoTypeAndValue`, one item of general information.
//!
//! ```text
//! InfoTypeAndValue ::= SEQUENCE {
//!     infoType  OBJECT IDENTIFIER,
//!     infoValue ANY DEFINED BY infoType OPTIONAL }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Any, Asn1Oid, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};

/// An information type, often from `CmpId`, and its value kept as found.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct InfoTypeAndValue {
    info_type: Asn1Oid,
    info_value: Option<Asn1Any>,
}

impl InfoTypeAndValue {
    /// A type without a value, as a request for it.
    /// Variable time: branches only on the encoding structure.
    pub fn new(info_type: Asn1Oid) -> Self {
        Self {
            info_type,
            info_value: None,
        }
    }

    /// Sets the value.
    /// Variable time: branches only on the encoding structure.
    pub fn with_info_value(mut self, info_value: Asn1Any) -> Self {
        self.info_value = Some(info_value);
        self
    }

    /// Returns the type.
    /// Variable time: branches only on the encoding structure.
    pub fn info_type(&self) -> &Asn1Oid {
        &self.info_type
    }

    /// Returns the value, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn info_value(&self) -> Option<&Asn1Any> {
        self.info_value.as_ref()
    }
}

impl DecodeContent for InfoTypeAndValue {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let info_type = fields.field(context)?;
        let info_value = fields.field_any_opt(context)?;
        fields.finish()?;
        let value = Self {
            info_type,
            info_value,
        };
        Ok(value)
    }
}

impl DecodeInner for InfoTypeAndValue {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for InfoTypeAndValue {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.info_type.encoded_len(rules)
            + self.info_value.as_ref().map_or(0, |v| v.encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.info_type.encode_to_writer(rules, out)?;
        if let Some(v) = &self.info_value {
            v.encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for InfoTypeAndValue {}

impl Tagged for InfoTypeAndValue {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for InfoTypeAndValue {}

impl Encode for InfoTypeAndValue {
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
