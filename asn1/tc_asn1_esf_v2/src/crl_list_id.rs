//! RFC 5126 §5.7.4.1 `CRLListID`, the CRLs used to validate.
//!
//! ```text
//! CRLListID ::= SEQUENCE {
//!     crls SEQUENCE OF CrlValidatedID }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use std::vec::Vec;

use tc_asn1_v2::{
    Asn1SequenceOf, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};

use crate::CrlValidatedId;

/// The CRLs, by hash.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct CrlListId {
    crls: Asn1SequenceOf<CrlValidatedId>,
}

impl CrlListId {
    /// The CRLs.
    /// Variable time: branches only on the encoding structure.
    pub fn new(crls: Vec<CrlValidatedId>) -> Self {
        Self {
            crls: Asn1SequenceOf::new(crls),
        }
    }

    /// Returns the CRLs in order.
    /// Variable time: branches only on the encoding structure.
    pub fn crls(&self) -> &[CrlValidatedId] {
        self.crls.elements()
    }
}

impl DecodeContent for CrlListId {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let crls = fields.field(context)?;
        fields.finish()?;
        let value = Self { crls };
        Ok(value)
    }
}

impl DecodeInner for CrlListId {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for CrlListId {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.crls.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.crls.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for CrlListId {}

impl Tagged for CrlListId {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for CrlListId {}

impl Encode for CrlListId {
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
