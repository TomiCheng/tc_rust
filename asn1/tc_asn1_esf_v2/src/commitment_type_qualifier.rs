//! RFC 5126 §5.11.1 `CommitmentTypeQualifier`, a qualifier of a commitment
//! type.
//!
//! ```text
//! CommitmentTypeQualifier ::= SEQUENCE {
//!     commitmentTypeIdentifier CommitmentTypeIdentifier,
//!     qualifier                ANY DEFINED BY commitmentTypeIdentifier OPTIONAL }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Any, Asn1Oid, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};

/// A qualifier type and, optionally, its value, kept as found.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct CommitmentTypeQualifier {
    commitment_type_identifier: Asn1Oid,
    qualifier: Option<Asn1Any>,
}

impl CommitmentTypeQualifier {
    /// A qualifier without a value.
    /// Variable time: branches only on the encoding structure.
    pub fn new(commitment_type_identifier: Asn1Oid) -> Self {
        Self {
            commitment_type_identifier,
            qualifier: None,
        }
    }

    /// Sets the value.
    /// Variable time: branches only on the encoding structure.
    pub fn with_qualifier(mut self, qualifier: Asn1Any) -> Self {
        self.qualifier = Some(qualifier);
        self
    }

    /// Returns the type of the qualifier.
    /// Variable time: branches only on the encoding structure.
    pub fn commitment_type_identifier(&self) -> &Asn1Oid {
        &self.commitment_type_identifier
    }

    /// Returns the value, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn qualifier(&self) -> Option<&Asn1Any> {
        self.qualifier.as_ref()
    }
}

impl DecodeContent for CommitmentTypeQualifier {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let commitment_type_identifier = fields.field(context)?;
        let qualifier = fields.field_any_opt(context)?;
        fields.finish()?;
        let value = Self {
            commitment_type_identifier,
            qualifier,
        };
        Ok(value)
    }
}

impl DecodeInner for CommitmentTypeQualifier {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for CommitmentTypeQualifier {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.commitment_type_identifier.encoded_len(rules)
            + self.qualifier.as_ref().map_or(0, |v| v.encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.commitment_type_identifier
            .encode_to_writer(rules, out)?;
        if let Some(v) = &self.qualifier {
            v.encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for CommitmentTypeQualifier {}

impl Tagged for CommitmentTypeQualifier {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for CommitmentTypeQualifier {}

impl Encode for CommitmentTypeQualifier {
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
