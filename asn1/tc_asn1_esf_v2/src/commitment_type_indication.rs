//! RFC 5126 §5.11.1 `CommitmentTypeIndication`, the value of the commitment-type-indication
//! attribute: what the signer commits to.
//!
//! ```text
//! CommitmentTypeIndication ::= SEQUENCE {
//!     commitmentTypeId        CommitmentTypeIdentifier,
//!     commitmentTypeQualifier SEQUENCE SIZE (1..MAX) OF CommitmentTypeQualifier OPTIONAL }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use std::vec::Vec;

use tc_asn1_v2::{
    Asn1Oid, Asn1SequenceOf, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Tagged, tag,
};

use crate::CommitmentTypeQualifier;

/// The commitment, such as proof of origin, and qualifiers on it.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct CommitmentTypeIndication {
    commitment_type_id: Asn1Oid,
    commitment_type_qualifier: Option<Asn1SequenceOf<CommitmentTypeQualifier>>,
}

impl CommitmentTypeIndication {
    /// The commitment, without qualifiers.
    /// Variable time: branches only on the encoding structure.
    pub fn new(commitment_type_id: Asn1Oid) -> Self {
        Self {
            commitment_type_id,
            commitment_type_qualifier: None,
        }
    }

    /// Sets the qualifiers.
    /// Variable time: branches only on the encoding structure.
    pub fn with_commitment_type_qualifier(
        mut self,
        commitment_type_qualifier: Vec<CommitmentTypeQualifier>,
    ) -> Self {
        self.commitment_type_qualifier = Some(Asn1SequenceOf::new(commitment_type_qualifier));
        self
    }

    /// Returns the commitment, often a `CommitmentTypeIdentifier`.
    /// Variable time: branches only on the encoding structure.
    pub fn commitment_type_id(&self) -> &Asn1Oid {
        &self.commitment_type_id
    }

    /// Returns the qualifiers, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn commitment_type_qualifier(&self) -> Option<&[CommitmentTypeQualifier]> {
        self.commitment_type_qualifier
            .as_ref()
            .map(Asn1SequenceOf::elements)
    }
}

impl DecodeContent for CommitmentTypeIndication {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let commitment_type_id = fields.field(context)?;
        let commitment_type_qualifier = fields.field_opt(context)?;
        fields.finish()?;
        let value = Self {
            commitment_type_id,
            commitment_type_qualifier,
        };
        Ok(value)
    }
}

impl DecodeInner for CommitmentTypeIndication {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for CommitmentTypeIndication {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.commitment_type_id.encoded_len(rules)
            + self
                .commitment_type_qualifier
                .as_ref()
                .map_or(0, |v| v.encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.commitment_type_id.encode_to_writer(rules, out)?;
        if let Some(v) = &self.commitment_type_qualifier {
            v.encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for CommitmentTypeIndication {}

impl Tagged for CommitmentTypeIndication {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for CommitmentTypeIndication {}

impl Encode for CommitmentTypeIndication {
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
