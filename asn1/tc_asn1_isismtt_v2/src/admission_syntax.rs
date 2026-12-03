//! Common PKI `AdmissionSyntax`, the value of the admission attribute.
//!
//! ```text
//! AdmissionSyntax ::= SEQUENCE {
//!     admissionAuthority   GeneralName OPTIONAL,
//!     contentsOfAdmissions SEQUENCE OF Admissions }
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
use tc_asn1_x509_v2::name::GeneralName;

use crate::Admissions;

/// The default admission authority and the admissions.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct AdmissionSyntax {
    admission_authority: Option<GeneralName>,
    contents_of_admissions: Asn1SequenceOf<Admissions>,
}

impl AdmissionSyntax {
    /// The admissions, without a default authority.
    /// Variable time: branches only on the encoding structure.
    pub fn new(contents_of_admissions: Vec<Admissions>) -> Self {
        Self {
            admission_authority: None,
            contents_of_admissions: Asn1SequenceOf::new(contents_of_admissions),
        }
    }

    /// Sets the default admission authority.
    /// Variable time: branches only on the encoding structure.
    pub fn with_admission_authority(mut self, admission_authority: GeneralName) -> Self {
        self.admission_authority = Some(admission_authority);
        self
    }

    /// Returns the default admission authority, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn admission_authority(&self) -> Option<&GeneralName> {
        self.admission_authority.as_ref()
    }

    /// Returns the admissions.
    /// Variable time: branches only on the encoding structure.
    pub fn contents_of_admissions(&self) -> &[Admissions] {
        self.contents_of_admissions.elements()
    }
}

impl DecodeContent for AdmissionSyntax {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let admission_authority = if matches!(
            fields.peek_tag()?,
            Some([0xa0] | [0x81] | [0x82] | [0xa3] | [0xa4] | [0xa5] | [0x86] | [0x87] | [0x88])
        ) {
            Some(fields.field(context)?)
        } else {
            None
        };
        let contents_of_admissions = fields.field(context)?;
        fields.finish()?;
        let value = Self {
            admission_authority,
            contents_of_admissions,
        };
        Ok(value)
    }
}

impl DecodeInner for AdmissionSyntax {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for AdmissionSyntax {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.admission_authority
            .as_ref()
            .map_or(0, |v| v.encoded_len(rules))
            + self.contents_of_admissions.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        if let Some(v) = &self.admission_authority {
            v.encode_to_writer(rules, out)?;
        }
        self.contents_of_admissions.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for AdmissionSyntax {}

impl Tagged for AdmissionSyntax {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for AdmissionSyntax {}

impl Encode for AdmissionSyntax {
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
