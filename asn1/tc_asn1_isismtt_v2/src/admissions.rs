//! Common PKI `Admissions`, one admission of the holder.
//!
//! ```text
//! Admissions ::= SEQUENCE {
//!     admissionAuthority [0] EXPLICIT GeneralName     OPTIONAL,
//!     namingAuthority    [1] EXPLICIT NamingAuthority OPTIONAL,
//!     professionInfos    SEQUENCE OF ProfessionInfo }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use std::vec::Vec;

use tc_asn1_v2::{
    Asn1SequenceOf, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Explicit, Tagged, tag,
};
use tc_asn1_x509_v2::name::GeneralName;

use crate::{NamingAuthority, ProfessionInfo};

/// Who admitted the holder, who names the professions, and the professions.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Admissions {
    admission_authority: Option<GeneralName>,
    naming_authority: Option<NamingAuthority>,
    profession_infos: Asn1SequenceOf<ProfessionInfo>,
}

impl Admissions {
    /// The professions, without authorities.
    /// Variable time: branches only on the encoding structure.
    pub fn new(profession_infos: Vec<ProfessionInfo>) -> Self {
        Self {
            admission_authority: None,
            naming_authority: None,
            profession_infos: Asn1SequenceOf::new(profession_infos),
        }
    }

    /// Sets the admission authority.
    /// Variable time: branches only on the encoding structure.
    pub fn with_admission_authority(mut self, admission_authority: GeneralName) -> Self {
        self.admission_authority = Some(admission_authority);
        self
    }

    /// Sets the naming authority.
    /// Variable time: branches only on the encoding structure.
    pub fn with_naming_authority(mut self, naming_authority: NamingAuthority) -> Self {
        self.naming_authority = Some(naming_authority);
        self
    }

    /// Returns the admission authority, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn admission_authority(&self) -> Option<&GeneralName> {
        self.admission_authority.as_ref()
    }

    /// Returns the naming authority, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn naming_authority(&self) -> Option<&NamingAuthority> {
        self.naming_authority.as_ref()
    }

    /// Returns the professions.
    /// Variable time: branches only on the encoding structure.
    pub fn profession_infos(&self) -> &[ProfessionInfo] {
        self.profession_infos.elements()
    }
}

impl DecodeContent for Admissions {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let admission_authority = fields.field_explicit_opt::<GeneralName>([0xa0], context)?;
        let naming_authority = fields.field_explicit_opt::<NamingAuthority>([0xa1], context)?;
        let profession_infos = fields.field(context)?;
        fields.finish()?;
        let value = Self {
            admission_authority,
            naming_authority,
            profession_infos,
        };
        Ok(value)
    }
}

impl DecodeInner for Admissions {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for Admissions {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.admission_authority
            .as_ref()
            .map_or(0, |v| Explicit::new(&[0xa0], v).encoded_len(rules))
            + self
                .naming_authority
                .as_ref()
                .map_or(0, |v| Explicit::new(&[0xa1], v).encoded_len(rules))
            + self.profession_infos.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        if let Some(v) = &self.admission_authority {
            Explicit::new(&[0xa0], v).encode_to_writer(rules, out)?;
        }
        if let Some(v) = &self.naming_authority {
            Explicit::new(&[0xa1], v).encode_to_writer(rules, out)?;
        }
        self.profession_infos.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for Admissions {}

impl Tagged for Admissions {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for Admissions {}

impl Encode for Admissions {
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
