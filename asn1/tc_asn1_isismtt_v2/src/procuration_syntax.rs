//! Common PKI `ProcurationSyntax`, the value of the procuration attribute.
//!
//! ```text
//! ProcurationSyntax ::= SEQUENCE {
//!     country            [1] EXPLICIT PrintableString(SIZE(2)) OPTIONAL,
//!     typeOfSubstitution [2] EXPLICIT DirectoryString (SIZE(1..128)) OPTIONAL,
//!     signingFor         [3] EXPLICIT SigningFor }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1PrintableString, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Explicit, Tagged, tag,
};
use tc_asn1_x500_v2::DirectoryString;

use crate::SigningFor;

/// Whom the holder may sign for, in which country, and how.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct ProcurationSyntax {
    country: Option<Asn1PrintableString>,
    type_of_substitution: Option<DirectoryString>,
    signing_for: SigningFor,
}

impl ProcurationSyntax {
    /// The person signed for, with the country and type absent.
    /// Variable time: branches only on the encoding structure.
    pub fn new(signing_for: SigningFor) -> Self {
        Self {
            country: None,
            type_of_substitution: None,
            signing_for,
        }
    }

    /// Sets the country.
    /// Variable time: branches only on the encoding structure.
    pub fn with_country(mut self, country: Asn1PrintableString) -> Self {
        self.country = Some(country);
        self
    }

    /// Sets the type of substitution.
    /// Variable time: branches only on the encoding structure.
    pub fn with_type_of_substitution(mut self, type_of_substitution: DirectoryString) -> Self {
        self.type_of_substitution = Some(type_of_substitution);
        self
    }

    /// Returns the country, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn country(&self) -> Option<&Asn1PrintableString> {
        self.country.as_ref()
    }

    /// Returns the type of substitution, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn type_of_substitution(&self) -> Option<&DirectoryString> {
        self.type_of_substitution.as_ref()
    }

    /// Returns the person signed for.
    /// Variable time: branches only on the encoding structure.
    pub fn signing_for(&self) -> &SigningFor {
        &self.signing_for
    }
}

impl DecodeContent for ProcurationSyntax {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let country = fields.field_explicit_opt::<Asn1PrintableString>([0xa1], context)?;
        let type_of_substitution = fields.field_explicit_opt::<DirectoryString>([0xa2], context)?;
        let signing_for = fields.field_explicit::<SigningFor>([0xa3], context)?;
        fields.finish()?;
        let value = Self {
            country,
            type_of_substitution,
            signing_for,
        };
        Ok(value)
    }
}

impl DecodeInner for ProcurationSyntax {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for ProcurationSyntax {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.country
            .as_ref()
            .map_or(0, |v| Explicit::new(&[0xa1], v).encoded_len(rules))
            + self
                .type_of_substitution
                .as_ref()
                .map_or(0, |v| Explicit::new(&[0xa2], v).encoded_len(rules))
            + Explicit::new(&[0xa3], &self.signing_for).encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        if let Some(v) = &self.country {
            Explicit::new(&[0xa1], v).encode_to_writer(rules, out)?;
        }
        if let Some(v) = &self.type_of_substitution {
            Explicit::new(&[0xa2], v).encode_to_writer(rules, out)?;
        }
        Explicit::new(&[0xa3], &self.signing_for).encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for ProcurationSyntax {}

impl Tagged for ProcurationSyntax {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for ProcurationSyntax {}

impl Encode for ProcurationSyntax {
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
