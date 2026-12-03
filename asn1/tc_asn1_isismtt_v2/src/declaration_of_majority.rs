//! Common PKI `DeclarationOfMajoritySyntax`, the value of the declarationOfMajority
//! attribute.
//!
//! ```text
//! DeclarationOfMajoritySyntax ::= CHOICE {
//!     notYoungerThan   [0] IMPLICIT INTEGER,
//!     fullAgeAtCountry [1] IMPLICIT SEQUENCE {
//!         fullAge BOOLEAN DEFAULT TRUE,
//!         country PrintableString (SIZE(2)) },
//!     dateOfBirth      [2] IMPLICIT GeneralizedTime }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Error, Asn1GeneralizedTime, Asn1Integer, Decode, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Implicit,
};

use crate::FullAgeAtCountry;

/// A minimum age, full age in a country, or the date of birth.
///
/// A CHOICE has no tag of its own, so this type does not implement `Tagged`.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum DeclarationOfMajority {
    /// `[0]`, the holder is at least this old.
    NotYoungerThan(Asn1Integer),
    /// `[1]`, full age in a country.
    FullAgeAtCountry(FullAgeAtCountry),
    /// `[2]`, the date of birth.
    DateOfBirth(Asn1GeneralizedTime),
}

impl DecodeInner for DeclarationOfMajority {
    /// The identifier picks the alternative; any other is `UnexpectedTag`.
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let value = match reader.tag() {
            [0x80] => Self::NotYoungerThan(reader.decode_contents(context)?),
            [0xa1] => Self::FullAgeAtCountry(reader.decode_contents(context)?),
            [0x82] => Self::DateOfBirth(reader.decode_contents(context)?),
            _ => return Err(Asn1Error::UnexpectedTag.into()),
        };
        Ok(value)
    }
}

impl Decode for DeclarationOfMajority {}

impl EncodeContent for DeclarationOfMajority {
    /// The contents under the alternative's identifier.
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::NotYoungerThan(inner) => inner.content_len(rules),
            Self::FullAgeAtCountry(inner) => inner.content_len(rules),
            Self::DateOfBirth(inner) => inner.content_len(rules),
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::NotYoungerThan(inner) => inner.encode_content_to_writer(rules, out),
            Self::FullAgeAtCountry(inner) => inner.encode_content_to_writer(rules, out),
            Self::DateOfBirth(inner) => inner.encode_content_to_writer(rules, out),
        }
    }
}

impl EncodeTagged for DeclarationOfMajority {}

impl Encode for DeclarationOfMajority {
    /// Variable time: branches only on the encoding structure.
    fn encoded_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::NotYoungerThan(inner) => Implicit::new(&[0x80], inner).encoded_len(rules),
            Self::FullAgeAtCountry(inner) => Implicit::new(&[0xa1], inner).encoded_len(rules),
            Self::DateOfBirth(inner) => Implicit::new(&[0x82], inner).encoded_len(rules),
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::NotYoungerThan(inner) => {
                Implicit::new(&[0x80], inner).encode_to_writer(rules, out)
            }
            Self::FullAgeAtCountry(inner) => {
                Implicit::new(&[0xa1], inner).encode_to_writer(rules, out)
            }
            Self::DateOfBirth(inner) => Implicit::new(&[0x82], inner).encode_to_writer(rules, out),
        }
    }
}
