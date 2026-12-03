//! One entry of RFC 5126 §5.11.3 `SignerAttribute`.
//!
//! ```text
//! CHOICE {
//!     claimedAttributes   [0] ClaimedAttributes,
//!     certifiedAttributes [1] CertifiedAttributes }
//! ClaimedAttributes ::= SEQUENCE OF Attribute
//! CertifiedAttributes ::= AttributeCertificate
//! ```
//!
//! The module uses explicit tags.

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use std::vec::Vec;

use tc_asn1_v2::{
    Asn1Error, Asn1SequenceOf, Decode, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Explicit,
};
use tc_asn1_x500_v2::Attribute;
use tc_asn1_x509_v2::attr::AttributeCertificate;

/// Attributes the signer claims, or an attribute certificate that certifies them.
///
/// A CHOICE has no tag of its own, so this type does not implement `Tagged`.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
// Keep the attribute certificate inline as part of the public value API, without an extra allocation.
#[allow(clippy::large_enum_variant)]
pub enum SignerAttributeEntry {
    /// `[0]`, attributes such as a role, claimed by the signer.
    ClaimedAttributes(Asn1SequenceOf<Attribute>),
    /// `[1]`, attributes certified by an attribute authority.
    CertifiedAttributes(AttributeCertificate),
}

impl SignerAttributeEntry {
    /// Claimed attributes, in order.
    /// Variable time: branches only on the encoding structure.
    pub fn claimed(attributes: Vec<Attribute>) -> Self {
        Self::ClaimedAttributes(Asn1SequenceOf::new(attributes))
    }
}

impl From<AttributeCertificate> for SignerAttributeEntry {
    /// Variable time: branches only on the encoding structure.
    fn from(value: AttributeCertificate) -> Self {
        Self::CertifiedAttributes(value)
    }
}

impl DecodeInner for SignerAttributeEntry {
    /// The identifier picks the alternative; any other is `UnexpectedTag`.
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        match reader.tag() {
            [0xa0] => Ok(Self::ClaimedAttributes(reader.decode_explicit(context)?)),
            [0xa1] => Ok(Self::CertifiedAttributes(reader.decode_explicit(context)?)),
            _ => Err(Asn1Error::UnexpectedTag.into()),
        }
    }
}

impl Decode for SignerAttributeEntry {}

impl EncodeContent for SignerAttributeEntry {
    /// The contents under the alternative's identifier: the inner element.
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::ClaimedAttributes(inner) => inner.encoded_len(rules),
            Self::CertifiedAttributes(inner) => inner.encoded_len(rules),
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::ClaimedAttributes(inner) => inner.encode_to_writer(rules, out),
            Self::CertifiedAttributes(inner) => inner.encode_to_writer(rules, out),
        }
    }
}

impl EncodeTagged for SignerAttributeEntry {}

impl Encode for SignerAttributeEntry {
    /// Variable time: branches only on the encoding structure.
    fn encoded_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::ClaimedAttributes(inner) => Explicit::new(&[0xa0], inner).encoded_len(rules),
            Self::CertifiedAttributes(inner) => Explicit::new(&[0xa1], inner).encoded_len(rules),
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::ClaimedAttributes(inner) => {
                Explicit::new(&[0xa0], inner).encode_to_writer(rules, out)
            }
            Self::CertifiedAttributes(inner) => {
                Explicit::new(&[0xa1], inner).encode_to_writer(rules, out)
            }
        }
    }
}
