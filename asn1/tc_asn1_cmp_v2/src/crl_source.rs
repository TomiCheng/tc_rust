//! RFC 9480 §2.17 `CRLSource`, where a CRL comes from.
//!
//! ```text
//! CRLSource ::= CHOICE {
//!     dpn    [0] DistributionPointName,
//!     issuer [1] GeneralNames }
//! ```
//!
//! The module uses explicit tags.

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Error, Decode, DecodeInner, DecodingContext, Encode, EncodeContent, EncodeTagged,
    EncodingOptions, Explicit,
};
use tc_asn1_x509_v2::crl::DistributionPointName;
use tc_asn1_x509_v2::name::GeneralNames;

/// A CRL by distribution point or by issuer.
///
/// A CHOICE has no tag of its own, so this type does not implement `Tagged`.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum CrlSource {
    /// `[0]`, a distribution point name.
    Dpn(DistributionPointName),
    /// `[1]`, the CRL issuer.
    Issuer(GeneralNames),
}

impl DecodeInner for CrlSource {
    /// The identifier picks the alternative; any other is `UnexpectedTag`.
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let value = match reader.tag() {
            [0xa0] => Self::Dpn(reader.decode_explicit(context)?),
            [0xa1] => Self::Issuer(reader.decode_explicit(context)?),
            _ => return Err(Asn1Error::UnexpectedTag.into()),
        };
        Ok(value)
    }
}

impl Decode for CrlSource {}

impl EncodeContent for CrlSource {
    /// The contents under the alternative's identifier.
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::Dpn(inner) => inner.encoded_len(rules),
            Self::Issuer(inner) => inner.encoded_len(rules),
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::Dpn(inner) => inner.encode_to_writer(rules, out),
            Self::Issuer(inner) => inner.encode_to_writer(rules, out),
        }
    }
}

impl EncodeTagged for CrlSource {}

impl Encode for CrlSource {
    /// Variable time: branches only on the encoding structure.
    fn encoded_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::Dpn(inner) => Explicit::new(&[0xa0], inner).encoded_len(rules),
            Self::Issuer(inner) => Explicit::new(&[0xa1], inner).encoded_len(rules),
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::Dpn(inner) => Explicit::new(&[0xa0], inner).encode_to_writer(rules, out),
            Self::Issuer(inner) => Explicit::new(&[0xa1], inner).encode_to_writer(rules, out),
        }
    }
}
