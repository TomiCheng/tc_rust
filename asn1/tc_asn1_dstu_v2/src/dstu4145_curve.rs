//! The curve of DSTU 4145 parameters.
//!
//! ```text
//! CHOICE {
//!     ecbinary   ECBinary,
//!     namedCurve OBJECT IDENTIFIER }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Error, Asn1Oid, Decode, DecodeInner, DecodingContext, Encode, EncodeContent, EncodeTagged,
    EncodingOptions, tag,
};

use crate::Dstu4145EcBinary;

/// A named curve, or an explicit one.
///
/// A CHOICE has no tag of its own, so this type does not implement `Tagged`.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum Dstu4145Curve {
    /// A named curve, from `UaId`.
    NamedCurve(Asn1Oid),
    /// An explicit curve.
    EcBinary(Dstu4145EcBinary),
}

impl DecodeInner for Dstu4145Curve {
    /// The identifier picks the alternative; any other is `UnexpectedTag`.
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let value = match reader.tag() {
            tag::OBJECT_IDENTIFIER => {
                Self::NamedCurve(DecodeInner::decode_inner_from_reader(reader, context)?)
            }
            tag::SEQUENCE => {
                Self::EcBinary(DecodeInner::decode_inner_from_reader(reader, context)?)
            }
            _ => return Err(Asn1Error::UnexpectedTag.into()),
        };
        Ok(value)
    }
}

impl Decode for Dstu4145Curve {}

impl EncodeContent for Dstu4145Curve {
    /// The contents under the alternative's identifier.
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::NamedCurve(inner) => inner.content_len(rules),
            Self::EcBinary(inner) => inner.content_len(rules),
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::NamedCurve(inner) => inner.encode_content_to_writer(rules, out),
            Self::EcBinary(inner) => inner.encode_content_to_writer(rules, out),
        }
    }
}

impl EncodeTagged for Dstu4145Curve {}

impl Encode for Dstu4145Curve {
    /// Variable time: branches only on the encoding structure.
    fn encoded_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::NamedCurve(inner) => inner.encoded_len(rules),
            Self::EcBinary(inner) => inner.encoded_len(rules),
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::NamedCurve(inner) => inner.encode_to_writer(rules, out),
            Self::EcBinary(inner) => inner.encode_to_writer(rules, out),
        }
    }
}
