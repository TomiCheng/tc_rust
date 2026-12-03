//! The reduction polynomial of a DSTU 4145 binary field.
//!
//! ```text
//! CHOICE {
//!     Trinomial,
//!     Pentanomial }
//! Trinomial ::= INTEGER
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Error, Asn1Integer, Decode, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, tag,
};

use crate::Dstu4145Pentanomial;

/// A trinomial `x^m + x^k + 1` by `k`, or a pentanomial.
///
/// A CHOICE has no tag of its own, so this type does not implement `Tagged`.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum Dstu4145Exponents {
    /// The exponent `k` of a trinomial.
    Trinomial(Asn1Integer),
    /// The exponents of a pentanomial.
    Pentanomial(Dstu4145Pentanomial),
}

impl DecodeInner for Dstu4145Exponents {
    /// The identifier picks the alternative; any other is `UnexpectedTag`.
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let value = match reader.tag() {
            tag::INTEGER => {
                Self::Trinomial(DecodeInner::decode_inner_from_reader(reader, context)?)
            }
            tag::SEQUENCE => {
                Self::Pentanomial(DecodeInner::decode_inner_from_reader(reader, context)?)
            }
            _ => return Err(Asn1Error::UnexpectedTag.into()),
        };
        Ok(value)
    }
}

impl Decode for Dstu4145Exponents {}

impl EncodeContent for Dstu4145Exponents {
    /// The contents under the alternative's identifier.
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::Trinomial(inner) => inner.content_len(rules),
            Self::Pentanomial(inner) => inner.content_len(rules),
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::Trinomial(inner) => inner.encode_content_to_writer(rules, out),
            Self::Pentanomial(inner) => inner.encode_content_to_writer(rules, out),
        }
    }
}

impl EncodeTagged for Dstu4145Exponents {}

impl Encode for Dstu4145Exponents {
    /// Variable time: branches only on the encoding structure.
    fn encoded_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::Trinomial(inner) => inner.encoded_len(rules),
            Self::Pentanomial(inner) => inner.encoded_len(rules),
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::Trinomial(inner) => inner.encode_to_writer(rules, out),
            Self::Pentanomial(inner) => inner.encode_to_writer(rules, out),
        }
    }
}
