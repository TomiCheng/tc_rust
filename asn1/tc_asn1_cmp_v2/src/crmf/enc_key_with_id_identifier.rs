//! The identifier of RFC 4211 §4.4 `EncKeyWithID`.
//!
//! ```text
//! identifier CHOICE {
//!     string      UTF8String,
//!     generalName GeneralName }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Utf8String, Decode, DecodeInner, DecodingContext, Encode, EncodeContent, EncodeTagged,
    EncodingOptions, tag,
};
use tc_asn1_x509_v2::name::GeneralName;

/// A name for the key, as free text or a general name.
///
/// A CHOICE has no tag of its own, so this type does not implement `Tagged`.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum EncKeyWithIdIdentifier {
    /// Free text.
    String(Asn1Utf8String),
    /// A general name.
    GeneralName(GeneralName),
}

impl DecodeInner for EncKeyWithIdIdentifier {
    /// The identifier picks the alternative; any other is `UnexpectedTag`.
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let value = match reader.tag() {
            tag::UTF8_STRING => {
                Self::String(DecodeInner::decode_inner_from_reader(reader, context)?)
            }
            _ => Self::GeneralName(DecodeInner::decode_inner_from_reader(reader, context)?),
        };
        Ok(value)
    }
}

impl Decode for EncKeyWithIdIdentifier {}

impl EncodeContent for EncKeyWithIdIdentifier {
    /// The contents under the alternative's identifier.
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::String(inner) => inner.content_len(rules),
            Self::GeneralName(inner) => inner.content_len(rules),
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::String(inner) => inner.encode_content_to_writer(rules, out),
            Self::GeneralName(inner) => inner.encode_content_to_writer(rules, out),
        }
    }
}

impl EncodeTagged for EncKeyWithIdIdentifier {}

impl Encode for EncKeyWithIdIdentifier {
    /// Variable time: branches only on the encoding structure.
    fn encoded_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::String(inner) => inner.encoded_len(rules),
            Self::GeneralName(inner) => inner.encoded_len(rules),
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::String(inner) => inner.encode_to_writer(rules, out),
            Self::GeneralName(inner) => inner.encode_to_writer(rules, out),
        }
    }
}
