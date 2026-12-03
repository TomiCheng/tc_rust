//! RFC 4211 §4.2.1 `EncryptedKey`, an encrypted private key.
//!
//! ```text
//! EncryptedKey ::= CHOICE {
//!     encryptedValue    EncryptedValue,  -- Deprecated
//!     envelopedData [0] EnvelopedData }
//! ```
//!
//! The module uses implicit tags.

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_cms_v2::content::EnvelopedData;
use tc_asn1_v2::{
    Asn1Error, Decode, DecodeInner, DecodingContext, Encode, EncodeContent, EncodeTagged,
    EncodingOptions, Implicit, tag,
};

use crate::crmf::EncryptedValue;

/// The key in the deprecated `EncryptedValue` or in CMS `EnvelopedData`.
///
/// A CHOICE has no tag of its own, so this type does not implement `Tagged`.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
// Keep every alternative inline as part of the public value API, without an extra allocation.
#[allow(clippy::large_enum_variant)]
pub enum EncryptedKey {
    /// Deprecated.
    EncryptedValue(EncryptedValue),
    /// `[0]`, the key in the encrypted content.
    EnvelopedData(EnvelopedData),
}

impl DecodeInner for EncryptedKey {
    /// The identifier picks the alternative; any other is `UnexpectedTag`.
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let value = match reader.tag() {
            tag::SEQUENCE => {
                Self::EncryptedValue(DecodeInner::decode_inner_from_reader(reader, context)?)
            }
            [0xa0] => Self::EnvelopedData(reader.decode_contents(context)?),
            _ => return Err(Asn1Error::UnexpectedTag.into()),
        };
        Ok(value)
    }
}

impl Decode for EncryptedKey {}

impl EncodeContent for EncryptedKey {
    /// The contents under the alternative's identifier.
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::EncryptedValue(inner) => inner.content_len(rules),
            Self::EnvelopedData(inner) => inner.content_len(rules),
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::EncryptedValue(inner) => inner.encode_content_to_writer(rules, out),
            Self::EnvelopedData(inner) => inner.encode_content_to_writer(rules, out),
        }
    }
}

impl EncodeTagged for EncryptedKey {}

impl Encode for EncryptedKey {
    /// Variable time: branches only on the encoding structure.
    fn encoded_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::EncryptedValue(inner) => inner.encoded_len(rules),
            Self::EnvelopedData(inner) => Implicit::new(&[0xa0], inner).encoded_len(rules),
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::EncryptedValue(inner) => inner.encode_to_writer(rules, out),
            Self::EnvelopedData(inner) => {
                Implicit::new(&[0xa0], inner).encode_to_writer(rules, out)
            }
        }
    }
}
