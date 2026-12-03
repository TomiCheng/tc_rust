//! RFC 5126 §5.7.3.3 `OtherHash`, a hash that is SHA-1 unless it says otherwise.
//!
//! ```text
//! OtherHash ::= CHOICE {
//!     sha1Hash  OtherHashValue,   -- This contains a SHA-1 hash
//!     otherHash OtherHashAlgAndValue }
//! OtherHashValue ::= OCTET STRING
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Error, Asn1OctetString, Decode, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, tag,
};

use crate::OtherHashAlgAndValue;

/// A bare SHA-1 hash, or a hash with its algorithm.
///
/// A CHOICE has no tag of its own, so this type does not implement `Tagged`.
///
/// ```
/// use tc_asn1_v2::{Asn1OctetString, Decode, DecodingOptions, Encode, EncodingOptions};
/// use tc_asn1_esf_v2::OtherHash;
///
/// let hash = OtherHash::Sha1Hash(Asn1OctetString::new(&[0x11; 20]));
/// let der = hash.encode_to_vec(&EncodingOptions::DER)?;
/// assert_eq!(der[..2], [0x04, 20]);
/// assert_eq!(OtherHash::decode_der(&der, &DecodingOptions::default())?.1, hash);
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum OtherHash {
    /// A SHA-1 hash, as an OCTET STRING.
    Sha1Hash(Asn1OctetString),
    /// A hash with its algorithm, as a SEQUENCE.
    OtherHash(OtherHashAlgAndValue),
}

impl From<OtherHashAlgAndValue> for OtherHash {
    /// Variable time: branches only on the encoding structure.
    fn from(value: OtherHashAlgAndValue) -> Self {
        Self::OtherHash(value)
    }
}

impl DecodeInner for OtherHash {
    /// The identifier picks the alternative; any other is `UnexpectedTag`.
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let value = match reader.tag() {
            tag::OCTET_STRING => {
                Self::Sha1Hash(DecodeInner::decode_inner_from_reader(reader, context)?)
            }
            tag::SEQUENCE => {
                Self::OtherHash(DecodeInner::decode_inner_from_reader(reader, context)?)
            }
            _ => return Err(Asn1Error::UnexpectedTag.into()),
        };
        Ok(value)
    }
}

impl Decode for OtherHash {}

impl EncodeContent for OtherHash {
    /// The contents under the alternative's own identifier.
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::Sha1Hash(inner) => inner.content_len(rules),
            Self::OtherHash(inner) => inner.content_len(rules),
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::Sha1Hash(inner) => inner.encode_content_to_writer(rules, out),
            Self::OtherHash(inner) => inner.encode_content_to_writer(rules, out),
        }
    }
}

impl EncodeTagged for OtherHash {}

impl Encode for OtherHash {
    /// Variable time: branches only on the encoding structure.
    fn encoded_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::Sha1Hash(inner) => inner.encoded_len(rules),
            Self::OtherHash(inner) => inner.encoded_len(rules),
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::Sha1Hash(inner) => inner.encode_to_writer(rules, out),
            Self::OtherHash(inner) => inner.encode_to_writer(rules, out),
        }
    }
}
