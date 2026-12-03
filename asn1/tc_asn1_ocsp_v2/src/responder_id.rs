//! RFC 6960 §4.2.1 `ResponderID`, which names the responder that signed.
//!
//! ```text
//! ResponderID ::= CHOICE {
//!     byName [1] Name,      -- EXPLICIT
//!     byKey  [2] KeyHash }  -- EXPLICIT
//! KeyHash ::= OCTET STRING -- SHA-1 hash of responder's public key
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Error, Asn1OctetString, Decode, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Explicit,
};
use tc_asn1_x500_v2::Name;

/// The responder, by its certificate's subject name or by the hash of its key.
///
/// A CHOICE has no tag of its own, so this type does not implement `Tagged`.
///
/// ```
/// use tc_asn1_v2::{Asn1OctetString, Decode, DecodingOptions, Encode, EncodingOptions};
/// use tc_asn1_ocsp_v2::ResponderId;
///
/// let id = ResponderId::ByKey(Asn1OctetString::new(&[0x4a; 20]));
/// let der = id.encode_to_vec(&EncodingOptions::DER)?;
/// assert_eq!(der[..4], [0xa2, 22, 0x04, 20]);
/// assert_eq!(ResponderId::decode_der(&der, &DecodingOptions::default())?.1, id);
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum ResponderId {
    /// `[1]`, the subject name of the responder's certificate.
    ByName(Name),
    /// `[2]`, the SHA-1 hash of the responder's public key bits.
    ByKey(Asn1OctetString),
}

impl From<Name> for ResponderId {
    /// Variable time: branches only on the encoding structure.
    fn from(value: Name) -> Self {
        Self::ByName(value)
    }
}

impl DecodeInner for ResponderId {
    /// The identifier picks the alternative; any other is `UnexpectedTag`.
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        match reader.tag() {
            [0xa1] => reader.decode_explicit(context).map(Self::ByName),
            [0xa2] => reader.decode_explicit(context).map(Self::ByKey),
            _ => Err(Asn1Error::UnexpectedTag.into()),
        }
    }
}

impl Decode for ResponderId {}

impl EncodeContent for ResponderId {
    /// The contents under the alternative's identifier: the inner element.
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::ByName(inner) => inner.encoded_len(rules),
            Self::ByKey(inner) => inner.encoded_len(rules),
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::ByName(inner) => inner.encode_to_writer(rules, out),
            Self::ByKey(inner) => inner.encode_to_writer(rules, out),
        }
    }
}

impl EncodeTagged for ResponderId {}

impl Encode for ResponderId {
    /// Variable time: branches only on the encoding structure.
    fn encoded_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::ByName(inner) => Explicit::new(&[0xa1], inner).encoded_len(rules),
            Self::ByKey(inner) => Explicit::new(&[0xa2], inner).encoded_len(rules),
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::ByName(inner) => Explicit::new(&[0xa1], inner).encode_to_writer(rules, out),
            Self::ByKey(inner) => Explicit::new(&[0xa2], inner).encode_to_writer(rules, out),
        }
    }
}
