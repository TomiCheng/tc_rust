//! RFC 4211 §4 `ProofOfPossession`, proof that the requester holds the private key.
//!
//! ```text
//! ProofOfPossession ::= CHOICE {
//!     raVerified      [0] NULL,
//!     signature       [1] POPOSigningKey,
//!     keyEncipherment [2] POPOPrivKey,
//!     keyAgreement    [3] POPOPrivKey }
//! ```
//!
//! The module uses implicit tags; `POPOPrivKey` is a CHOICE, so `[2]` and `[3]`
//! are explicit.

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Error, Decode, DecodeInner, DecodingContext, Encode, EncodeContent, EncodeTagged,
    EncodingOptions, Explicit, Implicit,
};

use crate::crmf::{PopoPrivKey, PopoSigningKey};

/// Verified by an RA, a signature, or a proof for an encryption or agreement key.
///
/// A CHOICE has no tag of its own, so this type does not implement `Tagged`.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
// Keep every alternative inline as part of the public value API, without an extra allocation.
#[allow(clippy::large_enum_variant)]
pub enum ProofOfPossession {
    /// `[0]`, an RA already verified possession.
    RaVerified,
    /// `[1]`, a signature with the key.
    Signature(PopoSigningKey),
    /// `[2]`, for an encryption key.
    KeyEncipherment(PopoPrivKey),
    /// `[3]`, for a key agreement key.
    KeyAgreement(PopoPrivKey),
}

impl DecodeInner for ProofOfPossession {
    /// The identifier picks the alternative; any other is `UnexpectedTag`.
    /// A NULL alternative with contents is `MalformedValue`.
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let value = match reader.tag() {
            [0x80] => {
                if reader.length() != Some(tc_asn1_v2::Asn1Length::Definite(0)) {
                    return Err(Asn1Error::MalformedValue.into());
                }
                if context.is_der() && !reader.is_der_length() {
                    return Err(Asn1Error::NotDer.into());
                }
                Self::RaVerified
            }
            [0xa1] => Self::Signature(reader.decode_contents(context)?),
            [0xa2] => Self::KeyEncipherment(reader.decode_explicit(context)?),
            [0xa3] => Self::KeyAgreement(reader.decode_explicit(context)?),
            _ => return Err(Asn1Error::UnexpectedTag.into()),
        };
        Ok(value)
    }
}

impl Decode for ProofOfPossession {}

impl EncodeContent for ProofOfPossession {
    /// The contents under the alternative's identifier.
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::RaVerified => 0,
            Self::Signature(inner) => inner.content_len(rules),
            Self::KeyEncipherment(inner) => inner.encoded_len(rules),
            Self::KeyAgreement(inner) => inner.encoded_len(rules),
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::RaVerified => Ok(()),
            Self::Signature(inner) => inner.encode_content_to_writer(rules, out),
            Self::KeyEncipherment(inner) => inner.encode_to_writer(rules, out),
            Self::KeyAgreement(inner) => inner.encode_to_writer(rules, out),
        }
    }
}

impl EncodeTagged for ProofOfPossession {}

impl Encode for ProofOfPossession {
    /// Variable time: branches only on the encoding structure.
    fn encoded_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::RaVerified => 2,
            Self::Signature(inner) => Implicit::new(&[0xa1], inner).encoded_len(rules),
            Self::KeyEncipherment(inner) => Explicit::new(&[0xa2], inner).encoded_len(rules),
            Self::KeyAgreement(inner) => Explicit::new(&[0xa3], inner).encoded_len(rules),
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::RaVerified => out.primitive(&[0x80], tc_asn1_v2::Asn1Length::Definite(0)),
            Self::Signature(inner) => Implicit::new(&[0xa1], inner).encode_to_writer(rules, out),
            Self::KeyEncipherment(inner) => {
                Explicit::new(&[0xa2], inner).encode_to_writer(rules, out)
            }
            Self::KeyAgreement(inner) => Explicit::new(&[0xa3], inner).encode_to_writer(rules, out),
        }
    }
}
