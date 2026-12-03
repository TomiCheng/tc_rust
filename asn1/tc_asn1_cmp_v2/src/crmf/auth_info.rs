//! RFC 4211 §4.1 `authInfo`, how a proof-of-possession input names its sender.
//!
//! ```text
//! authInfo CHOICE {
//!     sender       [0] GeneralName,
//!     publicKeyMAC PKMACValue }
//! ```
//!
//! `GeneralName` is a CHOICE, so its tag is explicit.

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Error, Decode, DecodeInner, DecodingContext, Encode, EncodeContent, EncodeTagged,
    EncodingOptions, Explicit, tag,
};
use tc_asn1_x509_v2::name::GeneralName;

use crate::crmf::PkMacValue;

/// The sender's authenticated name, or a MAC over the public key.
///
/// A CHOICE has no tag of its own, so this type does not implement `Tagged`.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum AuthInfo {
    /// `[0]`, a name from a currently valid certificate.
    Sender(GeneralName),
    /// A password-based MAC over the public key.
    PublicKeyMac(PkMacValue),
}

impl DecodeInner for AuthInfo {
    /// The identifier picks the alternative; any other is `UnexpectedTag`.
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let value = match reader.tag() {
            [0xa0] => Self::Sender(reader.decode_explicit(context)?),
            tag::SEQUENCE => {
                Self::PublicKeyMac(DecodeInner::decode_inner_from_reader(reader, context)?)
            }
            _ => return Err(Asn1Error::UnexpectedTag.into()),
        };
        Ok(value)
    }
}

impl Decode for AuthInfo {}

impl EncodeContent for AuthInfo {
    /// The contents under the alternative's identifier.
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::Sender(inner) => inner.encoded_len(rules),
            Self::PublicKeyMac(inner) => inner.content_len(rules),
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::Sender(inner) => inner.encode_to_writer(rules, out),
            Self::PublicKeyMac(inner) => inner.encode_content_to_writer(rules, out),
        }
    }
}

impl EncodeTagged for AuthInfo {}

impl Encode for AuthInfo {
    /// Variable time: branches only on the encoding structure.
    fn encoded_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::Sender(inner) => Explicit::new(&[0xa0], inner).encoded_len(rules),
            Self::PublicKeyMac(inner) => inner.encoded_len(rules),
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::Sender(inner) => Explicit::new(&[0xa0], inner).encode_to_writer(rules, out),
            Self::PublicKeyMac(inner) => inner.encode_to_writer(rules, out),
        }
    }
}
