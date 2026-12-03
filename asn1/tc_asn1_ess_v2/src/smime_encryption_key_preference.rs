//! RFC 8551 §2.5.3 `SMIMEEncryptionKeyPreference`, the value of the
//! encrypKeyPref attribute: which certificate to encrypt to.
//!
//! ```text
//! SMIMEEncryptionKeyPreference ::= CHOICE {
//!     issuerAndSerialNumber   [0] IssuerAndSerialNumber,
//!     receipentKeyId          [1] RecipientKeyIdentifier,
//!     subjectAltKeyIdentifier [2] SubjectKeyIdentifier }
//! ```
//!
//! The module uses implicit tags.

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_cms_v2::recipient::RecipientKeyIdentifier;
use tc_asn1_cms_v2::signed::IssuerAndSerialNumber;
use tc_asn1_v2::{
    Asn1Error, Decode, DecodeInner, DecodingContext, Encode, EncodeContent, EncodeTagged,
    EncodingOptions, Implicit,
};
use tc_asn1_x509_v2::ext::SubjectKeyIdentifier;

/// The certificate the sender prefers to be encrypted to.
///
/// A CHOICE has no tag of its own, so this type does not implement `Tagged`.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum SmimeEncryptionKeyPreference {
    /// `[0]`, by issuer and serial number.
    IssuerAndSerialNumber(IssuerAndSerialNumber),
    /// `[1]`, by subject key identifier with an optional date.
    RecipientKeyId(RecipientKeyIdentifier),
    /// `[2]`, by a subject key identifier not in the signer's certificate.
    SubjectAltKeyIdentifier(SubjectKeyIdentifier),
}

impl DecodeInner for SmimeEncryptionKeyPreference {
    /// The identifier picks the alternative; any other is `UnexpectedTag`.
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let preference = match reader.tag() {
            [0xa0] => Self::IssuerAndSerialNumber(reader.decode_contents(context)?),
            [0xa1] => Self::RecipientKeyId(reader.decode_contents(context)?),
            [0x82] => Self::SubjectAltKeyIdentifier(reader.decode_contents(context)?),
            _ => return Err(Asn1Error::UnexpectedTag.into()),
        };
        Ok(preference)
    }
}

impl Decode for SmimeEncryptionKeyPreference {}

impl EncodeContent for SmimeEncryptionKeyPreference {
    /// The contents under the alternative's identifier.
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::IssuerAndSerialNumber(inner) => inner.content_len(rules),
            Self::RecipientKeyId(inner) => inner.content_len(rules),
            Self::SubjectAltKeyIdentifier(inner) => inner.content_len(rules),
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::IssuerAndSerialNumber(inner) => inner.encode_content_to_writer(rules, out),
            Self::RecipientKeyId(inner) => inner.encode_content_to_writer(rules, out),
            Self::SubjectAltKeyIdentifier(inner) => inner.encode_content_to_writer(rules, out),
        }
    }
}

impl EncodeTagged for SmimeEncryptionKeyPreference {}

impl Encode for SmimeEncryptionKeyPreference {
    /// Variable time: branches only on the encoding structure.
    fn encoded_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::IssuerAndSerialNumber(inner) => Implicit::new(&[0xa0], inner).encoded_len(rules),
            Self::RecipientKeyId(inner) => Implicit::new(&[0xa1], inner).encoded_len(rules),
            Self::SubjectAltKeyIdentifier(inner) => {
                Implicit::new(&[0x82], inner).encoded_len(rules)
            }
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::IssuerAndSerialNumber(inner) => {
                Implicit::new(&[0xa0], inner).encode_to_writer(rules, out)
            }
            Self::RecipientKeyId(inner) => {
                Implicit::new(&[0xa1], inner).encode_to_writer(rules, out)
            }
            Self::SubjectAltKeyIdentifier(inner) => {
                Implicit::new(&[0x82], inner).encode_to_writer(rules, out)
            }
        }
    }
}
