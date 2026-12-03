//! RFC 4211 §6.4 `PKIArchiveOptions`, the value of the pkiArchiveOptions control.
//!
//! ```text
//! PKIArchiveOptions ::= CHOICE {
//!     encryptedPrivKey     [0] EncryptedKey,
//!     keyGenParameters     [1] KeyGenParameters,
//!     archiveRemGenPrivKey [2] BOOLEAN }
//! KeyGenParameters ::= OCTET STRING
//! ```
//!
//! The module uses implicit tags; a CHOICE under a tag is still explicit.

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Boolean, Asn1Error, Asn1OctetString, Decode, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Explicit, Implicit,
};

use crate::crmf::EncryptedKey;

/// What the CA should archive: an encrypted key, parameters to regenerate it,
/// or whether to archive a key it generates.
///
/// A CHOICE has no tag of its own, so this type does not implement `Tagged`.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
// Keep every alternative inline as part of the public value API, without an extra allocation.
#[allow(clippy::large_enum_variant)]
pub enum PkiArchiveOptions {
    /// `[0]`, the private key itself, encrypted.
    EncryptedPrivKey(EncryptedKey),
    /// `[1]`, parameters to regenerate the key.
    KeyGenParameters(Asn1OctetString),
    /// `[2]`, whether to archive a key the CA generates.
    ArchiveRemGenPrivKey(Asn1Boolean),
}

impl DecodeInner for PkiArchiveOptions {
    /// The identifier picks the alternative; any other is `UnexpectedTag`.
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let value = match reader.tag() {
            [0xa0] => Self::EncryptedPrivKey(reader.decode_explicit(context)?),
            [0x81] => Self::KeyGenParameters(reader.decode_contents(context)?),
            [0x82] => Self::ArchiveRemGenPrivKey(reader.decode_contents(context)?),
            _ => return Err(Asn1Error::UnexpectedTag.into()),
        };
        Ok(value)
    }
}

impl Decode for PkiArchiveOptions {}

impl EncodeContent for PkiArchiveOptions {
    /// The contents under the alternative's identifier.
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::EncryptedPrivKey(inner) => inner.encoded_len(rules),
            Self::KeyGenParameters(inner) => inner.content_len(rules),
            Self::ArchiveRemGenPrivKey(inner) => inner.content_len(rules),
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::EncryptedPrivKey(inner) => inner.encode_to_writer(rules, out),
            Self::KeyGenParameters(inner) => inner.encode_content_to_writer(rules, out),
            Self::ArchiveRemGenPrivKey(inner) => inner.encode_content_to_writer(rules, out),
        }
    }
}

impl EncodeTagged for PkiArchiveOptions {}

impl Encode for PkiArchiveOptions {
    /// Variable time: branches only on the encoding structure.
    fn encoded_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::EncryptedPrivKey(inner) => Explicit::new(&[0xa0], inner).encoded_len(rules),
            Self::KeyGenParameters(inner) => Implicit::new(&[0x81], inner).encoded_len(rules),
            Self::ArchiveRemGenPrivKey(inner) => Implicit::new(&[0x82], inner).encoded_len(rules),
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::EncryptedPrivKey(inner) => {
                Explicit::new(&[0xa0], inner).encode_to_writer(rules, out)
            }
            Self::KeyGenParameters(inner) => {
                Implicit::new(&[0x81], inner).encode_to_writer(rules, out)
            }
            Self::ArchiveRemGenPrivKey(inner) => {
                Implicit::new(&[0x82], inner).encode_to_writer(rules, out)
            }
        }
    }
}
