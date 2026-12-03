//! RFC 4210 §5.3.4 `CertOrEncCert`, an issued certificate, plain or encrypted.
//!
//! ```text
//! CertOrEncCert ::= CHOICE {
//!     certificate   [0] CMPCertificate,
//!     encryptedCert [1] EncryptedKey }
//! ```
//!
//! The module uses explicit tags.

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Error, Decode, DecodeInner, DecodingContext, Encode, EncodeContent, EncodeTagged,
    EncodingOptions, Explicit,
};

use crate::CmpCertificate;
use crate::crmf::EncryptedKey;

/// The certificate, or the certificate encrypted for the requester.
///
/// A CHOICE has no tag of its own, so this type does not implement `Tagged`.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
// Keep every alternative inline as part of the public value API, without an extra allocation.
#[allow(clippy::large_enum_variant)]
pub enum CertOrEncCert {
    /// `[0]`, the certificate.
    Certificate(CmpCertificate),
    /// `[1]`, the certificate encrypted, to prove possession of a decryption key.
    EncryptedCert(EncryptedKey),
}

impl DecodeInner for CertOrEncCert {
    /// The identifier picks the alternative; any other is `UnexpectedTag`.
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let value = match reader.tag() {
            [0xa0] => Self::Certificate(reader.decode_explicit(context)?),
            [0xa1] => Self::EncryptedCert(reader.decode_explicit(context)?),
            _ => return Err(Asn1Error::UnexpectedTag.into()),
        };
        Ok(value)
    }
}

impl Decode for CertOrEncCert {}

impl EncodeContent for CertOrEncCert {
    /// The contents under the alternative's identifier.
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::Certificate(inner) => inner.encoded_len(rules),
            Self::EncryptedCert(inner) => inner.encoded_len(rules),
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::Certificate(inner) => inner.encode_to_writer(rules, out),
            Self::EncryptedCert(inner) => inner.encode_to_writer(rules, out),
        }
    }
}

impl EncodeTagged for CertOrEncCert {}

impl Encode for CertOrEncCert {
    /// Variable time: branches only on the encoding structure.
    fn encoded_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::Certificate(inner) => Explicit::new(&[0xa0], inner).encoded_len(rules),
            Self::EncryptedCert(inner) => Explicit::new(&[0xa1], inner).encoded_len(rules),
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::Certificate(inner) => Explicit::new(&[0xa0], inner).encode_to_writer(rules, out),
            Self::EncryptedCert(inner) => {
                Explicit::new(&[0xa1], inner).encode_to_writer(rules, out)
            }
        }
    }
}
