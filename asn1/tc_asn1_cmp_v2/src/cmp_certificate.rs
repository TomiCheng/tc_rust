//! RFC 4210 §5.1 `CMPCertificate`, a certificate in a CMP message.
//!
//! ```text
//! CMPCertificate ::= CHOICE {
//!     x509v3PKCert Certificate,
//!     otherCert    [tag] EXPLICIT ANY DEFINED BY tag }
//! ```
//!
//! Bouncy Castle accepts any context-specific explicit tag for another
//! certificate format and keeps it as found; so does this type.

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Any, Asn1Error, Decode, DecodeInner, DecodingContext, Encode, EncodeContent, EncodeTagged,
    EncodingOptions, tag,
};
use tc_asn1_x509_v2::cert::Certificate;

/// An X.509 certificate, or a certificate of another format under a context tag.
///
/// A CHOICE has no tag of its own, so this type does not implement `Tagged`.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
// Keep every alternative inline as part of the public value API, without an extra allocation.
#[allow(clippy::large_enum_variant)]
pub enum CmpCertificate {
    /// An X.509 certificate.
    X509v3PkCert(Certificate),
    /// Another format, the whole `[n] EXPLICIT` element kept as found.
    OtherCert(Asn1Any),
}

impl DecodeInner for CmpCertificate {
    /// The identifier picks the alternative; any other is `UnexpectedTag`.
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let value = match reader.tag() {
            tag::SEQUENCE => {
                Self::X509v3PkCert(DecodeInner::decode_inner_from_reader(reader, context)?)
            }
            [tag] if tag & 0xe0 == 0xa0 => {
                Self::OtherCert(DecodeInner::decode_inner_from_reader(reader, context)?)
            }
            _ => return Err(Asn1Error::UnexpectedTag.into()),
        };
        Ok(value)
    }
}

impl Decode for CmpCertificate {}

impl EncodeContent for CmpCertificate {
    /// The contents under the alternative's identifier.
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::X509v3PkCert(inner) => inner.content_len(rules),
            Self::OtherCert(inner) => inner.content_len(rules),
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::X509v3PkCert(inner) => inner.encode_content_to_writer(rules, out),
            Self::OtherCert(inner) => inner.encode_content_to_writer(rules, out),
        }
    }
}

impl EncodeTagged for CmpCertificate {}

impl Encode for CmpCertificate {
    /// Variable time: branches only on the encoding structure.
    fn encoded_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::X509v3PkCert(inner) => inner.encoded_len(rules),
            Self::OtherCert(inner) => inner.encoded_len(rules),
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::X509v3PkCert(inner) => inner.encode_to_writer(rules, out),
            Self::OtherCert(inner) => inner.encode_to_writer(rules, out),
        }
    }
}
