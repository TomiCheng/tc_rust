//! Common PKI `RequestedCertificate`, the value of the requestedCertificate OCSP
//! extension.
//!
//! ```text
//! RequestedCertificate ::= CHOICE {
//!     certificate          Certificate,
//!     publicKeyCertificate [0] EXPLICIT OCTET STRING,
//!     attributeCertificate [1] EXPLICIT OCTET STRING }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Error, Asn1OctetString, Decode, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Explicit, tag,
};
use tc_asn1_x509_v2::cert::Certificate;

/// The certificate itself, or the encoding of a public key or attribute certificate.
///
/// A CHOICE has no tag of its own, so this type does not implement `Tagged`.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
// Keep every alternative inline as part of the public value API, without an extra allocation.
#[allow(clippy::large_enum_variant)]
pub enum RequestedCertificate {
    /// An X.509 certificate.
    Certificate(Certificate),
    /// `[0]`, an encoded public key certificate.
    PublicKeyCertificate(Asn1OctetString),
    /// `[1]`, an encoded attribute certificate.
    AttributeCertificate(Asn1OctetString),
}

impl DecodeInner for RequestedCertificate {
    /// The identifier picks the alternative; any other is `UnexpectedTag`.
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        match reader.tag() {
            tag::SEQUENCE => {
                Certificate::decode_inner_from_reader(reader, context).map(Self::Certificate)
            }
            [0xa0] => reader
                .decode_explicit(context)
                .map(Self::PublicKeyCertificate),
            [0xa1] => reader
                .decode_explicit(context)
                .map(Self::AttributeCertificate),
            _ => Err(Asn1Error::UnexpectedTag.into()),
        }
    }
}

impl Decode for RequestedCertificate {}

impl EncodeContent for RequestedCertificate {
    /// The contents under the alternative's identifier.
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::Certificate(inner) => inner.content_len(rules),
            Self::PublicKeyCertificate(inner) => inner.encoded_len(rules),
            Self::AttributeCertificate(inner) => inner.encoded_len(rules),
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::Certificate(inner) => inner.encode_content_to_writer(rules, out),
            Self::PublicKeyCertificate(inner) => inner.encode_to_writer(rules, out),
            Self::AttributeCertificate(inner) => inner.encode_to_writer(rules, out),
        }
    }
}

impl EncodeTagged for RequestedCertificate {}

impl Encode for RequestedCertificate {
    /// Variable time: branches only on the encoding structure.
    fn encoded_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::Certificate(inner) => inner.encoded_len(rules),
            Self::PublicKeyCertificate(inner) => Explicit::new(&[0xa0], inner).encoded_len(rules),
            Self::AttributeCertificate(inner) => Explicit::new(&[0xa1], inner).encoded_len(rules),
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::Certificate(inner) => inner.encode_to_writer(rules, out),
            Self::PublicKeyCertificate(inner) => {
                Explicit::new(&[0xa0], inner).encode_to_writer(rules, out)
            }
            Self::AttributeCertificate(inner) => {
                Explicit::new(&[0xa1], inner).encode_to_writer(rules, out)
            }
        }
    }
}
