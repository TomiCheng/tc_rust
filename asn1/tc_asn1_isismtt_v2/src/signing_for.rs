//! Common PKI `SigningFor`, on whose behalf a procuration signs.
//!
//! ```text
//! SigningFor ::= CHOICE {
//!     thirdPerson GeneralName,
//!     certRef     IssuerSerial }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Decode, DecodeInner, DecodingContext, Encode, EncodeContent, EncodeTagged, EncodingOptions, tag,
};
use tc_asn1_x509_v2::attr::IssuerSerial;
use tc_asn1_x509_v2::name::GeneralName;

/// A third person by name, or by the issuer and serial of their certificate.
///
/// A CHOICE has no tag of its own, so this type does not implement `Tagged`.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum SigningFor {
    /// The third person's certificate.
    CertRef(IssuerSerial),
    /// The third person's name.
    ThirdPerson(GeneralName),
}

impl DecodeInner for SigningFor {
    /// The identifier picks the alternative; any other is `UnexpectedTag`.
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let value = match reader.tag() {
            tag::SEQUENCE => Self::CertRef(DecodeInner::decode_inner_from_reader(reader, context)?),
            _ => Self::ThirdPerson(DecodeInner::decode_inner_from_reader(reader, context)?),
        };
        Ok(value)
    }
}

impl Decode for SigningFor {}

impl EncodeContent for SigningFor {
    /// The contents under the alternative's identifier.
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::CertRef(inner) => inner.content_len(rules),
            Self::ThirdPerson(inner) => inner.content_len(rules),
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::CertRef(inner) => inner.encode_content_to_writer(rules, out),
            Self::ThirdPerson(inner) => inner.encode_content_to_writer(rules, out),
        }
    }
}

impl EncodeTagged for SigningFor {}

impl Encode for SigningFor {
    /// Variable time: branches only on the encoding structure.
    fn encoded_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::CertRef(inner) => inner.encoded_len(rules),
            Self::ThirdPerson(inner) => inner.encoded_len(rules),
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::CertRef(inner) => inner.encode_to_writer(rules, out),
            Self::ThirdPerson(inner) => inner.encode_to_writer(rules, out),
        }
    }
}
