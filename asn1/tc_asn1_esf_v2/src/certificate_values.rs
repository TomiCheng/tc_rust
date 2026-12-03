//! RFC 5126 §6.3.3 `CertificateValues`, the value of the certificate-values
//! attribute.
//!
//! ```text
//! CertificateValues ::= SEQUENCE OF Certificate
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use std::vec::Vec;

use tc_asn1_v2::{
    Asn1SequenceOf, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};
use tc_asn1_x509_v2::cert::Certificate;

/// The certificates used to validate the signature.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct CertificateValues {
    certificates: Asn1SequenceOf<Certificate>,
}

impl CertificateValues {
    /// The elements, in order.
    /// Variable time: branches only on the encoding structure.
    pub fn new(elements: Vec<Certificate>) -> Self {
        Self {
            certificates: Asn1SequenceOf::new(elements),
        }
    }

    /// Returns the elements in order.
    /// Variable time: branches only on the encoding structure.
    pub fn certificates(&self) -> &[Certificate] {
        self.certificates.elements()
    }
}

impl DecodeContent for CertificateValues {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let certificates = Asn1SequenceOf::decode_content_from_reader(reader, context)?;
        Ok(Self { certificates })
    }
}

impl DecodeInner for CertificateValues {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for CertificateValues {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.certificates.content_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.certificates.encode_content_to_writer(rules, out)
    }
}

impl Decode for CertificateValues {}

impl Tagged for CertificateValues {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for CertificateValues {}

impl Encode for CertificateValues {
    /// Variable time: branches only on the encoding structure.
    fn encoded_len(&self, rules: &EncodingOptions) -> u64 {
        self.encoded_len_tagged(Self::TAG, rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.encode_tagged_to_writer(Self::TAG, rules, out)
    }
}
