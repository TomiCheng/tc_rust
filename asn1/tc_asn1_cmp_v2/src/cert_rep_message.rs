//! RFC 4210 §5.3.4 `CertRepMessage`, the body of a certificate response.
//!
//! ```text
//! CertRepMessage ::= SEQUENCE {
//!     caPubs   [1] SEQUENCE SIZE (1..MAX) OF CMPCertificate OPTIONAL,
//!     response SEQUENCE OF CertResponse }
//! ```
//!
//! The module uses explicit tags.

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use std::vec::Vec;

use tc_asn1_v2::{
    Asn1SequenceOf, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Explicit, Tagged, tag,
};

use crate::{CertResponse, CmpCertificate};

/// CA certificates to trust and one response per request.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct CertRepMessage {
    ca_pubs: Option<Asn1SequenceOf<CmpCertificate>>,
    response: Asn1SequenceOf<CertResponse>,
}

impl CertRepMessage {
    /// The responses, without CA certificates.
    /// Variable time: branches only on the encoding structure.
    pub fn new(response: Vec<CertResponse>) -> Self {
        Self {
            ca_pubs: None,
            response: Asn1SequenceOf::new(response),
        }
    }

    /// Sets CA certificates for the requester to trust.
    /// Variable time: branches only on the encoding structure.
    pub fn with_ca_pubs(mut self, ca_pubs: Vec<CmpCertificate>) -> Self {
        self.ca_pubs = Some(Asn1SequenceOf::new(ca_pubs));
        self
    }

    /// Returns the CA certificates, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn ca_pubs(&self) -> Option<&[CmpCertificate]> {
        self.ca_pubs.as_ref().map(Asn1SequenceOf::elements)
    }

    /// Returns the responses in order.
    /// Variable time: branches only on the encoding structure.
    pub fn response(&self) -> &[CertResponse] {
        self.response.elements()
    }
}

impl DecodeContent for CertRepMessage {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let ca_pubs =
            fields.field_explicit_opt::<Asn1SequenceOf<CmpCertificate>>([0xa1], context)?;
        let response = fields.field(context)?;
        fields.finish()?;
        let value = Self { ca_pubs, response };
        Ok(value)
    }
}

impl DecodeInner for CertRepMessage {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for CertRepMessage {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.ca_pubs
            .as_ref()
            .map_or(0, |v| Explicit::new(&[0xa1], v).encoded_len(rules))
            + self.response.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        if let Some(v) = &self.ca_pubs {
            Explicit::new(&[0xa1], v).encode_to_writer(rules, out)?;
        }
        self.response.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for CertRepMessage {}

impl Tagged for CertRepMessage {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for CertRepMessage {}

impl Encode for CertRepMessage {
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
