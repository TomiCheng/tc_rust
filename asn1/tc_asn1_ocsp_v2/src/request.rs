//! RFC 6960 §4.1.1 `Request`, one certificate whose status is asked.
//!
//! ```text
//! Request ::= SEQUENCE {
//!     reqCert                 CertID,
//!     singleRequestExtensions [0] EXPLICIT Extensions OPTIONAL }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent, EncodeTagged,
    EncodingOptions, Explicit, Tagged, tag,
};
use tc_asn1_x509_v2::ext::Extensions;

use crate::CertId;

/// The certificate asked about, with extensions for this one request.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Request {
    req_cert: CertId,
    single_request_extensions: Option<Extensions>,
}

impl Request {
    /// The certificate asked about, without extensions.
    /// Variable time: branches only on the encoding structure.
    pub fn new(req_cert: CertId) -> Self {
        Self {
            req_cert,
            single_request_extensions: None,
        }
    }

    /// Sets the extensions of this request, such as a service locator.
    /// Variable time: branches only on the encoding structure.
    pub fn with_single_request_extensions(mut self, single_request_extensions: Extensions) -> Self {
        self.single_request_extensions = Some(single_request_extensions);
        self
    }

    /// Returns the certificate asked about.
    /// Variable time: branches only on the encoding structure.
    pub fn req_cert(&self) -> &CertId {
        &self.req_cert
    }

    /// Returns the extensions of this request, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn single_request_extensions(&self) -> Option<&Extensions> {
        self.single_request_extensions.as_ref()
    }
}

impl DecodeContent for Request {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let req_cert = fields.field(context)?;
        let single_request_extensions = fields.field_explicit_opt::<Extensions>([0xa0], context)?;
        fields.finish()?;
        let value = Self {
            req_cert,
            single_request_extensions,
        };
        Ok(value)
    }
}

impl DecodeInner for Request {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for Request {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.req_cert.encoded_len(rules)
            + self
                .single_request_extensions
                .as_ref()
                .map_or(0, |v| Explicit::new(&[0xa0], v).encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.req_cert.encode_to_writer(rules, out)?;
        if let Some(v) = &self.single_request_extensions {
            Explicit::new(&[0xa0], v).encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for Request {}

impl Tagged for Request {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for Request {}

impl Encode for Request {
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
