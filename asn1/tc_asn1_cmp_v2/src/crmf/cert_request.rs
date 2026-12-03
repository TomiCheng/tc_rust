//! RFC 4211 §5 `CertRequest`, one certificate request.
//!
//! ```text
//! CertRequest ::= SEQUENCE {
//!     certReqId    INTEGER,       -- ID for matching request and reply
//!     certTemplate CertTemplate,  -- Selected fields of cert to be issued
//!     controls     Controls OPTIONAL } -- Attributes affecting issuance
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Integer, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};

use crate::crmf::{CertTemplate, Controls};

/// A request identifier, the certificate asked for, and controls.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct CertRequest {
    cert_req_id: Asn1Integer,
    cert_template: CertTemplate,
    controls: Option<Controls>,
}

impl CertRequest {
    /// The identifier and template, without controls.
    /// Variable time: branches only on the encoding structure.
    pub fn new(cert_req_id: Asn1Integer, cert_template: CertTemplate) -> Self {
        Self {
            cert_req_id,
            cert_template,
            controls: None,
        }
    }

    /// Sets the controls.
    /// Variable time: branches only on the encoding structure.
    pub fn with_controls(mut self, controls: Controls) -> Self {
        self.controls = Some(controls);
        self
    }

    /// Returns the identifier that pairs the request with its reply.
    /// Variable time: branches only on the encoding structure.
    pub fn cert_req_id(&self) -> &Asn1Integer {
        &self.cert_req_id
    }

    /// Returns the certificate asked for.
    /// Variable time: branches only on the encoding structure.
    pub fn cert_template(&self) -> &CertTemplate {
        &self.cert_template
    }

    /// Returns the controls, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn controls(&self) -> Option<&Controls> {
        self.controls.as_ref()
    }
}

impl DecodeContent for CertRequest {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let cert_req_id = fields.field(context)?;
        let cert_template = fields.field(context)?;
        let controls = fields.field_opt(context)?;
        fields.finish()?;
        let value = Self {
            cert_req_id,
            cert_template,
            controls,
        };
        Ok(value)
    }
}

impl DecodeInner for CertRequest {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for CertRequest {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.cert_req_id.encoded_len(rules)
            + self.cert_template.encoded_len(rules)
            + self.controls.as_ref().map_or(0, |v| v.encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.cert_req_id.encode_to_writer(rules, out)?;
        self.cert_template.encode_to_writer(rules, out)?;
        if let Some(v) = &self.controls {
            v.encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for CertRequest {}

impl Tagged for CertRequest {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for CertRequest {}

impl Encode for CertRequest {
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
