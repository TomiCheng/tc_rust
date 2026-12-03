//! RFC 9480 §2.16 `CertReqTemplateContent`, the certificate request template a CA
//! offers.
//!
//! ```text
//! CertReqTemplateContent ::= SEQUENCE {
//!     certTemplate CertTemplate,
//!     keySpec      Controls OPTIONAL }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent, EncodeTagged,
    EncodingOptions, Tagged, tag,
};

use crate::crmf::{CertTemplate, Controls};

/// The fields to request and, optionally, the key types to use.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct CertReqTemplateContent {
    cert_template: CertTemplate,
    key_spec: Option<Controls>,
}

impl CertReqTemplateContent {
    /// The template, without a key specification.
    /// Variable time: branches only on the encoding structure.
    pub fn new(cert_template: CertTemplate) -> Self {
        Self {
            cert_template,
            key_spec: None,
        }
    }

    /// Sets the key specification.
    /// Variable time: branches only on the encoding structure.
    pub fn with_key_spec(mut self, key_spec: Controls) -> Self {
        self.key_spec = Some(key_spec);
        self
    }

    /// Returns the template.
    /// Variable time: branches only on the encoding structure.
    pub fn cert_template(&self) -> &CertTemplate {
        &self.cert_template
    }

    /// Returns the key specification, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn key_spec(&self) -> Option<&Controls> {
        self.key_spec.as_ref()
    }
}

impl DecodeContent for CertReqTemplateContent {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let cert_template = fields.field(context)?;
        let key_spec = fields.field_opt(context)?;
        fields.finish()?;
        let value = Self {
            cert_template,
            key_spec,
        };
        Ok(value)
    }
}

impl DecodeInner for CertReqTemplateContent {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for CertReqTemplateContent {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.cert_template.encoded_len(rules)
            + self.key_spec.as_ref().map_or(0, |v| v.encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.cert_template.encode_to_writer(rules, out)?;
        if let Some(v) = &self.key_spec {
            v.encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for CertReqTemplateContent {}

impl Tagged for CertReqTemplateContent {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for CertReqTemplateContent {}

impl Encode for CertReqTemplateContent {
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
