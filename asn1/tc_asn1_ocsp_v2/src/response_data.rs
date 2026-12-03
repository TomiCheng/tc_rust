//! RFC 6960 §4.2.1 `ResponseData`, the signed part of a basic response.
//!
//! ```text
//! ResponseData ::= SEQUENCE {
//!     version            [0] EXPLICIT Version DEFAULT v1,
//!     responderID            ResponderID,
//!     producedAt             GeneralizedTime,
//!     responses              SEQUENCE OF SingleResponse,
//!     responseExtensions [1] EXPLICIT Extensions OPTIONAL }
//! ```
//!
//! A version written as its default v1 is kept and written back, as Bouncy
//! Castle does, so a signature over the encoding still verifies.

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use std::vec::Vec;

use tc_asn1_v2::{
    Asn1GeneralizedTime, Asn1Integer, Asn1SequenceOf, Decode, DecodeContent, DecodeInner,
    DecodingContext, Encode, EncodeContent, EncodeTagged, EncodingOptions, Explicit, Tagged, tag,
};
use tc_asn1_x509_v2::ext::Extensions;

use crate::{ResponderId, SingleResponse};

/// Who responds, when the response was signed, one response per certificate,
/// and extensions such as the nonce echoed back.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct ResponseData {
    version: Option<Asn1Integer>,
    responder_id: ResponderId,
    produced_at: Asn1GeneralizedTime,
    responses: Asn1SequenceOf<SingleResponse>,
    response_extensions: Option<Extensions>,
}

impl ResponseData {
    /// The responder, the signing time and the responses, as version 1 without
    /// extensions.
    /// Variable time: branches only on the encoding structure.
    pub fn new(
        responder_id: ResponderId,
        produced_at: Asn1GeneralizedTime,
        responses: Vec<SingleResponse>,
    ) -> Self {
        Self {
            version: None,
            responder_id,
            produced_at,
            responses: Asn1SequenceOf::new(responses),
            response_extensions: None,
        }
    }

    /// Writes the version, even v1 (0), which is otherwise omitted.
    /// Variable time: branches only on the encoding structure.
    pub fn with_version(mut self, version: Asn1Integer) -> Self {
        self.version = Some(version);
        self
    }

    /// Sets the extensions of the whole response, such as the nonce.
    /// Variable time: branches only on the encoding structure.
    pub fn with_response_extensions(mut self, response_extensions: Extensions) -> Self {
        self.response_extensions = Some(response_extensions);
        self
    }

    /// Returns the version, v1 (0) when absent.
    /// Variable time: branches only on the encoding structure.
    pub fn version(&self) -> Asn1Integer {
        self.version.clone().unwrap_or_else(|| 0.into())
    }

    /// Returns the responder.
    /// Variable time: branches only on the encoding structure.
    pub fn responder_id(&self) -> &ResponderId {
        &self.responder_id
    }

    /// Returns when the response was signed.
    /// Variable time: branches only on the encoding structure.
    pub fn produced_at(&self) -> &Asn1GeneralizedTime {
        &self.produced_at
    }

    /// Returns the responses in order.
    /// Variable time: branches only on the encoding structure.
    pub fn responses(&self) -> &[SingleResponse] {
        self.responses.elements()
    }

    /// Returns the extensions of the whole response, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn response_extensions(&self) -> Option<&Extensions> {
        self.response_extensions.as_ref()
    }
}

impl DecodeContent for ResponseData {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let version = fields.field_explicit_opt::<Asn1Integer>([0xa0], context)?;
        let responder_id = fields.field(context)?;
        let produced_at = fields.field(context)?;
        let responses = fields.field(context)?;
        let response_extensions = fields.field_explicit_opt::<Extensions>([0xa1], context)?;
        fields.finish()?;
        let value = Self {
            version,
            responder_id,
            produced_at,
            responses,
            response_extensions,
        };
        Ok(value)
    }
}

impl DecodeInner for ResponseData {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for ResponseData {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.version
            .as_ref()
            .map_or(0, |v| Explicit::new(&[0xa0], v).encoded_len(rules))
            + self.responder_id.encoded_len(rules)
            + self.produced_at.encoded_len(rules)
            + self.responses.encoded_len(rules)
            + self
                .response_extensions
                .as_ref()
                .map_or(0, |v| Explicit::new(&[0xa1], v).encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        if let Some(v) = &self.version {
            Explicit::new(&[0xa0], v).encode_to_writer(rules, out)?;
        }
        self.responder_id.encode_to_writer(rules, out)?;
        self.produced_at.encode_to_writer(rules, out)?;
        self.responses.encode_to_writer(rules, out)?;
        if let Some(v) = &self.response_extensions {
            Explicit::new(&[0xa1], v).encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for ResponseData {}

impl Tagged for ResponseData {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for ResponseData {}

impl Encode for ResponseData {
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
