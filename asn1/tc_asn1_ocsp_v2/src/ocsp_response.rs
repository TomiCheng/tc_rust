//! RFC 6960 §4.2.1 `OCSPResponse`.
//!
//! ```text
//! OCSPResponse ::= SEQUENCE {
//!     responseStatus OCSPResponseStatus,
//!     responseBytes  [0] EXPLICIT ResponseBytes OPTIONAL }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent, EncodeTagged,
    EncodingOptions, Explicit, Tagged, tag,
};

use crate::{OcspResponseStatus, ResponseBytes};

/// The status of the request and, when it succeeded, the response.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct OcspResponse {
    response_status: OcspResponseStatus,
    response_bytes: Option<ResponseBytes>,
}

impl OcspResponse {
    /// A status without a response, as an error status is sent.
    /// Variable time: branches only on the encoding structure.
    pub fn new(response_status: OcspResponseStatus) -> Self {
        Self {
            response_status,
            response_bytes: None,
        }
    }

    /// Sets the response, which a successful status carries.
    /// Variable time: branches only on the encoding structure.
    pub fn with_response_bytes(mut self, response_bytes: ResponseBytes) -> Self {
        self.response_bytes = Some(response_bytes);
        self
    }

    /// Returns the status of the request.
    /// Variable time: branches only on the encoding structure.
    pub fn response_status(&self) -> &OcspResponseStatus {
        &self.response_status
    }

    /// Returns the response, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn response_bytes(&self) -> Option<&ResponseBytes> {
        self.response_bytes.as_ref()
    }
}

impl DecodeContent for OcspResponse {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let response_status = fields.field(context)?;
        let response_bytes = fields.field_explicit_opt::<ResponseBytes>([0xa0], context)?;
        fields.finish()?;
        let value = Self {
            response_status,
            response_bytes,
        };
        Ok(value)
    }
}

impl DecodeInner for OcspResponse {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for OcspResponse {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.response_status.encoded_len(rules)
            + self
                .response_bytes
                .as_ref()
                .map_or(0, |v| Explicit::new(&[0xa0], v).encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.response_status.encode_to_writer(rules, out)?;
        if let Some(v) = &self.response_bytes {
            Explicit::new(&[0xa0], v).encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for OcspResponse {}

impl Tagged for OcspResponse {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for OcspResponse {}

impl Encode for OcspResponse {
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
