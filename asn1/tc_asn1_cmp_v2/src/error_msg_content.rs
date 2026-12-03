//! RFC 4210 §5.3.21 `ErrorMsgContent`, the body of an error message.
//!
//! ```text
//! ErrorMsgContent ::= SEQUENCE {
//!     pKIStatusInfo PKIStatusInfo,
//!     errorCode     INTEGER     OPTIONAL,
//!     errorDetails  PKIFreeText OPTIONAL }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Integer, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};

use crate::{PkiFreeText, PkiStatusInfo};

/// The status, an implementation-specific code, and details.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct ErrorMsgContent {
    pki_status_info: PkiStatusInfo,
    error_code: Option<Asn1Integer>,
    error_details: Option<PkiFreeText>,
}

impl ErrorMsgContent {
    /// A status alone.
    /// Variable time: branches only on the encoding structure.
    pub fn new(pki_status_info: PkiStatusInfo) -> Self {
        Self {
            pki_status_info,
            error_code: None,
            error_details: None,
        }
    }

    /// Sets an implementation-specific code.
    /// Variable time: branches only on the encoding structure.
    pub fn with_error_code(mut self, error_code: Asn1Integer) -> Self {
        self.error_code = Some(error_code);
        self
    }

    /// Sets the details.
    /// Variable time: branches only on the encoding structure.
    pub fn with_error_details(mut self, error_details: PkiFreeText) -> Self {
        self.error_details = Some(error_details);
        self
    }

    /// Returns the status.
    /// Variable time: branches only on the encoding structure.
    pub fn pki_status_info(&self) -> &PkiStatusInfo {
        &self.pki_status_info
    }

    /// Returns the implementation-specific code, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn error_code(&self) -> Option<&Asn1Integer> {
        self.error_code.as_ref()
    }

    /// Returns the details, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn error_details(&self) -> Option<&PkiFreeText> {
        self.error_details.as_ref()
    }
}

impl DecodeContent for ErrorMsgContent {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let pki_status_info = fields.field(context)?;
        let error_code = fields.field_opt(context)?;
        let error_details = fields.field_opt(context)?;
        fields.finish()?;
        let value = Self {
            pki_status_info,
            error_code,
            error_details,
        };
        Ok(value)
    }
}

impl DecodeInner for ErrorMsgContent {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for ErrorMsgContent {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.pki_status_info.encoded_len(rules)
            + self.error_code.as_ref().map_or(0, |v| v.encoded_len(rules))
            + self
                .error_details
                .as_ref()
                .map_or(0, |v| v.encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.pki_status_info.encode_to_writer(rules, out)?;
        if let Some(v) = &self.error_code {
            v.encode_to_writer(rules, out)?;
        }
        if let Some(v) = &self.error_details {
            v.encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for ErrorMsgContent {}

impl Tagged for ErrorMsgContent {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for ErrorMsgContent {}

impl Encode for ErrorMsgContent {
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
