//! RFC 4210 §5.2.3 `PKIStatusInfo`, the status of a CMP or time-stamp
//! response.
//!
//! ```text
//! PKIStatusInfo ::= SEQUENCE {
//!     status       PKIStatus,
//!     statusString PKIFreeText    OPTIONAL,
//!     failInfo     PKIFailureInfo OPTIONAL }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent, EncodeTagged,
    EncodingOptions, Tagged, tag,
};

use crate::{PkiFailureInfo, PkiFreeText, PkiStatus};

/// The status, text explaining it, and the reasons for a failure.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct PkiStatusInfo {
    status: PkiStatus,
    status_string: Option<PkiFreeText>,
    fail_info: Option<PkiFailureInfo>,
}

impl PkiStatusInfo {
    /// A status without text or failure information.
    /// Variable time: branches only on the encoding structure.
    pub fn new(status: PkiStatus) -> Self {
        Self {
            status,
            status_string: None,
            fail_info: None,
        }
    }

    /// Sets the text explaining the status.
    /// Variable time: branches only on the encoding structure.
    pub fn with_status_string(mut self, status_string: PkiFreeText) -> Self {
        self.status_string = Some(status_string);
        self
    }

    /// Sets the reasons for a failure.
    /// Variable time: branches only on the encoding structure.
    pub fn with_fail_info(mut self, fail_info: PkiFailureInfo) -> Self {
        self.fail_info = Some(fail_info);
        self
    }

    /// Returns the status.
    /// Variable time: branches only on the encoding structure.
    pub fn status(&self) -> &PkiStatus {
        &self.status
    }

    /// Returns the text explaining the status, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn status_string(&self) -> Option<&PkiFreeText> {
        self.status_string.as_ref()
    }

    /// Returns the reasons for a failure, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn fail_info(&self) -> Option<&PkiFailureInfo> {
        self.fail_info.as_ref()
    }
}

impl DecodeContent for PkiStatusInfo {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let status = fields.field(context)?;
        let status_string = fields.field_opt(context)?;
        let fail_info = fields.field_opt(context)?;
        fields.finish()?;
        let value = Self {
            status,
            status_string,
            fail_info,
        };
        Ok(value)
    }
}

impl DecodeInner for PkiStatusInfo {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for PkiStatusInfo {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.status.encoded_len(rules)
            + self
                .status_string
                .as_ref()
                .map_or(0, |v| v.encoded_len(rules))
            + self.fail_info.as_ref().map_or(0, |v| v.encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.status.encode_to_writer(rules, out)?;
        if let Some(v) = &self.status_string {
            v.encode_to_writer(rules, out)?;
        }
        if let Some(v) = &self.fail_info {
            v.encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for PkiStatusInfo {}

impl Tagged for PkiStatusInfo {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for PkiStatusInfo {}

impl Encode for PkiStatusInfo {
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
