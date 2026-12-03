//! RFC 4210 §5.3.22, one entry of a polling response.
//!
//! ```text
//! SEQUENCE {
//!     certReqId  INTEGER,
//!     checkAfter INTEGER,  -- time in seconds
//!     reason     PKIFreeText OPTIONAL }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Integer, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};

use crate::PkiFreeText;

/// The request, how long to wait, and why.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct PollRep {
    cert_req_id: Asn1Integer,
    check_after: Asn1Integer,
    reason: Option<PkiFreeText>,
}

impl PollRep {
    /// The request and the wait, without a reason.
    /// Variable time: branches only on the encoding structure.
    pub fn new(cert_req_id: Asn1Integer, check_after: Asn1Integer) -> Self {
        Self {
            cert_req_id,
            check_after,
            reason: None,
        }
    }

    /// Sets the reason.
    /// Variable time: branches only on the encoding structure.
    pub fn with_reason(mut self, reason: PkiFreeText) -> Self {
        self.reason = Some(reason);
        self
    }

    /// Returns the identifier of the request.
    /// Variable time: branches only on the encoding structure.
    pub fn cert_req_id(&self) -> &Asn1Integer {
        &self.cert_req_id
    }

    /// Returns how many seconds to wait before polling again.
    /// Variable time: branches only on the encoding structure.
    pub fn check_after(&self) -> &Asn1Integer {
        &self.check_after
    }

    /// Returns the reason, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn reason(&self) -> Option<&PkiFreeText> {
        self.reason.as_ref()
    }
}

impl DecodeContent for PollRep {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let cert_req_id = fields.field(context)?;
        let check_after = fields.field(context)?;
        let reason = fields.field_opt(context)?;
        fields.finish()?;
        let value = Self {
            cert_req_id,
            check_after,
            reason,
        };
        Ok(value)
    }
}

impl DecodeInner for PollRep {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for PollRep {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.cert_req_id.encoded_len(rules)
            + self.check_after.encoded_len(rules)
            + self.reason.as_ref().map_or(0, |v| v.encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.cert_req_id.encode_to_writer(rules, out)?;
        self.check_after.encode_to_writer(rules, out)?;
        if let Some(v) = &self.reason {
            v.encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for PollRep {}

impl Tagged for PollRep {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for PollRep {}

impl Encode for PollRep {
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
