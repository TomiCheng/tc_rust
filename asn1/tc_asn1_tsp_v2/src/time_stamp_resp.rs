//! RFC 3161 §2.4.2 `TimeStampResp`.
//!
//! ```text
//! TimeStampResp ::= SEQUENCE {
//!     status         PKIStatusInfo,
//!     timeStampToken TimeStampToken OPTIONAL }
//! TimeStampToken ::= ContentInfo
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_cmp_v2::PkiStatusInfo;
use tc_asn1_cms_v2::content::ContentInfo;
use tc_asn1_v2::{
    Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent, EncodeTagged,
    EncodingOptions, Tagged, tag,
};

/// The status of the request and, when granted, the token: a CMS `SignedData`
/// whose content is a `TSTInfo`.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct TimeStampResp {
    status: PkiStatusInfo,
    time_stamp_token: Option<ContentInfo>,
}

impl TimeStampResp {
    /// A status without a token, as a rejection is sent.
    /// Variable time: branches only on the encoding structure.
    pub fn new(status: PkiStatusInfo) -> Self {
        Self {
            status,
            time_stamp_token: None,
        }
    }

    /// Sets the token, which a granted status carries.
    /// Variable time: branches only on the encoding structure.
    pub fn with_time_stamp_token(mut self, time_stamp_token: ContentInfo) -> Self {
        self.time_stamp_token = Some(time_stamp_token);
        self
    }

    /// Returns the status.
    /// Variable time: branches only on the encoding structure.
    pub fn status(&self) -> &PkiStatusInfo {
        &self.status
    }

    /// Returns the token, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn time_stamp_token(&self) -> Option<&ContentInfo> {
        self.time_stamp_token.as_ref()
    }
}

impl DecodeContent for TimeStampResp {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let status = fields.field(context)?;
        let time_stamp_token = fields.field_opt(context)?;
        fields.finish()?;
        let value = Self {
            status,
            time_stamp_token,
        };
        Ok(value)
    }
}

impl DecodeInner for TimeStampResp {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for TimeStampResp {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.status.encoded_len(rules)
            + self
                .time_stamp_token
                .as_ref()
                .map_or(0, |v| v.encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.status.encode_to_writer(rules, out)?;
        if let Some(v) = &self.time_stamp_token {
            v.encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for TimeStampResp {}

impl Tagged for TimeStampResp {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for TimeStampResp {}

impl Encode for TimeStampResp {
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
