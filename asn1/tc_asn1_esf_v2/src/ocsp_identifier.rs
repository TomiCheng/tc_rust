//! RFC 5126 §5.7.4.1 `OcspIdentifier`, an OCSP response by responder and time.
//!
//! ```text
//! OcspIdentifier ::= SEQUENCE {
//!     ocspResponderID ResponderID,     -- As in OCSP response data
//!     producedAt      GeneralizedTime  -- As in OCSP response data
//! }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_ocsp_v2::ResponderId;
use tc_asn1_v2::{
    Asn1GeneralizedTime, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Tagged, tag,
};

/// The responder and production time of an OCSP response.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct OcspIdentifier {
    ocsp_responder_id: ResponderId,
    produced_at: Asn1GeneralizedTime,
}

impl OcspIdentifier {
    /// The responder and time.
    /// Variable time: branches only on the encoding structure.
    pub fn new(ocsp_responder_id: ResponderId, produced_at: Asn1GeneralizedTime) -> Self {
        Self {
            ocsp_responder_id,
            produced_at,
        }
    }

    /// Returns the responder.
    /// Variable time: branches only on the encoding structure.
    pub fn ocsp_responder_id(&self) -> &ResponderId {
        &self.ocsp_responder_id
    }

    /// Returns when the response was signed.
    /// Variable time: branches only on the encoding structure.
    pub fn produced_at(&self) -> &Asn1GeneralizedTime {
        &self.produced_at
    }
}

impl DecodeContent for OcspIdentifier {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let ocsp_responder_id = fields.field(context)?;
        let produced_at = fields.field(context)?;
        fields.finish()?;
        let value = Self {
            ocsp_responder_id,
            produced_at,
        };
        Ok(value)
    }
}

impl DecodeInner for OcspIdentifier {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for OcspIdentifier {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.ocsp_responder_id.encoded_len(rules) + self.produced_at.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.ocsp_responder_id.encode_to_writer(rules, out)?;
        self.produced_at.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for OcspIdentifier {}

impl Tagged for OcspIdentifier {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for OcspIdentifier {}

impl Encode for OcspIdentifier {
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
