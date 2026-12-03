//! RFC 5126 §5.7.4.1 `OcspListID`, the OCSP responses used to validate.
//!
//! ```text
//! OcspListID ::= SEQUENCE {
//!     ocspResponses SEQUENCE OF OcspResponsesID }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use std::vec::Vec;

use tc_asn1_v2::{
    Asn1SequenceOf, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};

use crate::OcspResponsesId;

/// The OCSP responses.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct OcspListId {
    ocsp_responses: Asn1SequenceOf<OcspResponsesId>,
}

impl OcspListId {
    /// The responses.
    /// Variable time: branches only on the encoding structure.
    pub fn new(ocsp_responses: Vec<OcspResponsesId>) -> Self {
        Self {
            ocsp_responses: Asn1SequenceOf::new(ocsp_responses),
        }
    }

    /// Returns the responses in order.
    /// Variable time: branches only on the encoding structure.
    pub fn ocsp_responses(&self) -> &[OcspResponsesId] {
        self.ocsp_responses.elements()
    }
}

impl DecodeContent for OcspListId {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let ocsp_responses = fields.field(context)?;
        fields.finish()?;
        let value = Self { ocsp_responses };
        Ok(value)
    }
}

impl DecodeInner for OcspListId {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for OcspListId {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.ocsp_responses.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.ocsp_responses.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for OcspListId {}

impl Tagged for OcspListId {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for OcspListId {}

impl Encode for OcspListId {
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
