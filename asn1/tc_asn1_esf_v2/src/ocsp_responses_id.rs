//! RFC 5126 §5.7.4.1 `OcspResponsesID`, an OCSP response by identifier and hash.
//!
//! ```text
//! OcspResponsesID ::= SEQUENCE {
//!     ocspIdentifier OcspIdentifier,
//!     ocspRepHash    OtherHash OPTIONAL }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent, EncodeTagged,
    EncodingOptions, Tagged, tag,
};

use crate::{OcspIdentifier, OtherHash};

/// An OCSP response and, optionally, its hash.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct OcspResponsesId {
    ocsp_identifier: OcspIdentifier,
    ocsp_rep_hash: Option<OtherHash>,
}

impl OcspResponsesId {
    /// The response, without a hash.
    /// Variable time: branches only on the encoding structure.
    pub fn new(ocsp_identifier: OcspIdentifier) -> Self {
        Self {
            ocsp_identifier,
            ocsp_rep_hash: None,
        }
    }

    /// Sets the hash of the response.
    /// Variable time: branches only on the encoding structure.
    pub fn with_ocsp_rep_hash(mut self, ocsp_rep_hash: OtherHash) -> Self {
        self.ocsp_rep_hash = Some(ocsp_rep_hash);
        self
    }

    /// Returns the response's identifier.
    /// Variable time: branches only on the encoding structure.
    pub fn ocsp_identifier(&self) -> &OcspIdentifier {
        &self.ocsp_identifier
    }

    /// Returns the hash of the response, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn ocsp_rep_hash(&self) -> Option<&OtherHash> {
        self.ocsp_rep_hash.as_ref()
    }
}

impl DecodeContent for OcspResponsesId {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let ocsp_identifier = fields.field(context)?;
        let ocsp_rep_hash = fields.field_any_opt(context)?;
        fields.finish()?;
        let value = Self {
            ocsp_identifier,
            ocsp_rep_hash,
        };
        Ok(value)
    }
}

impl DecodeInner for OcspResponsesId {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for OcspResponsesId {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.ocsp_identifier.encoded_len(rules)
            + self
                .ocsp_rep_hash
                .as_ref()
                .map_or(0, |v| v.encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.ocsp_identifier.encode_to_writer(rules, out)?;
        if let Some(v) = &self.ocsp_rep_hash {
            v.encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for OcspResponsesId {}

impl Tagged for OcspResponsesId {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for OcspResponsesId {}

impl Encode for OcspResponsesId {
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
