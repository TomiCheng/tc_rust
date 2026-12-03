//! RFC 4211 §3 `CertReqMsg`, one request with its proof of possession.
//!
//! ```text
//! CertReqMsg ::= SEQUENCE {
//!     certReq CertRequest,
//!     popo    ProofOfPossession OPTIONAL,
//!     regInfo SEQUENCE SIZE(1..MAX) OF AttributeTypeAndValue OPTIONAL }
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

use crate::crmf::{AttributeTypeAndValue, CertRequest, ProofOfPossession};

/// The request, the proof of possession, and registration information.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct CertReqMsg {
    cert_req: CertRequest,
    popo: Option<ProofOfPossession>,
    reg_info: Option<Asn1SequenceOf<AttributeTypeAndValue>>,
}

impl CertReqMsg {
    /// The request, without proof of possession or registration information.
    /// Variable time: branches only on the encoding structure.
    pub fn new(cert_req: CertRequest) -> Self {
        Self {
            cert_req,
            popo: None,
            reg_info: None,
        }
    }

    /// Sets the proof of possession.
    /// Variable time: branches only on the encoding structure.
    pub fn with_popo(mut self, popo: ProofOfPossession) -> Self {
        self.popo = Some(popo);
        self
    }

    /// Sets the registration information.
    /// Variable time: branches only on the encoding structure.
    pub fn with_reg_info(mut self, reg_info: Vec<AttributeTypeAndValue>) -> Self {
        self.reg_info = Some(Asn1SequenceOf::new(reg_info));
        self
    }

    /// Returns the request.
    /// Variable time: branches only on the encoding structure.
    pub fn cert_req(&self) -> &CertRequest {
        &self.cert_req
    }

    /// Returns the proof of possession, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn popo(&self) -> Option<&ProofOfPossession> {
        self.popo.as_ref()
    }

    /// Returns the registration information, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn reg_info(&self) -> Option<&[AttributeTypeAndValue]> {
        self.reg_info.as_ref().map(Asn1SequenceOf::elements)
    }
}

impl DecodeContent for CertReqMsg {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let cert_req = fields.field(context)?;
        let popo = match fields.peek_tag()? {
            Some([0x80] | [0xa1] | [0xa2] | [0xa3]) => Some(fields.field(context)?),
            _ => None,
        };
        let reg_info = fields.field_opt(context)?;
        fields.finish()?;
        let value = Self {
            cert_req,
            popo,
            reg_info,
        };
        Ok(value)
    }
}

impl DecodeInner for CertReqMsg {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for CertReqMsg {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.cert_req.encoded_len(rules)
            + self.popo.as_ref().map_or(0, |v| v.encoded_len(rules))
            + self.reg_info.as_ref().map_or(0, |v| v.encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.cert_req.encode_to_writer(rules, out)?;
        if let Some(v) = &self.popo {
            v.encode_to_writer(rules, out)?;
        }
        if let Some(v) = &self.reg_info {
            v.encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for CertReqMsg {}

impl Tagged for CertReqMsg {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for CertReqMsg {}

impl Encode for CertReqMsg {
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
