//! RFC 4210 §5.3.4 `CertResponse`, the answer to one certificate request.
//!
//! ```text
//! CertResponse ::= SEQUENCE {
//!     certReqId        INTEGER,
//!     status           PKIStatusInfo,
//!     certifiedKeyPair CertifiedKeyPair OPTIONAL,
//!     rspInfo          OCTET STRING     OPTIONAL }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Integer, Asn1OctetString, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Tagged, tag,
};

use crate::{CertifiedKeyPair, PkiStatusInfo};

/// The request identifier, the status, and the certificate when granted.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct CertResponse {
    cert_req_id: Asn1Integer,
    status: PkiStatusInfo,
    certified_key_pair: Option<CertifiedKeyPair>,
    rsp_info: Option<Asn1OctetString>,
}

impl CertResponse {
    /// The identifier and status, without a certificate.
    /// Variable time: branches only on the encoding structure.
    pub fn new(cert_req_id: Asn1Integer, status: PkiStatusInfo) -> Self {
        Self {
            cert_req_id,
            status,
            certified_key_pair: None,
            rsp_info: None,
        }
    }

    /// Sets the certificate.
    /// Variable time: branches only on the encoding structure.
    pub fn with_certified_key_pair(mut self, certified_key_pair: CertifiedKeyPair) -> Self {
        self.certified_key_pair = Some(certified_key_pair);
        self
    }

    /// Sets extra information.
    /// Variable time: branches only on the encoding structure.
    pub fn with_rsp_info(mut self, rsp_info: Asn1OctetString) -> Self {
        self.rsp_info = Some(rsp_info);
        self
    }

    /// Returns the identifier of the request answered.
    /// Variable time: branches only on the encoding structure.
    pub fn cert_req_id(&self) -> &Asn1Integer {
        &self.cert_req_id
    }

    /// Returns the status.
    /// Variable time: branches only on the encoding structure.
    pub fn status(&self) -> &PkiStatusInfo {
        &self.status
    }

    /// Returns the certificate, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn certified_key_pair(&self) -> Option<&CertifiedKeyPair> {
        self.certified_key_pair.as_ref()
    }

    /// Returns extra information, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn rsp_info(&self) -> Option<&Asn1OctetString> {
        self.rsp_info.as_ref()
    }
}

impl DecodeContent for CertResponse {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let cert_req_id = fields.field(context)?;
        let status = fields.field(context)?;
        let certified_key_pair = fields.field_opt(context)?;
        let rsp_info = fields.field_opt(context)?;
        fields.finish()?;
        let value = Self {
            cert_req_id,
            status,
            certified_key_pair,
            rsp_info,
        };
        Ok(value)
    }
}

impl DecodeInner for CertResponse {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for CertResponse {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.cert_req_id.encoded_len(rules)
            + self.status.encoded_len(rules)
            + self
                .certified_key_pair
                .as_ref()
                .map_or(0, |v| v.encoded_len(rules))
            + self.rsp_info.as_ref().map_or(0, |v| v.encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.cert_req_id.encode_to_writer(rules, out)?;
        self.status.encode_to_writer(rules, out)?;
        if let Some(v) = &self.certified_key_pair {
            v.encode_to_writer(rules, out)?;
        }
        if let Some(v) = &self.rsp_info {
            v.encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for CertResponse {}

impl Tagged for CertResponse {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for CertResponse {}

impl Encode for CertResponse {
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
