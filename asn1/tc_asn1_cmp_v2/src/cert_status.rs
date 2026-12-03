//! RFC 4210 §5.3.18 `CertStatus`, the requester's acceptance of one certificate.
//!
//! ```text
//! CertStatus ::= SEQUENCE {
//!     certHash   OCTET STRING,
//!     certReqId  INTEGER,
//!     statusInfo PKIStatusInfo OPTIONAL,
//!     hashAlg    [0] AlgorithmIdentifier{DIGEST-ALGORITHM, {...}} OPTIONAL }
//! ```
//!
//! The module uses explicit tags.

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Integer, Asn1OctetString, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Explicit, Tagged, tag,
};
use tc_asn1_x509_v2::alg::AlgorithmIdentifier;

use crate::PkiStatusInfo;

/// The hash of the certificate, the request it answers, and whether it is accepted.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct CertStatus {
    cert_hash: Asn1OctetString,
    cert_req_id: Asn1Integer,
    status_info: Option<PkiStatusInfo>,
    hash_alg: Option<AlgorithmIdentifier>,
}

impl CertStatus {
    /// The hash and request identifier, without a status or hash algorithm.
    /// Variable time: branches only on the encoding structure.
    pub fn new(cert_hash: Asn1OctetString, cert_req_id: Asn1Integer) -> Self {
        Self {
            cert_hash,
            cert_req_id,
            status_info: None,
            hash_alg: None,
        }
    }

    /// Sets the status; absent means accepted.
    /// Variable time: branches only on the encoding structure.
    pub fn with_status_info(mut self, status_info: PkiStatusInfo) -> Self {
        self.status_info = Some(status_info);
        self
    }

    /// Sets the hash algorithm, when the signature algorithm does not imply it.
    /// Variable time: branches only on the encoding structure.
    pub fn with_hash_alg(mut self, hash_alg: AlgorithmIdentifier) -> Self {
        self.hash_alg = Some(hash_alg);
        self
    }

    /// Returns the hash of the certificate.
    /// Variable time: branches only on the encoding structure.
    pub fn cert_hash(&self) -> &Asn1OctetString {
        &self.cert_hash
    }

    /// Returns the identifier of the request.
    /// Variable time: branches only on the encoding structure.
    pub fn cert_req_id(&self) -> &Asn1Integer {
        &self.cert_req_id
    }

    /// Returns the status, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn status_info(&self) -> Option<&PkiStatusInfo> {
        self.status_info.as_ref()
    }

    /// Returns the hash algorithm, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn hash_alg(&self) -> Option<&AlgorithmIdentifier> {
        self.hash_alg.as_ref()
    }
}

impl DecodeContent for CertStatus {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let cert_hash = fields.field(context)?;
        let cert_req_id = fields.field(context)?;
        let status_info = fields.field_opt(context)?;
        let hash_alg = fields.field_explicit_opt::<AlgorithmIdentifier>([0xa0], context)?;
        fields.finish()?;
        let value = Self {
            cert_hash,
            cert_req_id,
            status_info,
            hash_alg,
        };
        Ok(value)
    }
}

impl DecodeInner for CertStatus {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for CertStatus {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.cert_hash.encoded_len(rules)
            + self.cert_req_id.encoded_len(rules)
            + self
                .status_info
                .as_ref()
                .map_or(0, |v| v.encoded_len(rules))
            + self
                .hash_alg
                .as_ref()
                .map_or(0, |v| Explicit::new(&[0xa0], v).encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.cert_hash.encode_to_writer(rules, out)?;
        self.cert_req_id.encode_to_writer(rules, out)?;
        if let Some(v) = &self.status_info {
            v.encode_to_writer(rules, out)?;
        }
        if let Some(v) = &self.hash_alg {
            Explicit::new(&[0xa0], v).encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for CertStatus {}

impl Tagged for CertStatus {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for CertStatus {}

impl Encode for CertStatus {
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
