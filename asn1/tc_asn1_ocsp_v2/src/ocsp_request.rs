//! RFC 6960 §4.1.1 `OCSPRequest`.
//!
//! ```text
//! OCSPRequest ::= SEQUENCE {
//!     tbsRequest        TBSRequest,
//!     optionalSignature [0] EXPLICIT Signature OPTIONAL }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent, EncodeTagged,
    EncodingOptions, Explicit, Tagged, tag,
};

use crate::{Signature, TbsRequest};

/// An OCSP request, signed or not.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct OcspRequest {
    tbs_request: TbsRequest,
    optional_signature: Option<Signature>,
}

impl OcspRequest {
    /// An unsigned request.
    /// Variable time: branches only on the encoding structure.
    pub fn new(tbs_request: TbsRequest) -> Self {
        Self {
            tbs_request,
            optional_signature: None,
        }
    }

    /// Sets the signature over the encoded `TBSRequest`.
    /// Variable time: branches only on the encoding structure.
    pub fn with_optional_signature(mut self, optional_signature: Signature) -> Self {
        self.optional_signature = Some(optional_signature);
        self
    }

    /// Returns the signed part.
    /// Variable time: branches only on the encoding structure.
    pub fn tbs_request(&self) -> &TbsRequest {
        &self.tbs_request
    }

    /// Returns the signature, if the request is signed.
    /// Variable time: branches only on the encoding structure.
    pub fn optional_signature(&self) -> Option<&Signature> {
        self.optional_signature.as_ref()
    }
}

impl DecodeContent for OcspRequest {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let tbs_request = fields.field(context)?;
        let optional_signature = fields.field_explicit_opt::<Signature>([0xa0], context)?;
        fields.finish()?;
        let value = Self {
            tbs_request,
            optional_signature,
        };
        Ok(value)
    }
}

impl DecodeInner for OcspRequest {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for OcspRequest {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.tbs_request.encoded_len(rules)
            + self
                .optional_signature
                .as_ref()
                .map_or(0, |v| Explicit::new(&[0xa0], v).encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.tbs_request.encode_to_writer(rules, out)?;
        if let Some(v) = &self.optional_signature {
            Explicit::new(&[0xa0], v).encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for OcspRequest {}

impl Tagged for OcspRequest {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for OcspRequest {}

impl Encode for OcspRequest {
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
