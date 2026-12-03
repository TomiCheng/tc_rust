//! RFC 9215 §4.2 `GostR3410-2012-PublicKeyParameters`.
//!
//! ```text
//! GostR3410-2012-PublicKeyParameters ::= SEQUENCE {
//!     publicKeyParamSet OBJECT IDENTIFIER,
//!     digestParamSet    OBJECT IDENTIFIER OPTIONAL }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Oid, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};

/// The curve and, optionally, the hash of a GOST R 34.10-2012 key.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct GostR3410x2012PublicKeyParameters {
    public_key_param_set: Asn1Oid,
    digest_param_set: Option<Asn1Oid>,
}

impl GostR3410x2012PublicKeyParameters {
    /// The curve alone.
    /// Variable time: branches only on the encoding structure.
    pub fn new(public_key_param_set: Asn1Oid) -> Self {
        Self {
            public_key_param_set,
            digest_param_set: None,
        }
    }

    /// Sets the hash parameter set.
    /// Variable time: branches only on the encoding structure.
    pub fn with_digest_param_set(mut self, digest_param_set: Asn1Oid) -> Self {
        self.digest_param_set = Some(digest_param_set);
        self
    }

    /// Returns the curve.
    /// Variable time: branches only on the encoding structure.
    pub fn public_key_param_set(&self) -> &Asn1Oid {
        &self.public_key_param_set
    }

    /// Returns the hash parameter set, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn digest_param_set(&self) -> Option<&Asn1Oid> {
        self.digest_param_set.as_ref()
    }
}

impl DecodeContent for GostR3410x2012PublicKeyParameters {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let public_key_param_set = fields.field(context)?;
        let digest_param_set = fields.field_opt(context)?;
        fields.finish()?;
        let value = Self {
            public_key_param_set,
            digest_param_set,
        };
        Ok(value)
    }
}

impl DecodeInner for GostR3410x2012PublicKeyParameters {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for GostR3410x2012PublicKeyParameters {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.public_key_param_set.encoded_len(rules)
            + self
                .digest_param_set
                .as_ref()
                .map_or(0, |v| v.encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.public_key_param_set.encode_to_writer(rules, out)?;
        if let Some(v) = &self.digest_param_set {
            v.encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for GostR3410x2012PublicKeyParameters {}

impl Tagged for GostR3410x2012PublicKeyParameters {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for GostR3410x2012PublicKeyParameters {}

impl Encode for GostR3410x2012PublicKeyParameters {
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
