//! The parameters of a GOST R 34.10 public key, in the form that covers both
//! the 2001 (RFC 4491) and 2012 (RFC 9215) variants.
//!
//! ```text
//! SEQUENCE {
//!     publicKeyParamSet  OBJECT IDENTIFIER,
//!     digestParamSet     OBJECT IDENTIFIER OPTIONAL,
//!     encryptionParamSet OBJECT IDENTIFIER OPTIONAL }
//! ```
//!
//! Two untagged OPTIONAL identifiers in a row cannot be told apart, so a second
//! element is always `digestParamSet`, as in Bouncy Castle, and
//! `encryptionParamSet` is written only when `digestParamSet` is present.

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Oid, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};

/// The curve or group, the hash, and the S-box parameter set.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Gost3410PublicKeyAlgParameters {
    public_key_param_set: Asn1Oid,
    digest_param_set: Option<Asn1Oid>,
    encryption_param_set: Option<Asn1Oid>,
}

impl Gost3410PublicKeyAlgParameters {
    /// The public key parameter set alone.
    /// Variable time: branches only on the encoding structure.
    pub fn new(public_key_param_set: Asn1Oid) -> Self {
        Self {
            public_key_param_set,
            digest_param_set: None,
            encryption_param_set: None,
        }
    }

    /// Sets the hash parameter set.
    /// Variable time: branches only on the encoding structure.
    pub fn with_digest_param_set(mut self, digest_param_set: Asn1Oid) -> Self {
        self.digest_param_set = Some(digest_param_set);
        self
    }

    /// Sets the S-box parameter set; it is written only after a hash parameter set.
    /// Variable time: branches only on the encoding structure.
    pub fn with_encryption_param_set(mut self, encryption_param_set: Asn1Oid) -> Self {
        self.encryption_param_set = Some(encryption_param_set);
        self
    }

    /// Returns the curve or group.
    /// Variable time: branches only on the encoding structure.
    pub fn public_key_param_set(&self) -> &Asn1Oid {
        &self.public_key_param_set
    }

    /// Returns the hash parameter set, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn digest_param_set(&self) -> Option<&Asn1Oid> {
        self.digest_param_set.as_ref()
    }

    /// Returns the S-box parameter set, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn encryption_param_set(&self) -> Option<&Asn1Oid> {
        self.encryption_param_set.as_ref()
    }
}

impl Gost3410PublicKeyAlgParameters {
    fn written_encryption_param_set(&self) -> Option<&Asn1Oid> {
        self.digest_param_set
            .as_ref()
            .and(self.encryption_param_set.as_ref())
    }
}

impl DecodeContent for Gost3410PublicKeyAlgParameters {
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
        let encryption_param_set = fields.field_opt(context)?;
        fields.finish()?;
        let value = Self {
            public_key_param_set,
            digest_param_set,
            encryption_param_set,
        };
        Ok(value)
    }
}

impl DecodeInner for Gost3410PublicKeyAlgParameters {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for Gost3410PublicKeyAlgParameters {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.public_key_param_set.encoded_len(rules)
            + self
                .digest_param_set
                .as_ref()
                .map_or(0, |v| v.encoded_len(rules))
            + self
                .written_encryption_param_set()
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
        if let Some(v) = self.written_encryption_param_set() {
            v.encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for Gost3410PublicKeyAlgParameters {}

impl Tagged for Gost3410PublicKeyAlgParameters {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for Gost3410PublicKeyAlgParameters {}

impl Encode for Gost3410PublicKeyAlgParameters {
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
