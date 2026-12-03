//! RFC 4357 §10.3 `Gost28147-89-Parameters`, the parameters of GOST 28147-89
//! encryption.
//!
//! ```text
//! Gost28147-89-Parameters ::= SEQUENCE {
//!     iv                 Gost28147-89-IV,
//!     encryptionParamSet OBJECT IDENTIFIER }
//! Gost28147-89-IV ::= OCTET STRING (SIZE (8))
//! ```
//!
//! The IV's size is not checked, as in Bouncy Castle.

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1OctetString, Asn1Oid, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Tagged, tag,
};

/// The IV and the S-box parameter set.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Gost28147Parameters {
    iv: Asn1OctetString,
    encryption_param_set: Asn1Oid,
}

impl Gost28147Parameters {
    /// The IV and the parameter set.
    /// Variable time: branches only on the encoding structure.
    pub fn new(iv: Asn1OctetString, encryption_param_set: Asn1Oid) -> Self {
        Self {
            iv,
            encryption_param_set,
        }
    }

    /// Returns the IV.
    /// Variable time: branches only on the encoding structure.
    pub fn iv(&self) -> &Asn1OctetString {
        &self.iv
    }

    /// Returns the S-box parameter set.
    /// Variable time: branches only on the encoding structure.
    pub fn encryption_param_set(&self) -> &Asn1Oid {
        &self.encryption_param_set
    }
}

impl DecodeContent for Gost28147Parameters {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let iv = fields.field(context)?;
        let encryption_param_set = fields.field(context)?;
        fields.finish()?;
        let value = Self {
            iv,
            encryption_param_set,
        };
        Ok(value)
    }
}

impl DecodeInner for Gost28147Parameters {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for Gost28147Parameters {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.iv.encoded_len(rules) + self.encryption_param_set.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.iv.encode_to_writer(rules, out)?;
        self.encryption_param_set.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for Gost28147Parameters {}

impl Tagged for Gost28147Parameters {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for Gost28147Parameters {}

impl Encode for Gost28147Parameters {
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
