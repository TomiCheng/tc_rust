//! The parameters of GOST R 34.10-94, as Bouncy Castle's
//! `Gost3410ParamSetParameters` writes them.
//!
//! ```text
//! Gost3410ParamSetParameters ::= SEQUENCE {
//!     keySize INTEGER,
//!     p       INTEGER,
//!     q       INTEGER,
//!     a       INTEGER }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Integer, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};

/// The key size, the primes `p` and `q`, and the generator `a`.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Gost3410ParamSetParameters {
    key_size: Asn1Integer,
    p: Asn1Integer,
    q: Asn1Integer,
    a: Asn1Integer,
}

impl Gost3410ParamSetParameters {
    /// Every parameter.
    /// Variable time: branches only on the encoding structure.
    pub fn new(key_size: Asn1Integer, p: Asn1Integer, q: Asn1Integer, a: Asn1Integer) -> Self {
        Self { key_size, p, q, a }
    }

    /// Returns the key size in bits.
    /// Variable time: branches only on the encoding structure.
    pub fn key_size(&self) -> &Asn1Integer {
        &self.key_size
    }

    /// Returns the prime modulus.
    /// Variable time: branches only on the encoding structure.
    pub fn p(&self) -> &Asn1Integer {
        &self.p
    }

    /// Returns the prime order.
    /// Variable time: branches only on the encoding structure.
    pub fn q(&self) -> &Asn1Integer {
        &self.q
    }

    /// Returns the generator.
    /// Variable time: branches only on the encoding structure.
    pub fn a(&self) -> &Asn1Integer {
        &self.a
    }
}

impl DecodeContent for Gost3410ParamSetParameters {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let key_size = fields.field(context)?;
        let p = fields.field(context)?;
        let q = fields.field(context)?;
        let a = fields.field(context)?;
        fields.finish()?;
        let value = Self { key_size, p, q, a };
        Ok(value)
    }
}

impl DecodeInner for Gost3410ParamSetParameters {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for Gost3410ParamSetParameters {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.key_size.encoded_len(rules)
            + self.p.encoded_len(rules)
            + self.q.encoded_len(rules)
            + self.a.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.key_size.encode_to_writer(rules, out)?;
        self.p.encode_to_writer(rules, out)?;
        self.q.encode_to_writer(rules, out)?;
        self.a.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for Gost3410ParamSetParameters {}

impl Tagged for Gost3410ParamSetParameters {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for Gost3410ParamSetParameters {}

impl Encode for Gost3410ParamSetParameters {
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
