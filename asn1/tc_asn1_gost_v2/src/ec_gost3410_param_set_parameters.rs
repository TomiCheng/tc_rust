//! The parameters of a GOST R 34.10-2001 elliptic curve, as Bouncy Castle's
//! `ECGost3410ParamSetParameters` writes them.
//!
//! ```text
//! ECGost3410ParamSetParameters ::= SEQUENCE {
//!     a INTEGER,
//!     b INTEGER,
//!     p INTEGER,
//!     q INTEGER,
//!     x INTEGER,
//!     y INTEGER }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Integer, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};

/// The curve `y^2 = x^3 + ax + b` over the prime `p`, and a base point `(x, y)` of
/// order `q`.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct EcGost3410ParamSetParameters {
    a: Asn1Integer,
    b: Asn1Integer,
    p: Asn1Integer,
    q: Asn1Integer,
    x: Asn1Integer,
    y: Asn1Integer,
}

impl EcGost3410ParamSetParameters {
    /// Every parameter.
    /// Variable time: branches only on the encoding structure.
    pub fn new(
        a: Asn1Integer,
        b: Asn1Integer,
        p: Asn1Integer,
        q: Asn1Integer,
        x: Asn1Integer,
        y: Asn1Integer,
    ) -> Self {
        Self { a, b, p, q, x, y }
    }

    /// Returns the coefficient `a`.
    /// Variable time: branches only on the encoding structure.
    pub fn a(&self) -> &Asn1Integer {
        &self.a
    }

    /// Returns the coefficient `b`.
    /// Variable time: branches only on the encoding structure.
    pub fn b(&self) -> &Asn1Integer {
        &self.b
    }

    /// Returns the field prime.
    /// Variable time: branches only on the encoding structure.
    pub fn p(&self) -> &Asn1Integer {
        &self.p
    }

    /// Returns the order of the base point.
    /// Variable time: branches only on the encoding structure.
    pub fn q(&self) -> &Asn1Integer {
        &self.q
    }

    /// Returns the x coordinate of the base point.
    /// Variable time: branches only on the encoding structure.
    pub fn x(&self) -> &Asn1Integer {
        &self.x
    }

    /// Returns the y coordinate of the base point.
    /// Variable time: branches only on the encoding structure.
    pub fn y(&self) -> &Asn1Integer {
        &self.y
    }
}

impl DecodeContent for EcGost3410ParamSetParameters {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let a = fields.field(context)?;
        let b = fields.field(context)?;
        let p = fields.field(context)?;
        let q = fields.field(context)?;
        let x = fields.field(context)?;
        let y = fields.field(context)?;
        fields.finish()?;
        let value = Self { a, b, p, q, x, y };
        Ok(value)
    }
}

impl DecodeInner for EcGost3410ParamSetParameters {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for EcGost3410ParamSetParameters {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.a.encoded_len(rules)
            + self.b.encoded_len(rules)
            + self.p.encoded_len(rules)
            + self.q.encoded_len(rules)
            + self.x.encoded_len(rules)
            + self.y.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.a.encode_to_writer(rules, out)?;
        self.b.encode_to_writer(rules, out)?;
        self.p.encode_to_writer(rules, out)?;
        self.q.encode_to_writer(rules, out)?;
        self.x.encode_to_writer(rules, out)?;
        self.y.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for EcGost3410ParamSetParameters {}

impl Tagged for EcGost3410ParamSetParameters {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for EcGost3410ParamSetParameters {}

impl Encode for EcGost3410ParamSetParameters {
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
