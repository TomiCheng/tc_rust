//! DSTU 4145 `BinaryField`, the field `GF(2^m)` of a curve.
//!
//! ```text
//! BinaryField ::= SEQUENCE {
//!     M INTEGER,
//!     CHOICE { Trinomial, Pentanomial } }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Integer, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};

use crate::Dstu4145Exponents;

/// The degree `m` and the reduction polynomial.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Dstu4145BinaryField {
    m: Asn1Integer,
    exponents: Dstu4145Exponents,
}

impl Dstu4145BinaryField {
    /// The degree and the polynomial.
    /// Variable time: branches only on the encoding structure.
    pub fn new(m: Asn1Integer, exponents: Dstu4145Exponents) -> Self {
        Self { m, exponents }
    }

    /// Returns the degree of the field.
    /// Variable time: branches only on the encoding structure.
    pub fn m(&self) -> &Asn1Integer {
        &self.m
    }

    /// Returns the reduction polynomial.
    /// Variable time: branches only on the encoding structure.
    pub fn exponents(&self) -> &Dstu4145Exponents {
        &self.exponents
    }
}

impl DecodeContent for Dstu4145BinaryField {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let m = fields.field(context)?;
        let exponents = fields.field(context)?;
        fields.finish()?;
        let value = Self { m, exponents };
        Ok(value)
    }
}

impl DecodeInner for Dstu4145BinaryField {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for Dstu4145BinaryField {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.m.encoded_len(rules) + self.exponents.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.m.encode_to_writer(rules, out)?;
        self.exponents.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for Dstu4145BinaryField {}

impl Tagged for Dstu4145BinaryField {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for Dstu4145BinaryField {}

impl Encode for Dstu4145BinaryField {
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
