//! The pentanomial basis of a DSTU 4145 binary field.
//!
//! ```text
//! Pentanomial ::= SEQUENCE {
//!     k INTEGER,
//!     j INTEGER,
//!     l INTEGER }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Integer, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};

/// The exponents of `x^m + x^k + x^j + x^l + 1`.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Dstu4145Pentanomial {
    k: Asn1Integer,
    j: Asn1Integer,
    l: Asn1Integer,
}

impl Dstu4145Pentanomial {
    /// The three middle exponents.
    /// Variable time: branches only on the encoding structure.
    pub fn new(k: Asn1Integer, j: Asn1Integer, l: Asn1Integer) -> Self {
        Self { k, j, l }
    }

    /// Returns the exponent `k`.
    /// Variable time: branches only on the encoding structure.
    pub fn k(&self) -> &Asn1Integer {
        &self.k
    }

    /// Returns the exponent `j`.
    /// Variable time: branches only on the encoding structure.
    pub fn j(&self) -> &Asn1Integer {
        &self.j
    }

    /// Returns the exponent `l`.
    /// Variable time: branches only on the encoding structure.
    pub fn l(&self) -> &Asn1Integer {
        &self.l
    }
}

impl DecodeContent for Dstu4145Pentanomial {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let k = fields.field(context)?;
        let j = fields.field(context)?;
        let l = fields.field(context)?;
        fields.finish()?;
        let value = Self { k, j, l };
        Ok(value)
    }
}

impl DecodeInner for Dstu4145Pentanomial {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for Dstu4145Pentanomial {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.k.encoded_len(rules) + self.j.encoded_len(rules) + self.l.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.k.encode_to_writer(rules, out)?;
        self.j.encode_to_writer(rules, out)?;
        self.l.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for Dstu4145Pentanomial {}

impl Tagged for Dstu4145Pentanomial {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for Dstu4145Pentanomial {}

impl Encode for Dstu4145Pentanomial {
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
