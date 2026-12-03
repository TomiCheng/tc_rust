//! DSTU 4145 `ECBinary`, an explicit curve over a binary field.
//!
//! ```text
//! ECBinary ::= SEQUENCE {
//!     version [0] EXPLICIT INTEGER DEFAULT 0,
//!     f       BinaryField,
//!     a       INTEGER (0..1),
//!     b       OCTET STRING,
//!     n       INTEGER,
//!     bp      OCTET STRING }
//! ```
//!
//! A written default version is accepted under BER and rejected under DER;
//! encoding omits it.

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Error, Asn1Integer, Asn1OctetString, Decode, DecodeContent, DecodeInner, DecodingContext,
    Encode, EncodeContent, EncodeTagged, EncodingOptions, Explicit, Tagged, tag,
};

use crate::Dstu4145BinaryField;

/// The field, the coefficients `a` and `b`, the order `n`, and the base point.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Dstu4145EcBinary {
    version: Option<Asn1Integer>,
    f: Dstu4145BinaryField,
    a: Asn1Integer,
    b: Asn1OctetString,
    n: Asn1Integer,
    bp: Asn1OctetString,
}

impl Dstu4145EcBinary {
    /// A version 0 curve.
    /// Variable time: branches only on the encoding structure.
    pub fn new(
        f: Dstu4145BinaryField,
        a: Asn1Integer,
        b: Asn1OctetString,
        n: Asn1Integer,
        bp: Asn1OctetString,
    ) -> Self {
        Self {
            version: None,
            f,
            a,
            b,
            n,
            bp,
        }
    }

    /// Sets the version.
    /// Variable time: branches only on the encoding structure.
    pub fn with_version(mut self, version: Asn1Integer) -> Self {
        self.version = (version != Asn1Integer::from(0)).then_some(version);
        self
    }

    /// Returns the version, 0 when absent.
    /// Variable time: branches only on the encoding structure.
    pub fn version(&self) -> Asn1Integer {
        self.version.clone().unwrap_or_else(|| 0.into())
    }

    /// Returns the field.
    /// Variable time: branches only on the encoding structure.
    pub fn f(&self) -> &Dstu4145BinaryField {
        &self.f
    }

    /// Returns the coefficient `a`, 0 or 1.
    /// Variable time: branches only on the encoding structure.
    pub fn a(&self) -> &Asn1Integer {
        &self.a
    }

    /// Returns the coefficient `b`.
    /// Variable time: branches only on the encoding structure.
    pub fn b(&self) -> &Asn1OctetString {
        &self.b
    }

    /// Returns the order of the base point.
    /// Variable time: branches only on the encoding structure.
    pub fn n(&self) -> &Asn1Integer {
        &self.n
    }

    /// Returns the compressed base point.
    /// Variable time: branches only on the encoding structure.
    pub fn bp(&self) -> &Asn1OctetString {
        &self.bp
    }
}

impl DecodeContent for Dstu4145EcBinary {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let version = fields.field_explicit_opt::<Asn1Integer>([0xa0], context)?;
        if version == Some(Asn1Integer::from(0)) && context.is_der() {
            return Err(Asn1Error::NotDer.into());
        }
        let version = version.filter(|version| *version != Asn1Integer::from(0));
        let f = fields.field(context)?;
        let a = fields.field(context)?;
        let b = fields.field(context)?;
        let n = fields.field(context)?;
        let bp = fields.field(context)?;
        fields.finish()?;
        let value = Self {
            version,
            f,
            a,
            b,
            n,
            bp,
        };
        Ok(value)
    }
}

impl DecodeInner for Dstu4145EcBinary {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for Dstu4145EcBinary {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.version
            .as_ref()
            .map_or(0, |v| Explicit::new(&[0xa0], v).encoded_len(rules))
            + self.f.encoded_len(rules)
            + self.a.encoded_len(rules)
            + self.b.encoded_len(rules)
            + self.n.encoded_len(rules)
            + self.bp.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        if let Some(v) = &self.version {
            Explicit::new(&[0xa0], v).encode_to_writer(rules, out)?;
        }
        self.f.encode_to_writer(rules, out)?;
        self.a.encode_to_writer(rules, out)?;
        self.b.encode_to_writer(rules, out)?;
        self.n.encode_to_writer(rules, out)?;
        self.bp.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for Dstu4145EcBinary {}

impl Tagged for Dstu4145EcBinary {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for Dstu4145EcBinary {}

impl Encode for Dstu4145EcBinary {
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
