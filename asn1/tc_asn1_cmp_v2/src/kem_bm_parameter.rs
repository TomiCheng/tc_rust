//! RFC 9810 §5.1.3.4 `KemBMParameter`, the parameters of a KEM-based MAC.
//!
//! ```text
//! KemBMParameter ::= SEQUENCE {
//!     kdf AlgorithmIdentifier{KEY-DERIVATION, {...}},
//!     len INTEGER (1..MAX),
//!     mac AlgorithmIdentifier{MAC-ALGORITHM, {...}} }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Integer, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};
use tc_asn1_x509_v2::alg::AlgorithmIdentifier;

/// The key derivation, its output length, and the MAC of `kemBasedMac`.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct KemBmParameter {
    kdf: AlgorithmIdentifier,
    len: Asn1Integer,
    mac: AlgorithmIdentifier,
}

impl KemBmParameter {
    /// Every parameter.
    /// Variable time: branches only on the encoding structure.
    pub fn new(kdf: AlgorithmIdentifier, len: Asn1Integer, mac: AlgorithmIdentifier) -> Self {
        Self { kdf, len, mac }
    }

    /// Returns the key derivation function.
    /// Variable time: branches only on the encoding structure.
    pub fn kdf(&self) -> &AlgorithmIdentifier {
        &self.kdf
    }

    /// Returns the length of the derived key in octets.
    /// Variable time: branches only on the encoding structure.
    pub fn len(&self) -> &Asn1Integer {
        &self.len
    }

    /// Returns the MAC algorithm.
    /// Variable time: branches only on the encoding structure.
    pub fn mac(&self) -> &AlgorithmIdentifier {
        &self.mac
    }
}

impl DecodeContent for KemBmParameter {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let kdf = fields.field(context)?;
        let len = fields.field(context)?;
        let mac = fields.field(context)?;
        fields.finish()?;
        let value = Self { kdf, len, mac };
        Ok(value)
    }
}

impl DecodeInner for KemBmParameter {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for KemBmParameter {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.kdf.encoded_len(rules) + self.len.encoded_len(rules) + self.mac.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.kdf.encode_to_writer(rules, out)?;
        self.len.encode_to_writer(rules, out)?;
        self.mac.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for KemBmParameter {}

impl Tagged for KemBmParameter {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for KemBmParameter {}

impl Encode for KemBmParameter {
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
