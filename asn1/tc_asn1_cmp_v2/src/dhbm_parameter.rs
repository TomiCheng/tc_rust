//! RFC 4210 §5.1.3.2 `DHBMParameter`, the parameters of a Diffie-Hellman based MAC.
//!
//! ```text
//! DHBMParameter ::= SEQUENCE {
//!     owf AlgorithmIdentifier,
//!     mac AlgorithmIdentifier }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent, EncodeTagged,
    EncodingOptions, Tagged, tag,
};
use tc_asn1_x509_v2::alg::AlgorithmIdentifier;

/// The one-way function and MAC of `dhBasedMac`.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct DhbmParameter {
    owf: AlgorithmIdentifier,
    mac: AlgorithmIdentifier,
}

impl DhbmParameter {
    /// Both algorithms.
    /// Variable time: branches only on the encoding structure.
    pub fn new(owf: AlgorithmIdentifier, mac: AlgorithmIdentifier) -> Self {
        Self { owf, mac }
    }

    /// Returns the one-way function, a hash.
    /// Variable time: branches only on the encoding structure.
    pub fn owf(&self) -> &AlgorithmIdentifier {
        &self.owf
    }

    /// Returns the MAC algorithm.
    /// Variable time: branches only on the encoding structure.
    pub fn mac(&self) -> &AlgorithmIdentifier {
        &self.mac
    }
}

impl DecodeContent for DhbmParameter {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let owf = fields.field(context)?;
        let mac = fields.field(context)?;
        fields.finish()?;
        let value = Self { owf, mac };
        Ok(value)
    }
}

impl DecodeInner for DhbmParameter {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for DhbmParameter {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.owf.encoded_len(rules) + self.mac.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.owf.encode_to_writer(rules, out)?;
        self.mac.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for DhbmParameter {}

impl Tagged for DhbmParameter {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for DhbmParameter {}

impl Encode for DhbmParameter {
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
