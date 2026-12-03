//! RFC 4210 §5.1.3.1 `PBMParameter`, the parameters of a password-based MAC.
//!
//! ```text
//! PBMParameter ::= SEQUENCE {
//!     salt           OCTET STRING,
//!     owf            AlgorithmIdentifier,
//!     iterationCount INTEGER,
//!     mac            AlgorithmIdentifier }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Integer, Asn1OctetString, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Tagged, tag,
};
use tc_asn1_x509_v2::alg::AlgorithmIdentifier;

/// The salt, one-way function, iteration count and MAC of `passwordBasedMac`.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct PbmParameter {
    salt: Asn1OctetString,
    owf: AlgorithmIdentifier,
    iteration_count: Asn1Integer,
    mac: AlgorithmIdentifier,
}

impl PbmParameter {
    /// Every parameter.
    /// Variable time: branches only on the encoding structure.
    pub fn new(
        salt: Asn1OctetString,
        owf: AlgorithmIdentifier,
        iteration_count: Asn1Integer,
        mac: AlgorithmIdentifier,
    ) -> Self {
        Self {
            salt,
            owf,
            iteration_count,
            mac,
        }
    }

    /// Returns the salt.
    /// Variable time: branches only on the encoding structure.
    pub fn salt(&self) -> &Asn1OctetString {
        &self.salt
    }

    /// Returns the one-way function, a hash.
    /// Variable time: branches only on the encoding structure.
    pub fn owf(&self) -> &AlgorithmIdentifier {
        &self.owf
    }

    /// Returns how many times the hash is applied.
    /// Variable time: branches only on the encoding structure.
    pub fn iteration_count(&self) -> &Asn1Integer {
        &self.iteration_count
    }

    /// Returns the MAC algorithm.
    /// Variable time: branches only on the encoding structure.
    pub fn mac(&self) -> &AlgorithmIdentifier {
        &self.mac
    }
}

impl DecodeContent for PbmParameter {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let salt = fields.field(context)?;
        let owf = fields.field(context)?;
        let iteration_count = fields.field(context)?;
        let mac = fields.field(context)?;
        fields.finish()?;
        let value = Self {
            salt,
            owf,
            iteration_count,
            mac,
        };
        Ok(value)
    }
}

impl DecodeInner for PbmParameter {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for PbmParameter {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.salt.encoded_len(rules)
            + self.owf.encoded_len(rules)
            + self.iteration_count.encoded_len(rules)
            + self.mac.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.salt.encode_to_writer(rules, out)?;
        self.owf.encode_to_writer(rules, out)?;
        self.iteration_count.encode_to_writer(rules, out)?;
        self.mac.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for PbmParameter {}

impl Tagged for PbmParameter {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for PbmParameter {}

impl Encode for PbmParameter {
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
