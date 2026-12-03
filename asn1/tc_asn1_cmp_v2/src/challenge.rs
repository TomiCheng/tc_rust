//! RFC 4210 §5.2.8 `Challenge`, a proof-of-possession challenge for an
//! encryption key.
//!
//! ```text
//! Challenge ::= SEQUENCE {
//!     owf       AlgorithmIdentifier OPTIONAL,
//!     witness   OCTET STRING,
//!     challenge OCTET STRING }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1OctetString, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};
use tc_asn1_x509_v2::alg::AlgorithmIdentifier;

/// A hash of a random integer, and a `Rand` encrypted for the key.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Challenge {
    owf: Option<AlgorithmIdentifier>,
    witness: Asn1OctetString,
    challenge: Asn1OctetString,
}

impl Challenge {
    /// The witness and challenge, without a one-way function.
    /// Variable time: branches only on the encoding structure.
    pub fn new(witness: Asn1OctetString, challenge: Asn1OctetString) -> Self {
        Self {
            owf: None,
            witness,
            challenge,
        }
    }

    /// Sets the one-way function; the first challenge must carry it.
    /// Variable time: branches only on the encoding structure.
    pub fn with_owf(mut self, owf: AlgorithmIdentifier) -> Self {
        self.owf = Some(owf);
        self
    }

    /// Returns the one-way function, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn owf(&self) -> Option<&AlgorithmIdentifier> {
        self.owf.as_ref()
    }

    /// Returns the hash of the random integer.
    /// Variable time: branches only on the encoding structure.
    pub fn witness(&self) -> &Asn1OctetString {
        &self.witness
    }

    /// Returns the encrypted `Rand`.
    /// Variable time: branches only on the encoding structure.
    pub fn challenge(&self) -> &Asn1OctetString {
        &self.challenge
    }
}

impl DecodeContent for Challenge {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let owf = fields.field_opt(context)?;
        let witness = fields.field(context)?;
        let challenge = fields.field(context)?;
        fields.finish()?;
        let value = Self {
            owf,
            witness,
            challenge,
        };
        Ok(value)
    }
}

impl DecodeInner for Challenge {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for Challenge {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.owf.as_ref().map_or(0, |v| v.encoded_len(rules))
            + self.witness.encoded_len(rules)
            + self.challenge.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        if let Some(v) = &self.owf {
            v.encode_to_writer(rules, out)?;
        }
        self.witness.encode_to_writer(rules, out)?;
        self.challenge.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for Challenge {}

impl Tagged for Challenge {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for Challenge {}

impl Encode for Challenge {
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
