//! RFC 3161 §2.4.1 `MessageImprint`, the hash of the data time-stamped.
//!
//! ```text
//! MessageImprint ::= SEQUENCE {
//!     hashAlgorithm AlgorithmIdentifier,
//!     hashedMessage OCTET STRING }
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

/// A hash algorithm and the hash of the data.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct MessageImprint {
    hash_algorithm: AlgorithmIdentifier,
    hashed_message: Asn1OctetString,
}

impl MessageImprint {
    /// The hash algorithm and the hash.
    /// Variable time: branches only on the encoding structure.
    pub fn new(hash_algorithm: AlgorithmIdentifier, hashed_message: Asn1OctetString) -> Self {
        Self {
            hash_algorithm,
            hashed_message,
        }
    }

    /// Returns the hash algorithm.
    /// Variable time: branches only on the encoding structure.
    pub fn hash_algorithm(&self) -> &AlgorithmIdentifier {
        &self.hash_algorithm
    }

    /// Returns the hash of the data.
    /// Variable time: branches only on the encoding structure.
    pub fn hashed_message(&self) -> &Asn1OctetString {
        &self.hashed_message
    }
}

impl DecodeContent for MessageImprint {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let hash_algorithm = fields.field(context)?;
        let hashed_message = fields.field(context)?;
        fields.finish()?;
        let value = Self {
            hash_algorithm,
            hashed_message,
        };
        Ok(value)
    }
}

impl DecodeInner for MessageImprint {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for MessageImprint {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.hash_algorithm.encoded_len(rules) + self.hashed_message.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.hash_algorithm.encode_to_writer(rules, out)?;
        self.hashed_message.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for MessageImprint {}

impl Tagged for MessageImprint {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for MessageImprint {}

impl Encode for MessageImprint {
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
