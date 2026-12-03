//! RFC 5126 §5.8.1 `OtherHashAlgAndValue`, a hash with its algorithm.
//!
//! ```text
//! OtherHashAlgAndValue ::= SEQUENCE {
//!     hashAlgorithm AlgorithmIdentifier,
//!     hashValue     OtherHashValue }
//! OtherHashValue ::= OCTET STRING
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

/// A hash value and the algorithm that produced it.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct OtherHashAlgAndValue {
    hash_algorithm: AlgorithmIdentifier,
    hash_value: Asn1OctetString,
}

impl OtherHashAlgAndValue {
    /// The algorithm and the hash value.
    /// Variable time: branches only on the encoding structure.
    pub fn new(hash_algorithm: AlgorithmIdentifier, hash_value: Asn1OctetString) -> Self {
        Self {
            hash_algorithm,
            hash_value,
        }
    }

    /// Returns the hash algorithm.
    /// Variable time: branches only on the encoding structure.
    pub fn hash_algorithm(&self) -> &AlgorithmIdentifier {
        &self.hash_algorithm
    }

    /// Returns the hash value.
    /// Variable time: branches only on the encoding structure.
    pub fn hash_value(&self) -> &Asn1OctetString {
        &self.hash_value
    }
}

impl DecodeContent for OtherHashAlgAndValue {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let hash_algorithm = fields.field(context)?;
        let hash_value = fields.field(context)?;
        fields.finish()?;
        let value = Self {
            hash_algorithm,
            hash_value,
        };
        Ok(value)
    }
}

impl DecodeInner for OtherHashAlgAndValue {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for OtherHashAlgAndValue {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.hash_algorithm.encoded_len(rules) + self.hash_value.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.hash_algorithm.encode_to_writer(rules, out)?;
        self.hash_value.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for OtherHashAlgAndValue {}

impl Tagged for OtherHashAlgAndValue {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for OtherHashAlgAndValue {}

impl Encode for OtherHashAlgAndValue {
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
