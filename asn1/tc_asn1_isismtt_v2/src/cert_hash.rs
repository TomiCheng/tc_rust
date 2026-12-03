//! Common PKI `CertHash`, the value of the certHash OCSP extension: the
//! hash of the certificate whose status was asked.
//!
//! ```text
//! CertHash ::= SEQUENCE {
//!     hashAlgorithm   AlgorithmIdentifier,
//!     certificateHash OCTET STRING }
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

/// The hash of a whole certificate and its algorithm.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct CertHash {
    hash_algorithm: AlgorithmIdentifier,
    certificate_hash: Asn1OctetString,
}

impl CertHash {
    /// The algorithm and the hash.
    /// Variable time: branches only on the encoding structure.
    pub fn new(hash_algorithm: AlgorithmIdentifier, certificate_hash: Asn1OctetString) -> Self {
        Self {
            hash_algorithm,
            certificate_hash,
        }
    }

    /// Returns the hash algorithm.
    /// Variable time: branches only on the encoding structure.
    pub fn hash_algorithm(&self) -> &AlgorithmIdentifier {
        &self.hash_algorithm
    }

    /// Returns the hash of the certificate.
    /// Variable time: branches only on the encoding structure.
    pub fn certificate_hash(&self) -> &Asn1OctetString {
        &self.certificate_hash
    }
}

impl DecodeContent for CertHash {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let hash_algorithm = fields.field(context)?;
        let certificate_hash = fields.field(context)?;
        fields.finish()?;
        let value = Self {
            hash_algorithm,
            certificate_hash,
        };
        Ok(value)
    }
}

impl DecodeInner for CertHash {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for CertHash {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.hash_algorithm.encoded_len(rules) + self.certificate_hash.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.hash_algorithm.encode_to_writer(rules, out)?;
        self.certificate_hash.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for CertHash {}

impl Tagged for CertHash {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for CertHash {}

impl Encode for CertHash {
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
