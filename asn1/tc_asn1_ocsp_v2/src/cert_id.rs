//! RFC 6960 §4.1.1 `CertID`, which names a certificate by hashes of its
//! issuer and its serial number.
//!
//! ```text
//! CertID ::= SEQUENCE {
//!     hashAlgorithm  AlgorithmIdentifier,
//!     issuerNameHash OCTET STRING, -- Hash of issuer's DN
//!     issuerKeyHash  OCTET STRING, -- Hash of issuer's public key
//!     serialNumber   CertificateSerialNumber }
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

/// A certificate as its issuer's name and key hashes and its serial number.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct CertId {
    hash_algorithm: AlgorithmIdentifier,
    issuer_name_hash: Asn1OctetString,
    issuer_key_hash: Asn1OctetString,
    serial_number: Asn1Integer,
}

impl CertId {
    /// The hash algorithm, both issuer hashes and the serial number.
    /// Variable time: branches only on the encoding structure.
    pub fn new(
        hash_algorithm: AlgorithmIdentifier,
        issuer_name_hash: Asn1OctetString,
        issuer_key_hash: Asn1OctetString,
        serial_number: Asn1Integer,
    ) -> Self {
        Self {
            hash_algorithm,
            issuer_name_hash,
            issuer_key_hash,
            serial_number,
        }
    }

    /// Returns the algorithm of both hashes.
    /// Variable time: branches only on the encoding structure.
    pub fn hash_algorithm(&self) -> &AlgorithmIdentifier {
        &self.hash_algorithm
    }

    /// Returns the hash of the issuer's DER-encoded name.
    /// Variable time: branches only on the encoding structure.
    pub fn issuer_name_hash(&self) -> &Asn1OctetString {
        &self.issuer_name_hash
    }

    /// Returns the hash of the issuer's public key bits.
    /// Variable time: branches only on the encoding structure.
    pub fn issuer_key_hash(&self) -> &Asn1OctetString {
        &self.issuer_key_hash
    }

    /// Returns the certificate's serial number.
    /// Variable time: branches only on the encoding structure.
    pub fn serial_number(&self) -> &Asn1Integer {
        &self.serial_number
    }
}

impl DecodeContent for CertId {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let hash_algorithm = fields.field(context)?;
        let issuer_name_hash = fields.field(context)?;
        let issuer_key_hash = fields.field(context)?;
        let serial_number = fields.field(context)?;
        fields.finish()?;
        let value = Self {
            hash_algorithm,
            issuer_name_hash,
            issuer_key_hash,
            serial_number,
        };
        Ok(value)
    }
}

impl DecodeInner for CertId {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for CertId {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.hash_algorithm.encoded_len(rules)
            + self.issuer_name_hash.encoded_len(rules)
            + self.issuer_key_hash.encoded_len(rules)
            + self.serial_number.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.hash_algorithm.encode_to_writer(rules, out)?;
        self.issuer_name_hash.encode_to_writer(rules, out)?;
        self.issuer_key_hash.encode_to_writer(rules, out)?;
        self.serial_number.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for CertId {}

impl Tagged for CertId {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for CertId {}

impl Encode for CertId {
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
