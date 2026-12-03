//! RFC 5035 §4 `ESSCertIDv2`, a certificate by its hash under any algorithm.
//!
//! ```text
//! ESSCertIDv2 ::= SEQUENCE {
//!     hashAlgorithm AlgorithmIdentifier DEFAULT {algorithm id-sha256},
//!     certHash      Hash,
//!     issuerSerial  IssuerSerial OPTIONAL }
//! ```
//!
//! A written default `hashAlgorithm` is accepted under BER and rejected under
//! DER; encoding omits it. SHA-256 with NULL parameters is not the default.

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1OctetString, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, NamedOid, Tagged, tag,
};
use tc_asn1_x509_v2::alg::AlgorithmIdentifier;
use tc_asn1_x509_v2::attr::IssuerSerial;

/// The hash of a whole certificate, its algorithm, and optionally the issuer and
/// serial.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct EssCertIdV2 {
    hash_algorithm: AlgorithmIdentifier,
    cert_hash: Asn1OctetString,
    issuer_serial: Option<IssuerSerial>,
}

impl EssCertIdV2 {
    /// The SHA-256 hash of the certificate, without the issuer and serial.
    /// Variable time: branches only on the encoding structure.
    pub fn new(cert_hash: Asn1OctetString) -> Self {
        Self {
            hash_algorithm: default_hash_algorithm(),
            cert_hash,
            issuer_serial: None,
        }
    }

    /// Sets the hash algorithm.
    /// Variable time: branches only on the encoding structure.
    pub fn with_hash_algorithm(mut self, hash_algorithm: AlgorithmIdentifier) -> Self {
        self.hash_algorithm = hash_algorithm;
        self
    }

    /// Sets the issuer and serial.
    /// Variable time: branches only on the encoding structure.
    pub fn with_issuer_serial(mut self, issuer_serial: IssuerSerial) -> Self {
        self.issuer_serial = Some(issuer_serial);
        self
    }

    /// Returns the hash algorithm, SHA-256 when absent.
    /// Variable time: branches only on the encoding structure.
    pub fn hash_algorithm(&self) -> &AlgorithmIdentifier {
        &self.hash_algorithm
    }

    /// Returns the hash of the certificate.
    /// Variable time: branches only on the encoding structure.
    pub fn cert_hash(&self) -> &Asn1OctetString {
        &self.cert_hash
    }

    /// Returns the issuer and serial, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn issuer_serial(&self) -> Option<&IssuerSerial> {
        self.issuer_serial.as_ref()
    }
}

const ID_SHA256: NamedOid = NamedOid::new(
    &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
    "2.16.840.1.101.3.4.2.1",
    "id-sha256",
);

/// `{algorithm id-sha256}`, without parameters.
fn default_hash_algorithm() -> AlgorithmIdentifier {
    AlgorithmIdentifier::new(ID_SHA256.oid())
}

impl DecodeContent for EssCertIdV2 {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let hash_algorithm = fields.field_default(default_hash_algorithm(), context)?;
        let cert_hash = fields.field(context)?;
        let issuer_serial = fields.field_opt(context)?;
        fields.finish()?;
        let value = Self {
            hash_algorithm,
            cert_hash,
            issuer_serial,
        };
        Ok(value)
    }
}

impl DecodeInner for EssCertIdV2 {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for EssCertIdV2 {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        (if self.hash_algorithm != default_hash_algorithm() {
            self.hash_algorithm.encoded_len(rules)
        } else {
            0
        }) + self.cert_hash.encoded_len(rules)
            + self
                .issuer_serial
                .as_ref()
                .map_or(0, |v| v.encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        if self.hash_algorithm != default_hash_algorithm() {
            self.hash_algorithm.encode_to_writer(rules, out)?;
        }
        self.cert_hash.encode_to_writer(rules, out)?;
        if let Some(v) = &self.issuer_serial {
            v.encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for EssCertIdV2 {}

impl Tagged for EssCertIdV2 {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for EssCertIdV2 {}

impl Encode for EssCertIdV2 {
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
