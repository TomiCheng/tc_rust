//! RFC 4210 §5.2.5 `OOBCertHash`, the hash of a root CA certificate sent out of
//! band.
//!
//! ```text
//! OOBCertHash ::= SEQUENCE {
//!     hashAlg [0] AlgorithmIdentifier OPTIONAL,
//!     certId  [1] CertId              OPTIONAL,
//!     hashVal BIT STRING }
//! ```
//!
//! The module uses explicit tags.

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1BitString, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Explicit, Tagged, tag,
};
use tc_asn1_x509_v2::alg::AlgorithmIdentifier;

use crate::crmf::CertId;

/// The hash of a certificate, its algorithm, and which certificate.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct OobCertHash {
    hash_alg: Option<AlgorithmIdentifier>,
    cert_id: Option<CertId>,
    hash_val: Asn1BitString,
}

impl OobCertHash {
    /// The hash alone.
    /// Variable time: branches only on the encoding structure.
    pub fn new(hash_val: Asn1BitString) -> Self {
        Self {
            hash_alg: None,
            cert_id: None,
            hash_val,
        }
    }

    /// Sets the hash algorithm.
    /// Variable time: branches only on the encoding structure.
    pub fn with_hash_alg(mut self, hash_alg: AlgorithmIdentifier) -> Self {
        self.hash_alg = Some(hash_alg);
        self
    }

    /// Sets the certificate.
    /// Variable time: branches only on the encoding structure.
    pub fn with_cert_id(mut self, cert_id: CertId) -> Self {
        self.cert_id = Some(cert_id);
        self
    }

    /// Returns the hash algorithm, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn hash_alg(&self) -> Option<&AlgorithmIdentifier> {
        self.hash_alg.as_ref()
    }

    /// Returns the certificate, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn cert_id(&self) -> Option<&CertId> {
        self.cert_id.as_ref()
    }

    /// Returns the hash.
    /// Variable time: branches only on the encoding structure.
    pub fn hash_val(&self) -> &Asn1BitString {
        &self.hash_val
    }
}

impl DecodeContent for OobCertHash {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let hash_alg = fields.field_explicit_opt::<AlgorithmIdentifier>([0xa0], context)?;
        let cert_id = fields.field_explicit_opt::<CertId>([0xa1], context)?;
        let hash_val = fields.field(context)?;
        fields.finish()?;
        let value = Self {
            hash_alg,
            cert_id,
            hash_val,
        };
        Ok(value)
    }
}

impl DecodeInner for OobCertHash {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for OobCertHash {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.hash_alg
            .as_ref()
            .map_or(0, |v| Explicit::new(&[0xa0], v).encoded_len(rules))
            + self
                .cert_id
                .as_ref()
                .map_or(0, |v| Explicit::new(&[0xa1], v).encoded_len(rules))
            + self.hash_val.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        if let Some(v) = &self.hash_alg {
            Explicit::new(&[0xa0], v).encode_to_writer(rules, out)?;
        }
        if let Some(v) = &self.cert_id {
            Explicit::new(&[0xa1], v).encode_to_writer(rules, out)?;
        }
        self.hash_val.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for OobCertHash {}

impl Tagged for OobCertHash {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for OobCertHash {}

impl Encode for OobCertHash {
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
