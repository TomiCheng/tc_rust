//! RFC 6960 §4.1.1 `Signature`, the optional signature of a request.
//!
//! ```text
//! Signature ::= SEQUENCE {
//!     signatureAlgorithm AlgorithmIdentifier,
//!     signature          BIT STRING,
//!     certs              [0] EXPLICIT SEQUENCE OF Certificate OPTIONAL }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use std::vec::Vec;

use tc_asn1_v2::{
    Asn1BitString, Asn1SequenceOf, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Explicit, Tagged, tag,
};
use tc_asn1_x509_v2::alg::AlgorithmIdentifier;
use tc_asn1_x509_v2::cert::Certificate;

/// The requestor's signature over the `TBSRequest`, and certificates to check it.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Signature {
    signature_algorithm: AlgorithmIdentifier,
    signature: Asn1BitString,
    certs: Option<Asn1SequenceOf<Certificate>>,
}

impl Signature {
    /// The signature algorithm and value, without certificates.
    /// Variable time: branches only on the encoding structure.
    pub fn new(signature_algorithm: AlgorithmIdentifier, signature: Asn1BitString) -> Self {
        Self {
            signature_algorithm,
            signature,
            certs: None,
        }
    }

    /// Sets the certificates that help verify the signature.
    /// Variable time: branches only on the encoding structure.
    pub fn with_certs(mut self, certs: Vec<Certificate>) -> Self {
        self.certs = Some(Asn1SequenceOf::new(certs));
        self
    }

    /// Returns the signature algorithm.
    /// Variable time: branches only on the encoding structure.
    pub fn signature_algorithm(&self) -> &AlgorithmIdentifier {
        &self.signature_algorithm
    }

    /// Returns the signature value.
    /// Variable time: branches only on the encoding structure.
    pub fn signature(&self) -> &Asn1BitString {
        &self.signature
    }

    /// Returns the certificates in order, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn certs(&self) -> Option<&[Certificate]> {
        self.certs.as_ref().map(Asn1SequenceOf::elements)
    }
}

impl DecodeContent for Signature {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let signature_algorithm = fields.field(context)?;
        let signature = fields.field(context)?;
        let certs = fields.field_explicit_opt::<Asn1SequenceOf<Certificate>>([0xa0], context)?;
        fields.finish()?;
        let value = Self {
            signature_algorithm,
            signature,
            certs,
        };
        Ok(value)
    }
}

impl DecodeInner for Signature {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for Signature {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.signature_algorithm.encoded_len(rules)
            + self.signature.encoded_len(rules)
            + self
                .certs
                .as_ref()
                .map_or(0, |v| Explicit::new(&[0xa0], v).encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.signature_algorithm.encode_to_writer(rules, out)?;
        self.signature.encode_to_writer(rules, out)?;
        if let Some(v) = &self.certs {
            Explicit::new(&[0xa0], v).encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for Signature {}

impl Tagged for Signature {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for Signature {}

impl Encode for Signature {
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
