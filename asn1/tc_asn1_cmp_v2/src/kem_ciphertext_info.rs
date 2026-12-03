//! RFC 9810 §5.1.3.4 `KemCiphertextInfo`, a KEM ciphertext.
//!
//! ```text
//! KemCiphertextInfo ::= SEQUENCE {
//!     kem AlgorithmIdentifier{KEM-ALGORITHM, {...}},
//!     ct  OCTET STRING }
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

/// The KEM and its ciphertext.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct KemCiphertextInfo {
    kem: AlgorithmIdentifier,
    ct: Asn1OctetString,
}

impl KemCiphertextInfo {
    /// The KEM and the ciphertext.
    /// Variable time: branches only on the encoding structure.
    pub fn new(kem: AlgorithmIdentifier, ct: Asn1OctetString) -> Self {
        Self { kem, ct }
    }

    /// Returns the KEM.
    /// Variable time: branches only on the encoding structure.
    pub fn kem(&self) -> &AlgorithmIdentifier {
        &self.kem
    }

    /// Returns the ciphertext.
    /// Variable time: branches only on the encoding structure.
    pub fn ct(&self) -> &Asn1OctetString {
        &self.ct
    }
}

impl DecodeContent for KemCiphertextInfo {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let kem = fields.field(context)?;
        let ct = fields.field(context)?;
        fields.finish()?;
        let value = Self { kem, ct };
        Ok(value)
    }
}

impl DecodeInner for KemCiphertextInfo {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for KemCiphertextInfo {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.kem.encoded_len(rules) + self.ct.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.kem.encode_to_writer(rules, out)?;
        self.ct.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for KemCiphertextInfo {}

impl Tagged for KemCiphertextInfo {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for KemCiphertextInfo {}

impl Encode for KemCiphertextInfo {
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
