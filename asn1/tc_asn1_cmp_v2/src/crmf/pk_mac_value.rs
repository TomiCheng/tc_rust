//! RFC 4211 §4.1 `PKMACValue`, a password-based MAC over a public key.
//!
//! ```text
//! PKMACValue ::= SEQUENCE {
//!     algId AlgorithmIdentifier,
//!     value BIT STRING }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1BitString, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};
use tc_asn1_x509_v2::alg::AlgorithmIdentifier;

/// The MAC algorithm, such as `CrmfId::PASSWORD_BASED_MAC`, and the MAC.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct PkMacValue {
    alg_id: AlgorithmIdentifier,
    value: Asn1BitString,
}

impl PkMacValue {
    /// The algorithm and the MAC.
    /// Variable time: branches only on the encoding structure.
    pub fn new(alg_id: AlgorithmIdentifier, value: Asn1BitString) -> Self {
        Self { alg_id, value }
    }

    /// Returns the MAC algorithm.
    /// Variable time: branches only on the encoding structure.
    pub fn alg_id(&self) -> &AlgorithmIdentifier {
        &self.alg_id
    }

    /// Returns the MAC.
    /// Variable time: branches only on the encoding structure.
    pub fn value(&self) -> &Asn1BitString {
        &self.value
    }
}

impl DecodeContent for PkMacValue {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let alg_id = fields.field(context)?;
        let value = fields.field(context)?;
        fields.finish()?;
        let value = Self { alg_id, value };
        Ok(value)
    }
}

impl DecodeInner for PkMacValue {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for PkMacValue {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.alg_id.encoded_len(rules) + self.value.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.alg_id.encode_to_writer(rules, out)?;
        self.value.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for PkMacValue {}

impl Tagged for PkMacValue {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for PkMacValue {}

impl Encode for PkMacValue {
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
