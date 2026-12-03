//! RFC 4211 §4.1 `POPOSigningKey`, a signature proof of possession.
//!
//! ```text
//! POPOSigningKey ::= SEQUENCE {
//!     poposkInput         [0] POPOSigningKeyInput OPTIONAL,
//!     algorithmIdentifier AlgorithmIdentifier,
//!     signature           BIT STRING }
//! ```
//!
//! The module uses implicit tags; a CHOICE under a tag is still explicit.

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1BitString, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Implicit, Tagged, tag,
};
use tc_asn1_x509_v2::alg::AlgorithmIdentifier;

use crate::crmf::PopoSigningKeyInput;

/// A signature over the request, or over `poposkInput` when present.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct PopoSigningKey {
    poposk_input: Option<PopoSigningKeyInput>,
    algorithm_identifier: AlgorithmIdentifier,
    signature: Asn1BitString,
}

impl PopoSigningKey {
    /// A signature over the request itself.
    /// Variable time: branches only on the encoding structure.
    pub fn new(algorithm_identifier: AlgorithmIdentifier, signature: Asn1BitString) -> Self {
        Self {
            poposk_input: None,
            algorithm_identifier,
            signature,
        }
    }

    /// Sets the signed input, for a template without subject or key.
    /// Variable time: branches only on the encoding structure.
    pub fn with_poposk_input(mut self, poposk_input: PopoSigningKeyInput) -> Self {
        self.poposk_input = Some(poposk_input);
        self
    }

    /// Returns the signed input, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn poposk_input(&self) -> Option<&PopoSigningKeyInput> {
        self.poposk_input.as_ref()
    }

    /// Returns the signature algorithm.
    /// Variable time: branches only on the encoding structure.
    pub fn algorithm_identifier(&self) -> &AlgorithmIdentifier {
        &self.algorithm_identifier
    }

    /// Returns the signature.
    /// Variable time: branches only on the encoding structure.
    pub fn signature(&self) -> &Asn1BitString {
        &self.signature
    }
}

impl DecodeContent for PopoSigningKey {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let poposk_input = fields.field_implicit_opt([0xa0], context)?;
        let algorithm_identifier = fields.field(context)?;
        let signature = fields.field(context)?;
        fields.finish()?;
        let value = Self {
            poposk_input,
            algorithm_identifier,
            signature,
        };
        Ok(value)
    }
}

impl DecodeInner for PopoSigningKey {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for PopoSigningKey {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.poposk_input
            .as_ref()
            .map_or(0, |v| Implicit::new(&[0xa0], v).encoded_len(rules))
            + self.algorithm_identifier.encoded_len(rules)
            + self.signature.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        if let Some(v) = &self.poposk_input {
            Implicit::new(&[0xa0], v).encode_to_writer(rules, out)?;
        }
        self.algorithm_identifier.encode_to_writer(rules, out)?;
        self.signature.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for PopoSigningKey {}

impl Tagged for PopoSigningKey {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for PopoSigningKey {}

impl Encode for PopoSigningKey {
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
