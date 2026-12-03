//! RFC 5126 §5.11.3 `SignerAttribute`, the value of the signer-attributes
//! attribute.
//!
//! ```text
//! SignerAttribute ::= SEQUENCE OF CHOICE {
//!     claimedAttributes   [0] ClaimedAttributes,
//!     certifiedAttributes [1] CertifiedAttributes }
//! ClaimedAttributes ::= SEQUENCE OF Attribute
//! CertifiedAttributes ::= AttributeCertificate
//! ```
//!
//! Bouncy Castle reads only the first entry; this type reads them all.

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use std::vec::Vec;

use tc_asn1_v2::{
    Asn1SequenceOf, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};

use crate::SignerAttributeEntry;

/// The signer's claimed and certified attributes, such as its role.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct SignerAttribute {
    entries: Asn1SequenceOf<SignerAttributeEntry>,
}

impl SignerAttribute {
    /// The elements, in order.
    /// Variable time: branches only on the encoding structure.
    pub fn new(elements: Vec<SignerAttributeEntry>) -> Self {
        Self {
            entries: Asn1SequenceOf::new(elements),
        }
    }

    /// Returns the elements in order.
    /// Variable time: branches only on the encoding structure.
    pub fn entries(&self) -> &[SignerAttributeEntry] {
        self.entries.elements()
    }
}

impl DecodeContent for SignerAttribute {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let entries = Asn1SequenceOf::decode_content_from_reader(reader, context)?;
        Ok(Self { entries })
    }
}

impl DecodeInner for SignerAttribute {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for SignerAttribute {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.entries.content_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.entries.encode_content_to_writer(rules, out)
    }
}

impl Decode for SignerAttribute {}

impl Tagged for SignerAttribute {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for SignerAttribute {}

impl Encode for SignerAttribute {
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
