//! RFC 4998 §2.1 `CryptoInfos`, data such as certificates and CRLs that
//! help verify an evidence record.
//!
//! ```text
//! CryptoInfos ::= SEQUENCE SIZE (1..MAX) OF Attribute
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use std::vec::Vec;

use tc_asn1_v2::{
    Asn1Error, Asn1SequenceOf, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Tagged, tag,
};
use tc_asn1_x500_v2::Attribute;

/// One or more attributes.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct CryptoInfos {
    attributes: Asn1SequenceOf<Attribute>,
}

impl CryptoInfos {
    /// The elements, in order. None is `MalformedValue`.
    /// Variable time: branches only on the encoding structure.
    pub fn new(elements: Vec<Attribute>) -> Result<Self, Asn1Error> {
        if elements.is_empty() {
            return Err(Asn1Error::MalformedValue);
        }
        Ok(Self {
            attributes: Asn1SequenceOf::new(elements),
        })
    }

    /// Returns the elements in order.
    /// Variable time: branches only on the encoding structure.
    pub fn attributes(&self) -> &[Attribute] {
        self.attributes.elements()
    }
}

impl DecodeContent for CryptoInfos {
    const CONSTRUCTED: bool = true;
    /// An empty sequence is `MalformedValue`.
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let attributes = Asn1SequenceOf::decode_content_from_reader(reader, context)?;
        if attributes.elements().is_empty() {
            return Err(Asn1Error::MalformedValue.into());
        }
        Ok(Self { attributes })
    }
}

impl DecodeInner for CryptoInfos {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for CryptoInfos {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.attributes.content_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.attributes.encode_content_to_writer(rules, out)
    }
}

impl Decode for CryptoInfos {}

impl Tagged for CryptoInfos {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for CryptoInfos {}

impl Encode for CryptoInfos {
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
