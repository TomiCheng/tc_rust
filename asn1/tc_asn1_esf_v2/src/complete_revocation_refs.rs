//! RFC 5126 §6.2.2 `CompleteRevocationRefs`, the value of the
//! complete-revocation-references attribute.
//!
//! ```text
//! CompleteRevocationRefs ::= SEQUENCE OF CrlOcspRef
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use std::vec::Vec;

use tc_asn1_v2::{
    Asn1SequenceOf, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};

use crate::CrlOcspRef;

/// The revocation data used to validate the signature, one entry per
/// certificate.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct CompleteRevocationRefs {
    refs: Asn1SequenceOf<CrlOcspRef>,
}

impl CompleteRevocationRefs {
    /// The elements, in order.
    /// Variable time: branches only on the encoding structure.
    pub fn new(elements: Vec<CrlOcspRef>) -> Self {
        Self {
            refs: Asn1SequenceOf::new(elements),
        }
    }

    /// Returns the elements in order.
    /// Variable time: branches only on the encoding structure.
    pub fn refs(&self) -> &[CrlOcspRef] {
        self.refs.elements()
    }
}

impl DecodeContent for CompleteRevocationRefs {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let refs = Asn1SequenceOf::decode_content_from_reader(reader, context)?;
        Ok(Self { refs })
    }
}

impl DecodeInner for CompleteRevocationRefs {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for CompleteRevocationRefs {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.refs.content_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.refs.encode_content_to_writer(rules, out)
    }
}

impl Decode for CompleteRevocationRefs {}

impl Tagged for CompleteRevocationRefs {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for CompleteRevocationRefs {}

impl Encode for CompleteRevocationRefs {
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
