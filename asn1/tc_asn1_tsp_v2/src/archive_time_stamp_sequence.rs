//! RFC 4998 §5 `ArchiveTimeStampSequence`, chains renewed as hash algorithms
//! age.
//!
//! ```text
//! ArchiveTimeStampSequence ::= SEQUENCE OF ArchiveTimeStampChain
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use std::vec::Vec;

use tc_asn1_v2::{
    Asn1SequenceOf, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};

use crate::ArchiveTimeStampChain;

/// The chains, oldest first.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct ArchiveTimeStampSequence {
    chains: Asn1SequenceOf<ArchiveTimeStampChain>,
}

impl ArchiveTimeStampSequence {
    /// The elements, in order.
    /// Variable time: branches only on the encoding structure.
    pub fn new(elements: Vec<ArchiveTimeStampChain>) -> Self {
        Self {
            chains: Asn1SequenceOf::new(elements),
        }
    }

    /// Returns the elements in order.
    /// Variable time: branches only on the encoding structure.
    pub fn chains(&self) -> &[ArchiveTimeStampChain] {
        self.chains.elements()
    }
}

impl DecodeContent for ArchiveTimeStampSequence {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let chains = Asn1SequenceOf::decode_content_from_reader(reader, context)?;
        Ok(Self { chains })
    }
}

impl DecodeInner for ArchiveTimeStampSequence {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for ArchiveTimeStampSequence {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.chains.content_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.chains.encode_content_to_writer(rules, out)
    }
}

impl Decode for ArchiveTimeStampSequence {}

impl Tagged for ArchiveTimeStampSequence {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for ArchiveTimeStampSequence {}

impl Encode for ArchiveTimeStampSequence {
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
