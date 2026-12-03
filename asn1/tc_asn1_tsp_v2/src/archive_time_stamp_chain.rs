//! RFC 4998 §5 `ArchiveTimeStampChain`, time-stamps renewed under one hash
//! algorithm.
//!
//! ```text
//! ArchiveTimeStampChain ::= SEQUENCE OF ArchiveTimeStamp
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use std::vec::Vec;

use tc_asn1_v2::{
    Asn1SequenceOf, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};

use crate::ArchiveTimeStamp;

/// The archive time-stamps, oldest first.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct ArchiveTimeStampChain {
    archive_time_stamps: Asn1SequenceOf<ArchiveTimeStamp>,
}

impl ArchiveTimeStampChain {
    /// The elements, in order.
    /// Variable time: branches only on the encoding structure.
    pub fn new(elements: Vec<ArchiveTimeStamp>) -> Self {
        Self {
            archive_time_stamps: Asn1SequenceOf::new(elements),
        }
    }

    /// Returns the elements in order.
    /// Variable time: branches only on the encoding structure.
    pub fn archive_time_stamps(&self) -> &[ArchiveTimeStamp] {
        self.archive_time_stamps.elements()
    }
}

impl DecodeContent for ArchiveTimeStampChain {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let archive_time_stamps = Asn1SequenceOf::decode_content_from_reader(reader, context)?;
        Ok(Self {
            archive_time_stamps,
        })
    }
}

impl DecodeInner for ArchiveTimeStampChain {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for ArchiveTimeStampChain {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.archive_time_stamps.content_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.archive_time_stamps
            .encode_content_to_writer(rules, out)
    }
}

impl Decode for ArchiveTimeStampChain {}

impl Tagged for ArchiveTimeStampChain {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for ArchiveTimeStampChain {}

impl Encode for ArchiveTimeStampChain {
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
