//! RFC 4998 §4.2 `ArchiveTimeStamp`, a time-stamp over the root of a hash tree.
//!
//! ```text
//! ArchiveTimeStamp ::= SEQUENCE {
//!     digestAlgorithm [0] AlgorithmIdentifier          OPTIONAL,
//!     attributes      [1] Attributes                   OPTIONAL,
//!     reducedHashtree [2] SEQUENCE OF PartialHashtree  OPTIONAL,
//!     timeStamp       ContentInfo }
//! Attributes ::= SET SIZE (1..MAX) OF Attribute
//! ```
//!
//! The module uses implicit tags.

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use std::vec::Vec;

use tc_asn1_cms_v2::content::ContentInfo;
use tc_asn1_v2::{
    Asn1SequenceOf, Asn1SetOf, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Implicit, Tagged, tag,
};
use tc_asn1_x500_v2::Attribute;
use tc_asn1_x509_v2::alg::AlgorithmIdentifier;

use crate::PartialHashtree;

/// A time-stamp, the reduced hash tree that leads to what it signs, and the
/// algorithm of that tree.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct ArchiveTimeStamp {
    digest_algorithm: Option<AlgorithmIdentifier>,
    attributes: Option<Asn1SetOf<Attribute>>,
    reduced_hashtree: Option<Asn1SequenceOf<PartialHashtree>>,
    time_stamp: ContentInfo,
}

impl ArchiveTimeStamp {
    /// The time-stamp alone, for a single data object.
    /// Variable time: branches only on the encoding structure.
    pub fn new(time_stamp: ContentInfo) -> Self {
        Self {
            digest_algorithm: None,
            attributes: None,
            reduced_hashtree: None,
            time_stamp,
        }
    }

    /// Sets the hash algorithm of the tree, when the time-stamp does not say it.
    /// Variable time: branches only on the encoding structure.
    pub fn with_digest_algorithm(mut self, digest_algorithm: AlgorithmIdentifier) -> Self {
        self.digest_algorithm = Some(digest_algorithm);
        self
    }

    /// Sets the attributes.
    /// Variable time: branches only on the encoding structure.
    pub fn with_attributes(mut self, attributes: Vec<Attribute>) -> Self {
        self.attributes = Some(Asn1SetOf::new(attributes));
        self
    }

    /// Sets the reduced hash tree, leaf level first.
    /// Variable time: branches only on the encoding structure.
    pub fn with_reduced_hashtree(mut self, reduced_hashtree: Vec<PartialHashtree>) -> Self {
        self.reduced_hashtree = Some(Asn1SequenceOf::new(reduced_hashtree));
        self
    }

    /// Returns the hash algorithm of the tree, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn digest_algorithm(&self) -> Option<&AlgorithmIdentifier> {
        self.digest_algorithm.as_ref()
    }

    /// Returns the attributes, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn attributes(&self) -> Option<&[Attribute]> {
        self.attributes.as_ref().map(Asn1SetOf::members)
    }

    /// Returns the reduced hash tree, leaf level first, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn reduced_hashtree(&self) -> Option<&[PartialHashtree]> {
        self.reduced_hashtree.as_ref().map(Asn1SequenceOf::elements)
    }

    /// Returns the time-stamp token.
    /// Variable time: branches only on the encoding structure.
    pub fn time_stamp(&self) -> &ContentInfo {
        &self.time_stamp
    }
}

impl DecodeContent for ArchiveTimeStamp {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let digest_algorithm = fields.field_implicit_opt([0xa0], context)?;
        let attributes = fields.field_implicit_opt([0xa1], context)?;
        let reduced_hashtree = fields.field_implicit_opt([0xa2], context)?;
        let time_stamp = fields.field(context)?;
        fields.finish()?;
        let value = Self {
            digest_algorithm,
            attributes,
            reduced_hashtree,
            time_stamp,
        };
        Ok(value)
    }
}

impl DecodeInner for ArchiveTimeStamp {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for ArchiveTimeStamp {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.digest_algorithm
            .as_ref()
            .map_or(0, |v| Implicit::new(&[0xa0], v).encoded_len(rules))
            + self
                .attributes
                .as_ref()
                .map_or(0, |v| Implicit::new(&[0xa1], v).encoded_len(rules))
            + self
                .reduced_hashtree
                .as_ref()
                .map_or(0, |v| Implicit::new(&[0xa2], v).encoded_len(rules))
            + self.time_stamp.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        if let Some(v) = &self.digest_algorithm {
            Implicit::new(&[0xa0], v).encode_to_writer(rules, out)?;
        }
        if let Some(v) = &self.attributes {
            Implicit::new(&[0xa1], v).encode_to_writer(rules, out)?;
        }
        if let Some(v) = &self.reduced_hashtree {
            Implicit::new(&[0xa2], v).encode_to_writer(rules, out)?;
        }
        self.time_stamp.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for ArchiveTimeStamp {}

impl Tagged for ArchiveTimeStamp {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for ArchiveTimeStamp {}

impl Encode for ArchiveTimeStamp {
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
