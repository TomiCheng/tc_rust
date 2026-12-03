//! RFC 9480 §2.17 `CRLStatus`, a CRL the requester holds.
//!
//! ```text
//! CRLStatus ::= SEQUENCE {
//!     source     CRLSource,
//!     thisUpdate Time OPTIONAL }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent, EncodeTagged,
    EncodingOptions, Tagged, tag,
};
use tc_asn1_x509_v2::cert::Time;

use crate::CrlSource;

/// Where the CRL comes from and, optionally, its thisUpdate time.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct CrlStatus {
    source: CrlSource,
    this_update: Option<Time>,
}

impl CrlStatus {
    /// The source, without a time.
    /// Variable time: branches only on the encoding structure.
    pub fn new(source: CrlSource) -> Self {
        Self {
            source,
            this_update: None,
        }
    }

    /// Sets the thisUpdate time of the CRL held.
    /// Variable time: branches only on the encoding structure.
    pub fn with_this_update(mut self, this_update: Time) -> Self {
        self.this_update = Some(this_update);
        self
    }

    /// Returns where the CRL comes from.
    /// Variable time: branches only on the encoding structure.
    pub fn source(&self) -> &CrlSource {
        &self.source
    }

    /// Returns the thisUpdate time of the CRL held, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn this_update(&self) -> Option<&Time> {
        self.this_update.as_ref()
    }
}

impl DecodeContent for CrlStatus {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let source = fields.field(context)?;
        let this_update = fields.field_any_opt(context)?;
        fields.finish()?;
        let value = Self {
            source,
            this_update,
        };
        Ok(value)
    }
}

impl DecodeInner for CrlStatus {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for CrlStatus {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.source.encoded_len(rules)
            + self
                .this_update
                .as_ref()
                .map_or(0, |v| v.encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.source.encode_to_writer(rules, out)?;
        if let Some(v) = &self.this_update {
            v.encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for CrlStatus {}

impl Tagged for CrlStatus {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for CrlStatus {}

impl Encode for CrlStatus {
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
