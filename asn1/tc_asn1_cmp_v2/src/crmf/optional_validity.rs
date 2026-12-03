//! RFC 4211 §5 `OptionalValidity`, the validity a requester asks for.
//!
//! ```text
//! OptionalValidity ::= SEQUENCE {
//!     notBefore [0] Time OPTIONAL,
//!     notAfter  [1] Time OPTIONAL } -- at least one MUST be present
//! ```
//!
//! `Time` is a CHOICE, so its tags are explicit.

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent, EncodeTagged,
    EncodingOptions, Explicit, Tagged, tag,
};
use tc_asn1_x509_v2::cert::Time;

/// The start and end of the validity asked for.
#[derive(Clone, Debug, Default, Eq, PartialEq, Hash)]
pub struct OptionalValidity {
    not_before: Option<Time>,
    not_after: Option<Time>,
}

impl OptionalValidity {
    /// A validity with both bounds absent; RFC 4211 wants at least one.
    /// Variable time: branches only on the encoding structure.
    pub fn new() -> Self {
        Self {
            not_before: None,
            not_after: None,
        }
    }

    /// Sets the start.
    /// Variable time: branches only on the encoding structure.
    pub fn with_not_before(mut self, not_before: Time) -> Self {
        self.not_before = Some(not_before);
        self
    }

    /// Sets the end.
    /// Variable time: branches only on the encoding structure.
    pub fn with_not_after(mut self, not_after: Time) -> Self {
        self.not_after = Some(not_after);
        self
    }

    /// Returns the start, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn not_before(&self) -> Option<&Time> {
        self.not_before.as_ref()
    }

    /// Returns the end, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn not_after(&self) -> Option<&Time> {
        self.not_after.as_ref()
    }
}

impl DecodeContent for OptionalValidity {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let not_before = fields.field_explicit_opt::<Time>([0xa0], context)?;
        let not_after = fields.field_explicit_opt::<Time>([0xa1], context)?;
        fields.finish()?;
        let value = Self {
            not_before,
            not_after,
        };
        Ok(value)
    }
}

impl DecodeInner for OptionalValidity {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for OptionalValidity {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.not_before
            .as_ref()
            .map_or(0, |v| Explicit::new(&[0xa0], v).encoded_len(rules))
            + self
                .not_after
                .as_ref()
                .map_or(0, |v| Explicit::new(&[0xa1], v).encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        if let Some(v) = &self.not_before {
            Explicit::new(&[0xa0], v).encode_to_writer(rules, out)?;
        }
        if let Some(v) = &self.not_after {
            Explicit::new(&[0xa1], v).encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for OptionalValidity {}

impl Tagged for OptionalValidity {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for OptionalValidity {}

impl Encode for OptionalValidity {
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
