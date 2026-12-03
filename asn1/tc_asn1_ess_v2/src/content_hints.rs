//! RFC 2634 §2.9 `ContentHints`, the value of the content-hints attribute:
//! what the innermost signed content is.
//!
//! ```text
//! ContentHints ::= SEQUENCE {
//!     contentDescription UTF8String (SIZE (1..MAX)) OPTIONAL,
//!     contentType        ContentType }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Oid, Asn1Utf8String, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Tagged, tag,
};

/// The type of the innermost content and, optionally, a description of it.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct ContentHints {
    content_description: Option<Asn1Utf8String>,
    content_type: Asn1Oid,
}

impl ContentHints {
    /// The content type, without a description.
    /// Variable time: branches only on the encoding structure.
    pub fn new(content_type: Asn1Oid) -> Self {
        Self {
            content_description: None,
            content_type,
        }
    }

    /// Sets a description to show the recipient.
    /// Variable time: branches only on the encoding structure.
    pub fn with_content_description(mut self, content_description: Asn1Utf8String) -> Self {
        self.content_description = Some(content_description);
        self
    }

    /// Returns the description, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn content_description(&self) -> Option<&Asn1Utf8String> {
        self.content_description.as_ref()
    }

    /// Returns the type of the innermost content.
    /// Variable time: branches only on the encoding structure.
    pub fn content_type(&self) -> &Asn1Oid {
        &self.content_type
    }
}

impl DecodeContent for ContentHints {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let content_description = fields.field_opt(context)?;
        let content_type = fields.field(context)?;
        fields.finish()?;
        let value = Self {
            content_description,
            content_type,
        };
        Ok(value)
    }
}

impl DecodeInner for ContentHints {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for ContentHints {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.content_description
            .as_ref()
            .map_or(0, |v| v.encoded_len(rules))
            + self.content_type.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        if let Some(v) = &self.content_description {
            v.encode_to_writer(rules, out)?;
        }
        self.content_type.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for ContentHints {}

impl Tagged for ContentHints {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for ContentHints {}

impl Encode for ContentHints {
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
