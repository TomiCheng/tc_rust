//! RFC 3161 §2.4.2 `Accuracy`, the deviation around the time in a token.
//!
//! ```text
//! Accuracy ::= SEQUENCE {
//!     seconds    INTEGER           OPTIONAL,
//!     millis [0] INTEGER (1..999)  OPTIONAL,
//!     micros [1] INTEGER (1..999)  OPTIONAL }
//! ```
//!
//! The module uses implicit tags, so `millis` is `80` and `micros` `81`.

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Error, Asn1Integer, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Implicit, Tagged, tag,
};

/// Seconds, milliseconds and microseconds, any of which may be absent and
/// count as zero.
#[derive(Clone, Debug, Default, Eq, PartialEq, Hash)]
pub struct Accuracy {
    seconds: Option<Asn1Integer>,
    millis: Option<Asn1Integer>,
    micros: Option<Asn1Integer>,
}

impl Accuracy {
    /// An accuracy with every field absent.
    /// Variable time: branches only on the encoding structure.
    pub fn new() -> Self {
        Self {
            seconds: None,
            millis: None,
            micros: None,
        }
    }

    /// Sets the seconds.
    /// Variable time: branches only on the encoding structure.
    pub fn with_seconds(mut self, seconds: Asn1Integer) -> Self {
        self.seconds = Some(seconds);
        self
    }

    /// Sets the milliseconds; outside 1 to 999 is `MalformedValue`.
    /// Variable time: branches only on the encoding structure.
    pub fn with_millis(mut self, millis: Asn1Integer) -> Result<Self, Asn1Error> {
        self.millis = Some(sub_second(millis)?);
        Ok(self)
    }

    /// Sets the microseconds; outside 1 to 999 is `MalformedValue`.
    /// Variable time: branches only on the encoding structure.
    pub fn with_micros(mut self, micros: Asn1Integer) -> Result<Self, Asn1Error> {
        self.micros = Some(sub_second(micros)?);
        Ok(self)
    }

    /// Returns the seconds, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn seconds(&self) -> Option<&Asn1Integer> {
        self.seconds.as_ref()
    }

    /// Returns the milliseconds, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn millis(&self) -> Option<&Asn1Integer> {
        self.millis.as_ref()
    }

    /// Returns the microseconds, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn micros(&self) -> Option<&Asn1Integer> {
        self.micros.as_ref()
    }
}

/// `MalformedValue` outside the `(1..999)` constraint.
fn sub_second(value: Asn1Integer) -> Result<Asn1Integer, Asn1Error> {
    match u16::try_from(&value) {
        Ok(1..=999) => Ok(value),
        _ => Err(Asn1Error::MalformedValue),
    }
}

impl DecodeContent for Accuracy {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let seconds = fields.field_opt(context)?;
        let millis = fields
            .field_implicit_opt([0x80], context)?
            .map(sub_second)
            .transpose()?;
        let micros = fields
            .field_implicit_opt([0x81], context)?
            .map(sub_second)
            .transpose()?;
        fields.finish()?;
        let value = Self {
            seconds,
            millis,
            micros,
        };
        Ok(value)
    }
}

impl DecodeInner for Accuracy {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for Accuracy {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.seconds.as_ref().map_or(0, |v| v.encoded_len(rules))
            + self
                .millis
                .as_ref()
                .map_or(0, |v| Implicit::new(&[0x80], v).encoded_len(rules))
            + self
                .micros
                .as_ref()
                .map_or(0, |v| Implicit::new(&[0x81], v).encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        if let Some(v) = &self.seconds {
            v.encode_to_writer(rules, out)?;
        }
        if let Some(v) = &self.millis {
            Implicit::new(&[0x80], v).encode_to_writer(rules, out)?;
        }
        if let Some(v) = &self.micros {
            Implicit::new(&[0x81], v).encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for Accuracy {}

impl Tagged for Accuracy {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for Accuracy {}

impl Encode for Accuracy {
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
