//! RFC 4210 §5.2.8 `Rand`, what a POP challenge encrypts.
//!
//! ```text
//! Rand ::= SEQUENCE {
//!     int    INTEGER,
//!     sender GeneralName }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Integer, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};
use tc_asn1_x509_v2::name::GeneralName;

/// A random integer and the sender's name; Bouncy Castle's `Challenge.Rand`.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Rand {
    int: Asn1Integer,
    sender: GeneralName,
}

impl Rand {
    /// The integer and the sender.
    /// Variable time: branches only on the encoding structure.
    pub fn new(int: Asn1Integer, sender: GeneralName) -> Self {
        Self { int, sender }
    }

    /// Returns the random integer.
    /// Variable time: branches only on the encoding structure.
    pub fn int(&self) -> &Asn1Integer {
        &self.int
    }

    /// Returns the sender, as in the header.
    /// Variable time: branches only on the encoding structure.
    pub fn sender(&self) -> &GeneralName {
        &self.sender
    }
}

impl DecodeContent for Rand {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let int = fields.field(context)?;
        let sender = fields.field(context)?;
        fields.finish()?;
        let value = Self { int, sender };
        Ok(value)
    }
}

impl DecodeInner for Rand {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for Rand {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.int.encoded_len(rules) + self.sender.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.int.encode_to_writer(rules, out)?;
        self.sender.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for Rand {}

impl Tagged for Rand {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for Rand {}

impl Encode for Rand {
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
