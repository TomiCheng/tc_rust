//! RFC 4210 §5.1 `PKIMessages`, CMP messages sent together.
//!
//! ```text
//! PKIMessages ::= SEQUENCE SIZE (1..MAX) OF PKIMessage
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use std::vec::Vec;

use tc_asn1_v2::{
    Asn1Error, Asn1SequenceOf, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Tagged, tag,
};

use crate::PkiMessage;

/// One or more messages, also the body of a nested message.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct PkiMessages {
    messages: Asn1SequenceOf<PkiMessage>,
}

impl PkiMessages {
    /// The elements, in order. None is `MalformedValue`.
    /// Variable time: branches only on the encoding structure.
    pub fn new(elements: Vec<PkiMessage>) -> Result<Self, Asn1Error> {
        if elements.is_empty() {
            return Err(Asn1Error::MalformedValue);
        }
        Ok(Self {
            messages: Asn1SequenceOf::new(elements),
        })
    }

    /// Returns the elements in order.
    /// Variable time: branches only on the encoding structure.
    pub fn messages(&self) -> &[PkiMessage] {
        self.messages.elements()
    }
}

impl DecodeContent for PkiMessages {
    const CONSTRUCTED: bool = true;
    /// An empty sequence is `MalformedValue`.
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let messages = Asn1SequenceOf::decode_content_from_reader(reader, context)?;
        if messages.elements().is_empty() {
            return Err(Asn1Error::MalformedValue.into());
        }
        Ok(Self { messages })
    }
}

impl DecodeInner for PkiMessages {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for PkiMessages {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.messages.content_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.messages.encode_content_to_writer(rules, out)
    }
}

impl Decode for PkiMessages {}

impl Tagged for PkiMessages {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for PkiMessages {}

impl Encode for PkiMessages {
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
