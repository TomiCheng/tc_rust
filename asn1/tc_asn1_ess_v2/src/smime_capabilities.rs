//! RFC 8551 §2.5.2 `SMIMECapabilities`, the value of the smimeCapabilities
//! attribute.
//!
//! ```text
//! SMIMECapabilities ::= SEQUENCE OF SMIMECapability
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use std::vec::Vec;

use tc_asn1_v2::Asn1Oid;
use tc_asn1_v2::{
    Asn1SequenceOf, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};

use crate::SmimeCapability;

/// The sender's capabilities, most preferred first.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct SmimeCapabilities {
    capabilities: Asn1SequenceOf<SmimeCapability>,
}

impl SmimeCapabilities {
    /// The elements, in order.
    /// Variable time: branches only on the encoding structure.
    pub fn new(elements: Vec<SmimeCapability>) -> Self {
        Self {
            capabilities: Asn1SequenceOf::new(elements),
        }
    }

    /// Returns the elements in order.
    /// Variable time: branches only on the encoding structure.
    pub fn capabilities(&self) -> &[SmimeCapability] {
        self.capabilities.elements()
    }

    /// Returns the capabilities with this identifier, in order.
    /// Variable time: branches only on the encoding structure.
    pub fn capabilities_for<'a>(
        &'a self,
        capability_id: &'a Asn1Oid,
    ) -> impl Iterator<Item = &'a SmimeCapability> + 'a {
        self.capabilities()
            .iter()
            .filter(move |capability| capability.capability_id() == capability_id)
    }
}

impl DecodeContent for SmimeCapabilities {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let capabilities = Asn1SequenceOf::decode_content_from_reader(reader, context)?;
        Ok(Self { capabilities })
    }
}

impl DecodeInner for SmimeCapabilities {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let capabilities =
            Asn1SequenceOf::<SmimeCapability>::decode_inner_from_reader(reader, context)?;
        Ok(Self { capabilities })
    }
}

impl EncodeContent for SmimeCapabilities {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.capabilities.content_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.capabilities.encode_content_to_writer(rules, out)
    }
}

impl Decode for SmimeCapabilities {}

impl Tagged for SmimeCapabilities {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for SmimeCapabilities {}

impl Encode for SmimeCapabilities {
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
