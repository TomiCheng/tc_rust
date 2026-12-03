//! RFC 8551 §2.5.2 `SMIMECapability`, one algorithm or preference a sender
//! supports.
//!
//! ```text
//! SMIMECapability ::= SEQUENCE {
//!     capabilityID OBJECT IDENTIFIER,
//!     parameters   ANY DEFINED BY capabilityID OPTIONAL }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Any, Asn1Oid, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};

/// A capability by identifier, with parameters such as an RC2 key size.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct SmimeCapability {
    capability_id: Asn1Oid,
    parameters: Option<Asn1Any>,
}

impl SmimeCapability {
    /// A capability without parameters.
    /// Variable time: branches only on the encoding structure.
    pub fn new(capability_id: Asn1Oid) -> Self {
        Self {
            capability_id,
            parameters: None,
        }
    }

    /// Sets the parameters.
    /// Variable time: branches only on the encoding structure.
    pub fn with_parameters(mut self, parameters: Asn1Any) -> Self {
        self.parameters = Some(parameters);
        self
    }

    /// Returns the capability.
    /// Variable time: branches only on the encoding structure.
    pub fn capability_id(&self) -> &Asn1Oid {
        &self.capability_id
    }

    /// Returns the parameters, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn parameters(&self) -> Option<&Asn1Any> {
        self.parameters.as_ref()
    }
}

impl DecodeContent for SmimeCapability {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let capability_id = fields.field(context)?;
        let parameters = fields.field_any_opt(context)?;
        fields.finish()?;
        let value = Self {
            capability_id,
            parameters,
        };
        Ok(value)
    }
}

impl DecodeInner for SmimeCapability {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for SmimeCapability {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.capability_id.encoded_len(rules)
            + self.parameters.as_ref().map_or(0, |v| v.encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.capability_id.encode_to_writer(rules, out)?;
        if let Some(v) = &self.parameters {
            v.encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for SmimeCapability {}

impl Tagged for SmimeCapability {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for SmimeCapability {}

impl Encode for SmimeCapability {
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
