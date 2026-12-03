//! RFC 4211 §3 `CertReqMessages`, the body of a certificate request.
//!
//! ```text
//! CertReqMessages ::= SEQUENCE SIZE (1..MAX) OF CertReqMsg
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use std::vec::Vec;

use tc_asn1_v2::{
    Asn1Error, Asn1SequenceOf, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Tagged, tag,
};

use crate::crmf::CertReqMsg;

/// One or more requests.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct CertReqMessages {
    messages: Asn1SequenceOf<CertReqMsg>,
}

impl CertReqMessages {
    /// The elements, in order. None is `MalformedValue`.
    /// Variable time: branches only on the encoding structure.
    pub fn new(elements: Vec<CertReqMsg>) -> Result<Self, Asn1Error> {
        if elements.is_empty() {
            return Err(Asn1Error::MalformedValue);
        }
        Ok(Self {
            messages: Asn1SequenceOf::new(elements),
        })
    }

    /// Returns the elements in order.
    /// Variable time: branches only on the encoding structure.
    pub fn messages(&self) -> &[CertReqMsg] {
        self.messages.elements()
    }
}

impl DecodeContent for CertReqMessages {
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

impl DecodeInner for CertReqMessages {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for CertReqMessages {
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

impl Decode for CertReqMessages {}

impl Tagged for CertReqMessages {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for CertReqMessages {}

impl Encode for CertReqMessages {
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
