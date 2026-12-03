//! RFC 4210 §5.1.3 `ProtectedPart`, what the protection of a message covers.
//!
//! ```text
//! ProtectedPart ::= SEQUENCE {
//!     header PKIHeader,
//!     body   PKIBody }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent, EncodeTagged,
    EncodingOptions, Tagged, tag,
};

use crate::{PkiBody, PkiHeader};

/// The header and body, encoded to compute or check the protection.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct ProtectedPart {
    header: PkiHeader,
    body: PkiBody,
}

impl ProtectedPart {
    /// The header and body.
    /// Variable time: branches only on the encoding structure.
    pub fn new(header: PkiHeader, body: PkiBody) -> Self {
        Self { header, body }
    }

    /// Returns the header.
    /// Variable time: branches only on the encoding structure.
    pub fn header(&self) -> &PkiHeader {
        &self.header
    }

    /// Returns the body.
    /// Variable time: branches only on the encoding structure.
    pub fn body(&self) -> &PkiBody {
        &self.body
    }
}

impl DecodeContent for ProtectedPart {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let header = fields.field(context)?;
        let body = fields.field(context)?;
        fields.finish()?;
        let value = Self { header, body };
        Ok(value)
    }
}

impl DecodeInner for ProtectedPart {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for ProtectedPart {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.header.encoded_len(rules) + self.body.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.header.encode_to_writer(rules, out)?;
        self.body.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for ProtectedPart {}

impl Tagged for ProtectedPart {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for ProtectedPart {}

impl Encode for ProtectedPart {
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
