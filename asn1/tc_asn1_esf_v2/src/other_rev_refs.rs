//! RFC 5126 §5.7.4.1 `OtherRevRefs`, revocation references of another kind.
//!
//! ```text
//! OtherRevRefs ::= SEQUENCE {
//!     otherRevRefType OtherRevRefType,
//!     otherRevRefs    ANY DEFINED BY otherRevRefType }
//! OtherRevRefType ::= OBJECT IDENTIFIER
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Any, Asn1Oid, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};

/// Revocation references by type, kept as found.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct OtherRevRefs {
    other_rev_ref_type: Asn1Oid,
    other_rev_refs: Asn1Any,
}

impl OtherRevRefs {
    /// The type and its value.
    /// Variable time: branches only on the encoding structure.
    pub fn new(other_rev_ref_type: Asn1Oid, other_rev_refs: Asn1Any) -> Self {
        Self {
            other_rev_ref_type,
            other_rev_refs,
        }
    }

    /// Returns the type of the references.
    /// Variable time: branches only on the encoding structure.
    pub fn other_rev_ref_type(&self) -> &Asn1Oid {
        &self.other_rev_ref_type
    }

    /// Returns the references.
    /// Variable time: branches only on the encoding structure.
    pub fn other_rev_refs(&self) -> &Asn1Any {
        &self.other_rev_refs
    }
}

impl DecodeContent for OtherRevRefs {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let other_rev_ref_type = fields.field(context)?;
        let other_rev_refs = fields.field(context)?;
        fields.finish()?;
        let value = Self {
            other_rev_ref_type,
            other_rev_refs,
        };
        Ok(value)
    }
}

impl DecodeInner for OtherRevRefs {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for OtherRevRefs {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.other_rev_ref_type.encoded_len(rules) + self.other_rev_refs.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.other_rev_ref_type.encode_to_writer(rules, out)?;
        self.other_rev_refs.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for OtherRevRefs {}

impl Tagged for OtherRevRefs {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for OtherRevRefs {}

impl Encode for OtherRevRefs {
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
