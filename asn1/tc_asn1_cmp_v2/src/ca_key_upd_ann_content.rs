//! RFC 4210 §5.3.13 `CAKeyUpdAnnContent`, a CA key update announcement.
//!
//! ```text
//! CAKeyUpdAnnContent ::= SEQUENCE {
//!     oldWithNew CMPCertificate, -- old pub signed with new priv
//!     newWithOld CMPCertificate, -- new pub signed with old priv
//!     newWithNew CMPCertificate  -- new pub signed with new priv
//! }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent, EncodeTagged,
    EncodingOptions, Tagged, tag,
};

use crate::CmpCertificate;

/// The three certificates that link a CA's old and new keys.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct CaKeyUpdAnnContent {
    old_with_new: CmpCertificate,
    new_with_old: CmpCertificate,
    new_with_new: CmpCertificate,
}

impl CaKeyUpdAnnContent {
    /// All three certificates.
    /// Variable time: branches only on the encoding structure.
    pub fn new(
        old_with_new: CmpCertificate,
        new_with_old: CmpCertificate,
        new_with_new: CmpCertificate,
    ) -> Self {
        Self {
            old_with_new,
            new_with_old,
            new_with_new,
        }
    }

    /// Returns the old key signed with the new.
    /// Variable time: branches only on the encoding structure.
    pub fn old_with_new(&self) -> &CmpCertificate {
        &self.old_with_new
    }

    /// Returns the new key signed with the old.
    /// Variable time: branches only on the encoding structure.
    pub fn new_with_old(&self) -> &CmpCertificate {
        &self.new_with_old
    }

    /// Returns the new key signed with itself.
    /// Variable time: branches only on the encoding structure.
    pub fn new_with_new(&self) -> &CmpCertificate {
        &self.new_with_new
    }
}

impl DecodeContent for CaKeyUpdAnnContent {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let old_with_new = fields.field(context)?;
        let new_with_old = fields.field(context)?;
        let new_with_new = fields.field(context)?;
        fields.finish()?;
        let value = Self {
            old_with_new,
            new_with_old,
            new_with_new,
        };
        Ok(value)
    }
}

impl DecodeInner for CaKeyUpdAnnContent {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for CaKeyUpdAnnContent {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.old_with_new.encoded_len(rules)
            + self.new_with_old.encoded_len(rules)
            + self.new_with_new.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.old_with_new.encode_to_writer(rules, out)?;
        self.new_with_old.encode_to_writer(rules, out)?;
        self.new_with_new.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for CaKeyUpdAnnContent {}

impl Tagged for CaKeyUpdAnnContent {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for CaKeyUpdAnnContent {}

impl Encode for CaKeyUpdAnnContent {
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
