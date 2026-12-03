//! RFC 9480 §2.14 `RootCaKeyUpdateContent`, a root CA key update.
//!
//! ```text
//! RootCaKeyUpdateContent ::= SEQUENCE {
//!     newWithNew CMPCertificate,
//!     newWithOld [0] CMPCertificate OPTIONAL,
//!     oldWithNew [1] CMPCertificate OPTIONAL }
//! ```
//!
//! The module uses explicit tags.

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent, EncodeTagged,
    EncodingOptions, Explicit, Tagged, tag,
};

use crate::CmpCertificate;

/// The new root certificate and, optionally, the links to the old key.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct RootCaKeyUpdateContent {
    new_with_new: CmpCertificate,
    new_with_old: Option<CmpCertificate>,
    old_with_new: Option<CmpCertificate>,
}

impl RootCaKeyUpdateContent {
    /// The new root certificate alone.
    /// Variable time: branches only on the encoding structure.
    pub fn new(new_with_new: CmpCertificate) -> Self {
        Self {
            new_with_new,
            new_with_old: None,
            old_with_new: None,
        }
    }

    /// Sets the new key signed with the old.
    /// Variable time: branches only on the encoding structure.
    pub fn with_new_with_old(mut self, new_with_old: CmpCertificate) -> Self {
        self.new_with_old = Some(new_with_old);
        self
    }

    /// Sets the old key signed with the new.
    /// Variable time: branches only on the encoding structure.
    pub fn with_old_with_new(mut self, old_with_new: CmpCertificate) -> Self {
        self.old_with_new = Some(old_with_new);
        self
    }

    /// Returns the new key signed with itself.
    /// Variable time: branches only on the encoding structure.
    pub fn new_with_new(&self) -> &CmpCertificate {
        &self.new_with_new
    }

    /// Returns the new key signed with the old, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn new_with_old(&self) -> Option<&CmpCertificate> {
        self.new_with_old.as_ref()
    }

    /// Returns the old key signed with the new, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn old_with_new(&self) -> Option<&CmpCertificate> {
        self.old_with_new.as_ref()
    }
}

impl DecodeContent for RootCaKeyUpdateContent {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let new_with_new = fields.field(context)?;
        let new_with_old = fields.field_explicit_opt::<CmpCertificate>([0xa0], context)?;
        let old_with_new = fields.field_explicit_opt::<CmpCertificate>([0xa1], context)?;
        fields.finish()?;
        let value = Self {
            new_with_new,
            new_with_old,
            old_with_new,
        };
        Ok(value)
    }
}

impl DecodeInner for RootCaKeyUpdateContent {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for RootCaKeyUpdateContent {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.new_with_new.encoded_len(rules)
            + self
                .new_with_old
                .as_ref()
                .map_or(0, |v| Explicit::new(&[0xa0], v).encoded_len(rules))
            + self
                .old_with_new
                .as_ref()
                .map_or(0, |v| Explicit::new(&[0xa1], v).encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.new_with_new.encode_to_writer(rules, out)?;
        if let Some(v) = &self.new_with_old {
            Explicit::new(&[0xa0], v).encode_to_writer(rules, out)?;
        }
        if let Some(v) = &self.old_with_new {
            Explicit::new(&[0xa1], v).encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for RootCaKeyUpdateContent {}

impl Tagged for RootCaKeyUpdateContent {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for RootCaKeyUpdateContent {}

impl Encode for RootCaKeyUpdateContent {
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
