//! RFC 5126 §5.7.4.1 `CrlOcspRef`, the revocation data for one certificate.
//!
//! ```text
//! CrlOcspRef ::= SEQUENCE {
//!     crlids   [0] CRLListID    OPTIONAL,
//!     ocspids  [1] OcspListID   OPTIONAL,
//!     otherRev [2] OtherRevRefs OPTIONAL }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent, EncodeTagged,
    EncodingOptions, Explicit, Tagged, tag,
};

use crate::{CrlListId, OcspListId, OtherRevRefs};

/// CRLs, OCSP responses or other data that validated one certificate.
#[derive(Clone, Debug, Default, Eq, PartialEq, Hash)]
pub struct CrlOcspRef {
    crlids: Option<CrlListId>,
    ocspids: Option<OcspListId>,
    other_rev: Option<OtherRevRefs>,
}

impl CrlOcspRef {
    /// A reference with every field absent.
    /// Variable time: branches only on the encoding structure.
    pub fn new() -> Self {
        Self {
            crlids: None,
            ocspids: None,
            other_rev: None,
        }
    }

    /// Sets the CRLs.
    /// Variable time: branches only on the encoding structure.
    pub fn with_crlids(mut self, crlids: CrlListId) -> Self {
        self.crlids = Some(crlids);
        self
    }

    /// Sets the OCSP responses.
    /// Variable time: branches only on the encoding structure.
    pub fn with_ocspids(mut self, ocspids: OcspListId) -> Self {
        self.ocspids = Some(ocspids);
        self
    }

    /// Sets other revocation data.
    /// Variable time: branches only on the encoding structure.
    pub fn with_other_rev(mut self, other_rev: OtherRevRefs) -> Self {
        self.other_rev = Some(other_rev);
        self
    }

    /// Returns the CRLs, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn crlids(&self) -> Option<&CrlListId> {
        self.crlids.as_ref()
    }

    /// Returns the OCSP responses, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn ocspids(&self) -> Option<&OcspListId> {
        self.ocspids.as_ref()
    }

    /// Returns other revocation data, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn other_rev(&self) -> Option<&OtherRevRefs> {
        self.other_rev.as_ref()
    }
}

impl DecodeContent for CrlOcspRef {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let crlids = fields.field_explicit_opt::<CrlListId>([0xa0], context)?;
        let ocspids = fields.field_explicit_opt::<OcspListId>([0xa1], context)?;
        let other_rev = fields.field_explicit_opt::<OtherRevRefs>([0xa2], context)?;
        fields.finish()?;
        let value = Self {
            crlids,
            ocspids,
            other_rev,
        };
        Ok(value)
    }
}

impl DecodeInner for CrlOcspRef {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for CrlOcspRef {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.crlids
            .as_ref()
            .map_or(0, |v| Explicit::new(&[0xa0], v).encoded_len(rules))
            + self
                .ocspids
                .as_ref()
                .map_or(0, |v| Explicit::new(&[0xa1], v).encoded_len(rules))
            + self
                .other_rev
                .as_ref()
                .map_or(0, |v| Explicit::new(&[0xa2], v).encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        if let Some(v) = &self.crlids {
            Explicit::new(&[0xa0], v).encode_to_writer(rules, out)?;
        }
        if let Some(v) = &self.ocspids {
            Explicit::new(&[0xa1], v).encode_to_writer(rules, out)?;
        }
        if let Some(v) = &self.other_rev {
            Explicit::new(&[0xa2], v).encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for CrlOcspRef {}

impl Tagged for CrlOcspRef {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for CrlOcspRef {}

impl Encode for CrlOcspRef {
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
