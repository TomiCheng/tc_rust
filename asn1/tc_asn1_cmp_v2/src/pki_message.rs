//! RFC 4210 §5.1 `PKIMessage`, a CMP message.
//!
//! ```text
//! PKIMessage ::= SEQUENCE {
//!     header     PKIHeader,
//!     body       PKIBody,
//!     protection [0] PKIProtection OPTIONAL,
//!     extraCerts [1] SEQUENCE SIZE (1..MAX) OF CMPCertificate OPTIONAL }
//! PKIProtection ::= BIT STRING
//! ```
//!
//! The module uses explicit tags.

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use std::vec::Vec;

use tc_asn1_v2::{
    Asn1BitString, Asn1SequenceOf, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Explicit, Tagged, tag,
};

use crate::{CmpCertificate, PkiBody, PkiHeader};

/// A header and body, the protection over both, and certificates that help
/// verify it.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct PkiMessage {
    header: PkiHeader,
    body: PkiBody,
    protection: Option<Asn1BitString>,
    extra_certs: Option<Asn1SequenceOf<CmpCertificate>>,
}

impl PkiMessage {
    /// An unprotected message without extra certificates.
    /// Variable time: branches only on the encoding structure.
    pub fn new(header: PkiHeader, body: PkiBody) -> Self {
        Self {
            header,
            body,
            protection: None,
            extra_certs: None,
        }
    }

    /// Sets the protection over the encoded `ProtectedPart`.
    /// Variable time: branches only on the encoding structure.
    pub fn with_protection(mut self, protection: Asn1BitString) -> Self {
        self.protection = Some(protection);
        self
    }

    /// Sets certificates that help verify the protection.
    /// Variable time: branches only on the encoding structure.
    pub fn with_extra_certs(mut self, extra_certs: Vec<CmpCertificate>) -> Self {
        self.extra_certs = Some(Asn1SequenceOf::new(extra_certs));
        self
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

    /// Returns the protection, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn protection(&self) -> Option<&Asn1BitString> {
        self.protection.as_ref()
    }

    /// Returns the extra certificates, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn extra_certs(&self) -> Option<&[CmpCertificate]> {
        self.extra_certs.as_ref().map(Asn1SequenceOf::elements)
    }
}

impl DecodeContent for PkiMessage {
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
        let protection = fields.field_explicit_opt::<Asn1BitString>([0xa0], context)?;
        let extra_certs =
            fields.field_explicit_opt::<Asn1SequenceOf<CmpCertificate>>([0xa1], context)?;
        fields.finish()?;
        let value = Self {
            header,
            body,
            protection,
            extra_certs,
        };
        Ok(value)
    }
}

impl DecodeInner for PkiMessage {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for PkiMessage {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.header.encoded_len(rules)
            + self.body.encoded_len(rules)
            + self
                .protection
                .as_ref()
                .map_or(0, |v| Explicit::new(&[0xa0], v).encoded_len(rules))
            + self
                .extra_certs
                .as_ref()
                .map_or(0, |v| Explicit::new(&[0xa1], v).encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.header.encode_to_writer(rules, out)?;
        self.body.encode_to_writer(rules, out)?;
        if let Some(v) = &self.protection {
            Explicit::new(&[0xa0], v).encode_to_writer(rules, out)?;
        }
        if let Some(v) = &self.extra_certs {
            Explicit::new(&[0xa1], v).encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for PkiMessage {}

impl Tagged for PkiMessage {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for PkiMessage {}

impl Encode for PkiMessage {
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
