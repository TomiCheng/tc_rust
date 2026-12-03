//! RFC 6960 §4.4.6 `ServiceLocator`, the value of the Service Locator
//! request extension: where to forward a request.
//!
//! ```text
//! ServiceLocator ::= SEQUENCE {
//!     issuer  Name,
//!     locator AuthorityInfoAccessSyntax OPTIONAL }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent, EncodeTagged,
    EncodingOptions, Tagged, tag,
};
use tc_asn1_x500_v2::Name;
use tc_asn1_x509_v2::ext::InformationAccess;

/// The certificate's issuer and its authority information access, if any.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct ServiceLocator {
    issuer: Name,
    locator: Option<InformationAccess>,
}

impl ServiceLocator {
    /// The issuer, without a locator.
    /// Variable time: branches only on the encoding structure.
    pub fn new(issuer: Name) -> Self {
        Self {
            issuer,
            locator: None,
        }
    }

    /// Sets the certificate's authority information access.
    /// Variable time: branches only on the encoding structure.
    pub fn with_locator(mut self, locator: InformationAccess) -> Self {
        self.locator = Some(locator);
        self
    }

    /// Returns the issuer of the certificate asked about.
    /// Variable time: branches only on the encoding structure.
    pub fn issuer(&self) -> &Name {
        &self.issuer
    }

    /// Returns the certificate's authority information access, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn locator(&self) -> Option<&InformationAccess> {
        self.locator.as_ref()
    }
}

impl DecodeContent for ServiceLocator {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let issuer = fields.field(context)?;
        let locator = fields.field_opt(context)?;
        fields.finish()?;
        let value = Self { issuer, locator };
        Ok(value)
    }
}

impl DecodeInner for ServiceLocator {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for ServiceLocator {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.issuer.encoded_len(rules) + self.locator.as_ref().map_or(0, |v| v.encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.issuer.encode_to_writer(rules, out)?;
        if let Some(v) = &self.locator {
            v.encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for ServiceLocator {}

impl Tagged for ServiceLocator {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for ServiceLocator {}

impl Encode for ServiceLocator {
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
