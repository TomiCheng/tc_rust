//! RFC 5126 §5.7.4.1 `CrlIdentifier`, a CRL by issuer, time and number.
//!
//! ```text
//! CrlIdentifier ::= SEQUENCE {
//!     crlissuer     Name,
//!     crlIssuedTime UTCTime,
//!     crlNumber     INTEGER OPTIONAL }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Integer, Asn1UtcTime, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Tagged, tag,
};
use tc_asn1_x500_v2::Name;

/// The CRL's issuer, when it was issued, and its number.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct CrlIdentifier {
    crl_issuer: Name,
    crl_issued_time: Asn1UtcTime,
    crl_number: Option<Asn1Integer>,
}

impl CrlIdentifier {
    /// The issuer and issue time, without a number.
    /// Variable time: branches only on the encoding structure.
    pub fn new(crl_issuer: Name, crl_issued_time: Asn1UtcTime) -> Self {
        Self {
            crl_issuer,
            crl_issued_time,
            crl_number: None,
        }
    }

    /// Sets the CRL number.
    /// Variable time: branches only on the encoding structure.
    pub fn with_crl_number(mut self, crl_number: Asn1Integer) -> Self {
        self.crl_number = Some(crl_number);
        self
    }

    /// Returns the issuer of the CRL.
    /// Variable time: branches only on the encoding structure.
    pub fn crl_issuer(&self) -> &Name {
        &self.crl_issuer
    }

    /// Returns when the CRL was issued.
    /// Variable time: branches only on the encoding structure.
    pub fn crl_issued_time(&self) -> &Asn1UtcTime {
        &self.crl_issued_time
    }

    /// Returns the CRL number, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn crl_number(&self) -> Option<&Asn1Integer> {
        self.crl_number.as_ref()
    }
}

impl DecodeContent for CrlIdentifier {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let crl_issuer = fields.field(context)?;
        let crl_issued_time = fields.field(context)?;
        let crl_number = fields.field_opt(context)?;
        fields.finish()?;
        let value = Self {
            crl_issuer,
            crl_issued_time,
            crl_number,
        };
        Ok(value)
    }
}

impl DecodeInner for CrlIdentifier {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for CrlIdentifier {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.crl_issuer.encoded_len(rules)
            + self.crl_issued_time.encoded_len(rules)
            + self.crl_number.as_ref().map_or(0, |v| v.encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.crl_issuer.encode_to_writer(rules, out)?;
        self.crl_issued_time.encode_to_writer(rules, out)?;
        if let Some(v) = &self.crl_number {
            v.encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for CrlIdentifier {}

impl Tagged for CrlIdentifier {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for CrlIdentifier {}

impl Encode for CrlIdentifier {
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
