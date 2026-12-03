//! RFC 4211 §6.5 `CertId`, a certificate by issuer and serial number.
//!
//! ```text
//! CertId ::= SEQUENCE {
//!     issuer       GeneralName,
//!     serialNumber INTEGER }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Integer, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};
use tc_asn1_x509_v2::name::GeneralName;

/// A certificate by its issuer and serial number.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct CertId {
    issuer: GeneralName,
    serial_number: Asn1Integer,
}

impl CertId {
    /// The issuer and serial number.
    /// Variable time: branches only on the encoding structure.
    pub fn new(issuer: GeneralName, serial_number: Asn1Integer) -> Self {
        Self {
            issuer,
            serial_number,
        }
    }

    /// Returns the issuer.
    /// Variable time: branches only on the encoding structure.
    pub fn issuer(&self) -> &GeneralName {
        &self.issuer
    }

    /// Returns the serial number.
    /// Variable time: branches only on the encoding structure.
    pub fn serial_number(&self) -> &Asn1Integer {
        &self.serial_number
    }
}

impl DecodeContent for CertId {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let issuer = fields.field(context)?;
        let serial_number = fields.field(context)?;
        fields.finish()?;
        let value = Self {
            issuer,
            serial_number,
        };
        Ok(value)
    }
}

impl DecodeInner for CertId {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for CertId {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.issuer.encoded_len(rules) + self.serial_number.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.issuer.encode_to_writer(rules, out)?;
        self.serial_number.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for CertId {}

impl Tagged for CertId {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for CertId {}

impl Encode for CertId {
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
