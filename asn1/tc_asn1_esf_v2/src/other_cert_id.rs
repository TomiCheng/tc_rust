//! RFC 5126 §5.7.3.3 `OtherCertID`, a certificate by a hash under any
//! algorithm.
//!
//! ```text
//! OtherCertID ::= SEQUENCE {
//!     otherCertHash OtherHash,
//!     issuerSerial  IssuerSerial OPTIONAL }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent, EncodeTagged,
    EncodingOptions, Tagged, tag,
};
use tc_asn1_x509_v2::attr::IssuerSerial;

use crate::OtherHash;

/// The hash of a whole certificate and, optionally, its issuer and serial.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct OtherCertId {
    other_cert_hash: OtherHash,
    issuer_serial: Option<IssuerSerial>,
}

impl OtherCertId {
    /// The certificate hash, without the issuer and serial.
    /// Variable time: branches only on the encoding structure.
    pub fn new(other_cert_hash: OtherHash) -> Self {
        Self {
            other_cert_hash,
            issuer_serial: None,
        }
    }

    /// Sets the issuer and serial.
    /// Variable time: branches only on the encoding structure.
    pub fn with_issuer_serial(mut self, issuer_serial: IssuerSerial) -> Self {
        self.issuer_serial = Some(issuer_serial);
        self
    }

    /// Returns the hash of the certificate.
    /// Variable time: branches only on the encoding structure.
    pub fn other_cert_hash(&self) -> &OtherHash {
        &self.other_cert_hash
    }

    /// Returns the issuer and serial, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn issuer_serial(&self) -> Option<&IssuerSerial> {
        self.issuer_serial.as_ref()
    }
}

impl DecodeContent for OtherCertId {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let other_cert_hash = fields.field(context)?;
        let issuer_serial = fields.field_opt(context)?;
        fields.finish()?;
        let value = Self {
            other_cert_hash,
            issuer_serial,
        };
        Ok(value)
    }
}

impl DecodeInner for OtherCertId {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for OtherCertId {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.other_cert_hash.encoded_len(rules)
            + self
                .issuer_serial
                .as_ref()
                .map_or(0, |v| v.encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.other_cert_hash.encode_to_writer(rules, out)?;
        if let Some(v) = &self.issuer_serial {
            v.encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for OtherCertId {}

impl Tagged for OtherCertId {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for OtherCertId {}

impl Encode for OtherCertId {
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
