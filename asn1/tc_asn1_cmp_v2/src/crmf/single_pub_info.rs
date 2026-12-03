//! RFC 4211 §6.3 `SinglePubInfo`, where to publish a certificate.
//!
//! ```text
//! SinglePubInfo ::= SEQUENCE {
//!     pubMethod   INTEGER { dontCare (0), x500 (1), web (2), ldap (3) },
//!     pubLocation GeneralName OPTIONAL }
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

/// A publication method and, optionally, where.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct SinglePubInfo {
    pub_method: Asn1Integer,
    pub_location: Option<GeneralName>,
}

impl SinglePubInfo {
    /// A method without a location.
    /// Variable time: branches only on the encoding structure.
    pub fn new(pub_method: Asn1Integer) -> Self {
        Self {
            pub_method,
            pub_location: None,
        }
    }

    /// Sets the location.
    /// Variable time: branches only on the encoding structure.
    pub fn with_pub_location(mut self, pub_location: GeneralName) -> Self {
        self.pub_location = Some(pub_location);
        self
    }

    /// Returns the method: 0 dontCare, 1 x500, 2 web, 3 ldap.
    /// Variable time: branches only on the encoding structure.
    pub fn pub_method(&self) -> &Asn1Integer {
        &self.pub_method
    }

    /// Returns the location, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn pub_location(&self) -> Option<&GeneralName> {
        self.pub_location.as_ref()
    }
}

impl DecodeContent for SinglePubInfo {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let pub_method = fields.field(context)?;
        let pub_location = fields.field_any_opt(context)?;
        fields.finish()?;
        let value = Self {
            pub_method,
            pub_location,
        };
        Ok(value)
    }
}

impl DecodeInner for SinglePubInfo {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for SinglePubInfo {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.pub_method.encoded_len(rules)
            + self
                .pub_location
                .as_ref()
                .map_or(0, |v| v.encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.pub_method.encode_to_writer(rules, out)?;
        if let Some(v) = &self.pub_location {
            v.encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for SinglePubInfo {}

impl Tagged for SinglePubInfo {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for SinglePubInfo {}

impl Encode for SinglePubInfo {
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
