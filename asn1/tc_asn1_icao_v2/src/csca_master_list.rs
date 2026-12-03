//! ICAO Doc 9303 part 12 `CscaMasterList`, the CSCA certificates a state trusts.
//!
//! ```text
//! CscaMasterList ::= SEQUENCE {
//!     version  CscaMasterListVersion,
//!     certList SET OF Certificate }
//! CscaMasterListVersion ::= INTEGER { v0(0) }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use std::vec::Vec;

use tc_asn1_v2::{
    Asn1Integer, Asn1SetOf, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Tagged, tag,
};
use tc_asn1_x509_v2::cert::Certificate;

/// The country signing CA certificates of a master list.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct CscaMasterList {
    version: Option<Asn1Integer>,
    cert_list: Asn1SetOf<Certificate>,
}

impl CscaMasterList {
    /// A version 0 list.
    /// Variable time: branches only on the encoding structure.
    pub fn new(cert_list: Vec<Certificate>) -> Self {
        Self {
            version: None,
            cert_list: Asn1SetOf::new(cert_list),
        }
    }

    /// Returns the decoded version, or the one Doc 9303 calls for.
    /// Variable time: branches only on the encoding structure.
    pub fn version(&self) -> Asn1Integer {
        self.version
            .clone()
            .unwrap_or_else(|| self.derived_version())
    }

    /// Always 0.
    fn derived_version(&self) -> Asn1Integer {
        0.into()
    }

    /// Returns the certificates in construction or wire order.
    /// Variable time: branches only on the encoding structure.
    pub fn cert_list(&self) -> &[Certificate] {
        self.cert_list.members()
    }
}

impl DecodeContent for CscaMasterList {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let version: Asn1Integer = fields.field(context)?;
        let cert_list = fields.field(context)?;
        fields.finish()?;
        let mut value = Self {
            version: None,
            cert_list,
        };
        if version != value.derived_version() {
            value.version = Some(version);
        }
        Ok(value)
    }
}

impl DecodeInner for CscaMasterList {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for CscaMasterList {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.version().encoded_len(rules) + self.cert_list.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.version().encode_to_writer(rules, out)?;
        self.cert_list.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for CscaMasterList {}

impl Tagged for CscaMasterList {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for CscaMasterList {}

impl Encode for CscaMasterList {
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
