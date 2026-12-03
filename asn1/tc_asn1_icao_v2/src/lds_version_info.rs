//! ICAO Doc 9303 part 10 `LDSVersionInfo`, the LDS and Unicode versions of a
//! document.
//!
//! ```text
//! LDSVersionInfo ::= SEQUENCE {
//!     ldsVersion     PRINTABLE STRING,
//!     unicodeVersion PRINTABLE STRING }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1PrintableString, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Tagged, tag,
};

/// The version of the logical data structure and of Unicode it uses.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct LdsVersionInfo {
    lds_version: Asn1PrintableString,
    unicode_version: Asn1PrintableString,
}

impl LdsVersionInfo {
    /// Both versions.
    /// Variable time: branches only on the encoding structure.
    pub fn new(lds_version: Asn1PrintableString, unicode_version: Asn1PrintableString) -> Self {
        Self {
            lds_version,
            unicode_version,
        }
    }

    /// Returns the LDS version, such as "0108".
    /// Variable time: branches only on the encoding structure.
    pub fn lds_version(&self) -> &Asn1PrintableString {
        &self.lds_version
    }

    /// Returns the Unicode version, such as "040000".
    /// Variable time: branches only on the encoding structure.
    pub fn unicode_version(&self) -> &Asn1PrintableString {
        &self.unicode_version
    }
}

impl DecodeContent for LdsVersionInfo {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let lds_version = fields.field(context)?;
        let unicode_version = fields.field(context)?;
        fields.finish()?;
        let value = Self {
            lds_version,
            unicode_version,
        };
        Ok(value)
    }
}

impl DecodeInner for LdsVersionInfo {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for LdsVersionInfo {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.lds_version.encoded_len(rules) + self.unicode_version.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.lds_version.encode_to_writer(rules, out)?;
        self.unicode_version.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for LdsVersionInfo {}

impl Tagged for LdsVersionInfo {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for LdsVersionInfo {}

impl Encode for LdsVersionInfo {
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
