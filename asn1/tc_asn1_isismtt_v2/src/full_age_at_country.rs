//! Common PKI `fullAgeAtCountry`, majority under a country's law.
//!
//! ```text
//! SEQUENCE {
//!     fullAge BOOLEAN DEFAULT TRUE,
//!     country PrintableString (SIZE(2)) }
//! ```
//!
//! A written default `fullAge` is accepted under BER and rejected under DER;
//! encoding omits it.

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Boolean, Asn1PrintableString, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Tagged, tag,
};

/// Whether the holder is of full age in a country.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct FullAgeAtCountry {
    full_age: Asn1Boolean,
    country: Asn1PrintableString,
}

impl FullAgeAtCountry {
    /// Full age in this country.
    /// Variable time: branches only on the encoding structure.
    pub fn new(country: Asn1PrintableString) -> Self {
        Self {
            full_age: Asn1Boolean::from(true),
            country,
        }
    }

    /// Sets whether the holder is of full age.
    /// Variable time: branches only on the encoding structure.
    pub fn with_full_age(mut self, full_age: Asn1Boolean) -> Self {
        self.full_age = full_age;
        self
    }

    /// Returns whether the holder is of full age.
    /// Variable time: branches only on the encoding structure.
    pub fn full_age(&self) -> &Asn1Boolean {
        &self.full_age
    }

    /// Returns the ISO 3166 country code.
    /// Variable time: branches only on the encoding structure.
    pub fn country(&self) -> &Asn1PrintableString {
        &self.country
    }
}

impl DecodeContent for FullAgeAtCountry {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let full_age = fields.field_default(Asn1Boolean::from(true), context)?;
        let country = fields.field(context)?;
        fields.finish()?;
        let value = Self { full_age, country };
        Ok(value)
    }
}

impl DecodeInner for FullAgeAtCountry {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for FullAgeAtCountry {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        (if self.full_age != Asn1Boolean::from(true) {
            self.full_age.encoded_len(rules)
        } else {
            0
        }) + self.country.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        if self.full_age != Asn1Boolean::from(true) {
            self.full_age.encode_to_writer(rules, out)?;
        }
        self.country.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for FullAgeAtCountry {}

impl Tagged for FullAgeAtCountry {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for FullAgeAtCountry {}

impl Encode for FullAgeAtCountry {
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
