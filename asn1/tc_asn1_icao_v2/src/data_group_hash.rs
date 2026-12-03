//! ICAO Doc 9303 part 10 `DataGroupHash`, the hash of one data group.
//!
//! ```text
//! DataGroupHash ::= SEQUENCE {
//!     dataGroupNumber    DataGroupNumber,
//!     dataGroupHashValue OCTET STRING }
//! DataGroupNumber ::= INTEGER { dataGroup1 (1), ..., dataGroup16 (16) }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Integer, Asn1OctetString, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Tagged, tag,
};

/// A data group number, 1 to 16, and the hash of its contents.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct DataGroupHash {
    data_group_number: Asn1Integer,
    data_group_hash_value: Asn1OctetString,
}

impl DataGroupHash {
    /// The data group number and its hash.
    /// Variable time: branches only on the encoding structure.
    pub fn new(data_group_number: Asn1Integer, data_group_hash_value: Asn1OctetString) -> Self {
        Self {
            data_group_number,
            data_group_hash_value,
        }
    }

    /// Returns the data group number.
    /// Variable time: branches only on the encoding structure.
    pub fn data_group_number(&self) -> &Asn1Integer {
        &self.data_group_number
    }

    /// Returns the hash of the data group.
    /// Variable time: branches only on the encoding structure.
    pub fn data_group_hash_value(&self) -> &Asn1OctetString {
        &self.data_group_hash_value
    }
}

impl DecodeContent for DataGroupHash {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let data_group_number = fields.field(context)?;
        let data_group_hash_value = fields.field(context)?;
        fields.finish()?;
        let value = Self {
            data_group_number,
            data_group_hash_value,
        };
        Ok(value)
    }
}

impl DecodeInner for DataGroupHash {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for DataGroupHash {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.data_group_number.encoded_len(rules) + self.data_group_hash_value.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.data_group_number.encode_to_writer(rules, out)?;
        self.data_group_hash_value.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for DataGroupHash {}

impl Tagged for DataGroupHash {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for DataGroupHash {}

impl Encode for DataGroupHash {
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
