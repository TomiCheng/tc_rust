//! RFC 4998 §2.1 `EncryptionInfo`, how archived data was encrypted.
//!
//! ```text
//! EncryptionInfo ::= SEQUENCE {
//!     encryptionInfoType  OBJECT IDENTIFIER,
//!     encryptionInfoValue ANY DEFINED BY encryptionInfoType }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Any, Asn1Oid, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};

/// The type of the encryption information and its value, kept as found.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct EncryptionInfo {
    encryption_info_type: Asn1Oid,
    encryption_info_value: Asn1Any,
}

impl EncryptionInfo {
    /// The type and its value.
    /// Variable time: branches only on the encoding structure.
    pub fn new(encryption_info_type: Asn1Oid, encryption_info_value: Asn1Any) -> Self {
        Self {
            encryption_info_type,
            encryption_info_value,
        }
    }

    /// Returns the type of the value.
    /// Variable time: branches only on the encoding structure.
    pub fn encryption_info_type(&self) -> &Asn1Oid {
        &self.encryption_info_type
    }

    /// Returns the value.
    /// Variable time: branches only on the encoding structure.
    pub fn encryption_info_value(&self) -> &Asn1Any {
        &self.encryption_info_value
    }
}

impl DecodeContent for EncryptionInfo {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let encryption_info_type = fields.field(context)?;
        let encryption_info_value = fields.field(context)?;
        fields.finish()?;
        let value = Self {
            encryption_info_type,
            encryption_info_value,
        };
        Ok(value)
    }
}

impl DecodeInner for EncryptionInfo {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for EncryptionInfo {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.encryption_info_type.encoded_len(rules) + self.encryption_info_value.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.encryption_info_type.encode_to_writer(rules, out)?;
        self.encryption_info_value.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for EncryptionInfo {}

impl Tagged for EncryptionInfo {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for EncryptionInfo {}

impl Encode for EncryptionInfo {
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
