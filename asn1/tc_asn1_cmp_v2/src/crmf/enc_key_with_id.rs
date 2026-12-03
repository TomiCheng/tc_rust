//! RFC 4211 §4.4 `EncKeyWithID`, a private key with a name, the content of
//! `id-ct-encKeyWithID`.
//!
//! ```text
//! EncKeyWithID ::= SEQUENCE {
//!     privateKey PrivateKeyInfo,
//!     identifier CHOICE {
//!         string      UTF8String,
//!         generalName GeneralName } OPTIONAL }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_pkcs_v2::PrivateKeyInfo;
use tc_asn1_v2::{
    Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent, EncodeTagged,
    EncodingOptions, Tagged, tag,
};

use crate::crmf::EncKeyWithIdIdentifier;

/// A private key and, optionally, what identifies it.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct EncKeyWithId {
    private_key: PrivateKeyInfo,
    identifier: Option<EncKeyWithIdIdentifier>,
}

impl EncKeyWithId {
    /// The key, without an identifier.
    /// Variable time: branches only on the encoding structure.
    pub fn new(private_key: PrivateKeyInfo) -> Self {
        Self {
            private_key,
            identifier: None,
        }
    }

    /// Sets the identifier.
    /// Variable time: branches only on the encoding structure.
    pub fn with_identifier(mut self, identifier: EncKeyWithIdIdentifier) -> Self {
        self.identifier = Some(identifier);
        self
    }

    /// Returns the private key.
    /// Variable time: branches only on the encoding structure.
    pub fn private_key(&self) -> &PrivateKeyInfo {
        &self.private_key
    }

    /// Returns the identifier, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn identifier(&self) -> Option<&EncKeyWithIdIdentifier> {
        self.identifier.as_ref()
    }
}

impl DecodeContent for EncKeyWithId {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let private_key = fields.field(context)?;
        let identifier = fields.field_any_opt(context)?;
        fields.finish()?;
        let value = Self {
            private_key,
            identifier,
        };
        Ok(value)
    }
}

impl DecodeInner for EncKeyWithId {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for EncKeyWithId {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.private_key.encoded_len(rules)
            + self.identifier.as_ref().map_or(0, |v| v.encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.private_key.encode_to_writer(rules, out)?;
        if let Some(v) = &self.identifier {
            v.encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for EncKeyWithId {}

impl Tagged for EncKeyWithId {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for EncKeyWithId {}

impl Encode for EncKeyWithId {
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
