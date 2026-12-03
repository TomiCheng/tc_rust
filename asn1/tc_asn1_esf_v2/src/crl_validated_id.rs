//! RFC 5126 §5.7.4.1 `CrlValidatedID`, a CRL by its hash.
//!
//! ```text
//! CrlValidatedID ::= SEQUENCE {
//!     crlHash       OtherHash,
//!     crlIdentifier CrlIdentifier OPTIONAL }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent, EncodeTagged,
    EncodingOptions, Tagged, tag,
};

use crate::{CrlIdentifier, OtherHash};

/// The hash of a whole CRL and, optionally, what identifies it.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct CrlValidatedId {
    crl_hash: OtherHash,
    crl_identifier: Option<CrlIdentifier>,
}

impl CrlValidatedId {
    /// The CRL hash, without an identifier.
    /// Variable time: branches only on the encoding structure.
    pub fn new(crl_hash: OtherHash) -> Self {
        Self {
            crl_hash,
            crl_identifier: None,
        }
    }

    /// Sets the identifier.
    /// Variable time: branches only on the encoding structure.
    pub fn with_crl_identifier(mut self, crl_identifier: CrlIdentifier) -> Self {
        self.crl_identifier = Some(crl_identifier);
        self
    }

    /// Returns the hash of the CRL.
    /// Variable time: branches only on the encoding structure.
    pub fn crl_hash(&self) -> &OtherHash {
        &self.crl_hash
    }

    /// Returns the identifier, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn crl_identifier(&self) -> Option<&CrlIdentifier> {
        self.crl_identifier.as_ref()
    }
}

impl DecodeContent for CrlValidatedId {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let crl_hash = fields.field(context)?;
        let crl_identifier = fields.field_opt(context)?;
        fields.finish()?;
        let value = Self {
            crl_hash,
            crl_identifier,
        };
        Ok(value)
    }
}

impl DecodeInner for CrlValidatedId {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for CrlValidatedId {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.crl_hash.encoded_len(rules)
            + self
                .crl_identifier
                .as_ref()
                .map_or(0, |v| v.encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.crl_hash.encode_to_writer(rules, out)?;
        if let Some(v) = &self.crl_identifier {
            v.encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for CrlValidatedId {}

impl Tagged for CrlValidatedId {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for CrlValidatedId {}

impl Encode for CrlValidatedId {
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
