//! Common PKI `NamingAuthority`, who names a profession.
//!
//! ```text
//! NamingAuthority ::= SEQUENCE {
//!     namingAuthorityID   OBJECT IDENTIFIER OPTIONAL,
//!     namingAuthorityUrl  IA5String OPTIONAL,
//!     namingAuthorityText DirectoryString(SIZE(1..128)) OPTIONAL }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Ia5String, Asn1Oid, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Tagged, tag,
};
use tc_asn1_x500_v2::DirectoryString;

/// The naming authority by identifier, URL or text; any may be absent.
#[derive(Clone, Debug, Default, Eq, PartialEq, Hash)]
pub struct NamingAuthority {
    naming_authority_id: Option<Asn1Oid>,
    naming_authority_url: Option<Asn1Ia5String>,
    naming_authority_text: Option<DirectoryString>,
}

impl NamingAuthority {
    /// An authority with every field absent.
    /// Variable time: branches only on the encoding structure.
    pub fn new() -> Self {
        Self {
            naming_authority_id: None,
            naming_authority_url: None,
            naming_authority_text: None,
        }
    }

    /// Sets the identifier.
    /// Variable time: branches only on the encoding structure.
    pub fn with_naming_authority_id(mut self, naming_authority_id: Asn1Oid) -> Self {
        self.naming_authority_id = Some(naming_authority_id);
        self
    }

    /// Sets the URL.
    /// Variable time: branches only on the encoding structure.
    pub fn with_naming_authority_url(mut self, naming_authority_url: Asn1Ia5String) -> Self {
        self.naming_authority_url = Some(naming_authority_url);
        self
    }

    /// Sets the text.
    /// Variable time: branches only on the encoding structure.
    pub fn with_naming_authority_text(mut self, naming_authority_text: DirectoryString) -> Self {
        self.naming_authority_text = Some(naming_authority_text);
        self
    }

    /// Returns the identifier, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn naming_authority_id(&self) -> Option<&Asn1Oid> {
        self.naming_authority_id.as_ref()
    }

    /// Returns the URL, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn naming_authority_url(&self) -> Option<&Asn1Ia5String> {
        self.naming_authority_url.as_ref()
    }

    /// Returns the text, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn naming_authority_text(&self) -> Option<&DirectoryString> {
        self.naming_authority_text.as_ref()
    }
}

impl DecodeContent for NamingAuthority {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let naming_authority_id = fields.field_opt(context)?;
        let naming_authority_url = fields.field_opt(context)?;
        let naming_authority_text = fields.field_any_opt(context)?;
        fields.finish()?;
        let value = Self {
            naming_authority_id,
            naming_authority_url,
            naming_authority_text,
        };
        Ok(value)
    }
}

impl DecodeInner for NamingAuthority {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for NamingAuthority {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.naming_authority_id
            .as_ref()
            .map_or(0, |v| v.encoded_len(rules))
            + self
                .naming_authority_url
                .as_ref()
                .map_or(0, |v| v.encoded_len(rules))
            + self
                .naming_authority_text
                .as_ref()
                .map_or(0, |v| v.encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        if let Some(v) = &self.naming_authority_id {
            v.encode_to_writer(rules, out)?;
        }
        if let Some(v) = &self.naming_authority_url {
            v.encode_to_writer(rules, out)?;
        }
        if let Some(v) = &self.naming_authority_text {
            v.encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for NamingAuthority {}

impl Tagged for NamingAuthority {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for NamingAuthority {}

impl Encode for NamingAuthority {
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
