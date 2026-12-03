//! RFC 4211 §6.3 `PKIPublicationInfo`, the value of the pkiPublicationInfo control.
//!
//! ```text
//! PKIPublicationInfo ::= SEQUENCE {
//!     action   INTEGER { dontPublish (0), pleasePublish (1) },
//!     pubInfos SEQUENCE SIZE (1..MAX) OF SinglePubInfo OPTIONAL }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use std::vec::Vec;

use tc_asn1_v2::{
    Asn1Integer, Asn1SequenceOf, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Tagged, tag,
};

use crate::crmf::SinglePubInfo;

/// Whether and where the CA should publish the certificate.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct PkiPublicationInfo {
    action: Asn1Integer,
    pub_infos: Option<Asn1SequenceOf<SinglePubInfo>>,
}

impl PkiPublicationInfo {
    /// An action without publication details.
    /// Variable time: branches only on the encoding structure.
    pub fn new(action: Asn1Integer) -> Self {
        Self {
            action,
            pub_infos: None,
        }
    }

    /// Sets where to publish.
    /// Variable time: branches only on the encoding structure.
    pub fn with_pub_infos(mut self, pub_infos: Vec<SinglePubInfo>) -> Self {
        self.pub_infos = Some(Asn1SequenceOf::new(pub_infos));
        self
    }

    /// Returns the action: 0 dontPublish, 1 pleasePublish.
    /// Variable time: branches only on the encoding structure.
    pub fn action(&self) -> &Asn1Integer {
        &self.action
    }

    /// Returns where to publish, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn pub_infos(&self) -> Option<&[SinglePubInfo]> {
        self.pub_infos.as_ref().map(Asn1SequenceOf::elements)
    }
}

impl DecodeContent for PkiPublicationInfo {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let action = fields.field(context)?;
        let pub_infos = fields.field_opt(context)?;
        fields.finish()?;
        let value = Self { action, pub_infos };
        Ok(value)
    }
}

impl DecodeInner for PkiPublicationInfo {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for PkiPublicationInfo {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.action.encoded_len(rules) + self.pub_infos.as_ref().map_or(0, |v| v.encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.action.encode_to_writer(rules, out)?;
        if let Some(v) = &self.pub_infos {
            v.encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for PkiPublicationInfo {}

impl Tagged for PkiPublicationInfo {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for PkiPublicationInfo {}

impl Encode for PkiPublicationInfo {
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
