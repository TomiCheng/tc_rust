//! RFC 6960 §4.2.1 `RevokedInfo`, when and why a certificate was revoked.
//!
//! ```text
//! RevokedInfo ::= SEQUENCE {
//!     revocationTime   GeneralizedTime,
//!     revocationReason [0] EXPLICIT CRLReason OPTIONAL }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1GeneralizedTime, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Explicit, Tagged, tag,
};
use tc_asn1_x509_v2::crl::CrlReason;

/// The revocation time and, optionally, the reason.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct RevokedInfo {
    revocation_time: Asn1GeneralizedTime,
    revocation_reason: Option<CrlReason>,
}

impl RevokedInfo {
    /// The revocation time, without a reason.
    /// Variable time: branches only on the encoding structure.
    pub fn new(revocation_time: Asn1GeneralizedTime) -> Self {
        Self {
            revocation_time,
            revocation_reason: None,
        }
    }

    /// Sets the reason.
    /// Variable time: branches only on the encoding structure.
    pub fn with_revocation_reason(mut self, revocation_reason: CrlReason) -> Self {
        self.revocation_reason = Some(revocation_reason);
        self
    }

    /// Returns when the certificate was revoked.
    /// Variable time: branches only on the encoding structure.
    pub fn revocation_time(&self) -> &Asn1GeneralizedTime {
        &self.revocation_time
    }

    /// Returns the reason, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn revocation_reason(&self) -> Option<&CrlReason> {
        self.revocation_reason.as_ref()
    }
}

impl DecodeContent for RevokedInfo {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let revocation_time = fields.field(context)?;
        let revocation_reason = fields.field_explicit_opt::<CrlReason>([0xa0], context)?;
        fields.finish()?;
        let value = Self {
            revocation_time,
            revocation_reason,
        };
        Ok(value)
    }
}

impl DecodeInner for RevokedInfo {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for RevokedInfo {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.revocation_time.encoded_len(rules)
            + self
                .revocation_reason
                .as_ref()
                .map_or(0, |v| Explicit::new(&[0xa0], v).encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.revocation_time.encode_to_writer(rules, out)?;
        if let Some(v) = &self.revocation_reason {
            Explicit::new(&[0xa0], v).encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for RevokedInfo {}

impl Tagged for RevokedInfo {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for RevokedInfo {}

impl Encode for RevokedInfo {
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
