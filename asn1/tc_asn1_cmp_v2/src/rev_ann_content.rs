//! RFC 4210 §5.3.15 `RevAnnContent`, a revocation announcement.
//!
//! ```text
//! RevAnnContent ::= SEQUENCE {
//!     status          PKIStatus,
//!     certId          CertId,
//!     willBeRevokedAt GeneralizedTime,
//!     badSinceDate    GeneralizedTime,
//!     crlDetails      Extensions OPTIONAL }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1GeneralizedTime, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Tagged, tag,
};
use tc_asn1_x509_v2::ext::Extensions;

use crate::PkiStatus;
use crate::crmf::CertId;

/// Which certificate is or will be revoked, and since when it is bad.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct RevAnnContent {
    status: PkiStatus,
    cert_id: CertId,
    will_be_revoked_at: Asn1GeneralizedTime,
    bad_since_date: Asn1GeneralizedTime,
    crl_details: Option<Extensions>,
}

impl RevAnnContent {
    /// The announcement, without CRL details.
    /// Variable time: branches only on the encoding structure.
    pub fn new(
        status: PkiStatus,
        cert_id: CertId,
        will_be_revoked_at: Asn1GeneralizedTime,
        bad_since_date: Asn1GeneralizedTime,
    ) -> Self {
        Self {
            status,
            cert_id,
            will_be_revoked_at,
            bad_since_date,
            crl_details: None,
        }
    }

    /// Sets the CRL details.
    /// Variable time: branches only on the encoding structure.
    pub fn with_crl_details(mut self, crl_details: Extensions) -> Self {
        self.crl_details = Some(crl_details);
        self
    }

    /// Returns the status.
    /// Variable time: branches only on the encoding structure.
    pub fn status(&self) -> &PkiStatus {
        &self.status
    }

    /// Returns the certificate.
    /// Variable time: branches only on the encoding structure.
    pub fn cert_id(&self) -> &CertId {
        &self.cert_id
    }

    /// Returns when the revocation takes effect.
    /// Variable time: branches only on the encoding structure.
    pub fn will_be_revoked_at(&self) -> &Asn1GeneralizedTime {
        &self.will_be_revoked_at
    }

    /// Returns since when the certificate is bad.
    /// Variable time: branches only on the encoding structure.
    pub fn bad_since_date(&self) -> &Asn1GeneralizedTime {
        &self.bad_since_date
    }

    /// Returns the CRL details, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn crl_details(&self) -> Option<&Extensions> {
        self.crl_details.as_ref()
    }
}

impl DecodeContent for RevAnnContent {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let status = fields.field(context)?;
        let cert_id = fields.field(context)?;
        let will_be_revoked_at = fields.field(context)?;
        let bad_since_date = fields.field(context)?;
        let crl_details = fields.field_opt(context)?;
        fields.finish()?;
        let value = Self {
            status,
            cert_id,
            will_be_revoked_at,
            bad_since_date,
            crl_details,
        };
        Ok(value)
    }
}

impl DecodeInner for RevAnnContent {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for RevAnnContent {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.status.encoded_len(rules)
            + self.cert_id.encoded_len(rules)
            + self.will_be_revoked_at.encoded_len(rules)
            + self.bad_since_date.encoded_len(rules)
            + self
                .crl_details
                .as_ref()
                .map_or(0, |v| v.encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.status.encode_to_writer(rules, out)?;
        self.cert_id.encode_to_writer(rules, out)?;
        self.will_be_revoked_at.encode_to_writer(rules, out)?;
        self.bad_since_date.encode_to_writer(rules, out)?;
        if let Some(v) = &self.crl_details {
            v.encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for RevAnnContent {}

impl Tagged for RevAnnContent {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for RevAnnContent {}

impl Encode for RevAnnContent {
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
