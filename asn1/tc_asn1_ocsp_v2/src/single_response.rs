//! RFC 6960 §4.2.1 `SingleResponse`, the status of one certificate.
//!
//! ```text
//! SingleResponse ::= SEQUENCE {
//!     certID           CertID,
//!     certStatus       CertStatus,
//!     thisUpdate       GeneralizedTime,
//!     nextUpdate       [0] EXPLICIT GeneralizedTime OPTIONAL,
//!     singleExtensions [1] EXPLICIT Extensions OPTIONAL }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1GeneralizedTime, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Explicit, Tagged, tag,
};
use tc_asn1_x509_v2::ext::Extensions;

use crate::{CertId, CertStatus};

/// A certificate, its status, and the interval the status is good for.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct SingleResponse {
    cert_id: CertId,
    cert_status: CertStatus,
    this_update: Asn1GeneralizedTime,
    next_update: Option<Asn1GeneralizedTime>,
    single_extensions: Option<Extensions>,
}

impl SingleResponse {
    /// The certificate, its status and when the status was known correct.
    /// Variable time: branches only on the encoding structure.
    pub fn new(cert_id: CertId, cert_status: CertStatus, this_update: Asn1GeneralizedTime) -> Self {
        Self {
            cert_id,
            cert_status,
            this_update,
            next_update: None,
            single_extensions: None,
        }
    }

    /// Sets when newer status will be available.
    /// Variable time: branches only on the encoding structure.
    pub fn with_next_update(mut self, next_update: Asn1GeneralizedTime) -> Self {
        self.next_update = Some(next_update);
        self
    }

    /// Sets the extensions of this response, such as a CRL reference.
    /// Variable time: branches only on the encoding structure.
    pub fn with_single_extensions(mut self, single_extensions: Extensions) -> Self {
        self.single_extensions = Some(single_extensions);
        self
    }

    /// Returns the certificate.
    /// Variable time: branches only on the encoding structure.
    pub fn cert_id(&self) -> &CertId {
        &self.cert_id
    }

    /// Returns the status.
    /// Variable time: branches only on the encoding structure.
    pub fn cert_status(&self) -> &CertStatus {
        &self.cert_status
    }

    /// Returns when the status was known correct.
    /// Variable time: branches only on the encoding structure.
    pub fn this_update(&self) -> &Asn1GeneralizedTime {
        &self.this_update
    }

    /// Returns when newer status will be available, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn next_update(&self) -> Option<&Asn1GeneralizedTime> {
        self.next_update.as_ref()
    }

    /// Returns the extensions of this response, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn single_extensions(&self) -> Option<&Extensions> {
        self.single_extensions.as_ref()
    }
}

impl DecodeContent for SingleResponse {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let cert_id = fields.field(context)?;
        let cert_status = fields.field(context)?;
        let this_update = fields.field(context)?;
        let next_update = fields.field_explicit_opt::<Asn1GeneralizedTime>([0xa0], context)?;
        let single_extensions = fields.field_explicit_opt::<Extensions>([0xa1], context)?;
        fields.finish()?;
        let value = Self {
            cert_id,
            cert_status,
            this_update,
            next_update,
            single_extensions,
        };
        Ok(value)
    }
}

impl DecodeInner for SingleResponse {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for SingleResponse {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.cert_id.encoded_len(rules)
            + self.cert_status.encoded_len(rules)
            + self.this_update.encoded_len(rules)
            + self
                .next_update
                .as_ref()
                .map_or(0, |v| Explicit::new(&[0xa0], v).encoded_len(rules))
            + self
                .single_extensions
                .as_ref()
                .map_or(0, |v| Explicit::new(&[0xa1], v).encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.cert_id.encode_to_writer(rules, out)?;
        self.cert_status.encode_to_writer(rules, out)?;
        self.this_update.encode_to_writer(rules, out)?;
        if let Some(v) = &self.next_update {
            Explicit::new(&[0xa0], v).encode_to_writer(rules, out)?;
        }
        if let Some(v) = &self.single_extensions {
            Explicit::new(&[0xa1], v).encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for SingleResponse {}

impl Tagged for SingleResponse {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for SingleResponse {}

impl Encode for SingleResponse {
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
