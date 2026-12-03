//! RFC 4210 §5.3.9 `RevDetails`, one certificate to revoke.
//!
//! ```text
//! RevDetails ::= SEQUENCE {
//!     certDetails     CertTemplate,
//!     crlEntryDetails Extensions OPTIONAL }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent, EncodeTagged,
    EncodingOptions, Tagged, tag,
};
use tc_asn1_x509_v2::ext::Extensions;

use crate::crmf::CertTemplate;

/// The certificate to revoke and the CRL entry extensions asked for.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct RevDetails {
    cert_details: CertTemplate,
    crl_entry_details: Option<Extensions>,
}

impl RevDetails {
    /// The certificate, without CRL entry extensions.
    /// Variable time: branches only on the encoding structure.
    pub fn new(cert_details: CertTemplate) -> Self {
        Self {
            cert_details,
            crl_entry_details: None,
        }
    }

    /// Sets the CRL entry extensions, such as the reason.
    /// Variable time: branches only on the encoding structure.
    pub fn with_crl_entry_details(mut self, crl_entry_details: Extensions) -> Self {
        self.crl_entry_details = Some(crl_entry_details);
        self
    }

    /// Returns the certificate, as a template.
    /// Variable time: branches only on the encoding structure.
    pub fn cert_details(&self) -> &CertTemplate {
        &self.cert_details
    }

    /// Returns the CRL entry extensions, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn crl_entry_details(&self) -> Option<&Extensions> {
        self.crl_entry_details.as_ref()
    }
}

impl DecodeContent for RevDetails {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let cert_details = fields.field(context)?;
        let crl_entry_details = fields.field_opt(context)?;
        fields.finish()?;
        let value = Self {
            cert_details,
            crl_entry_details,
        };
        Ok(value)
    }
}

impl DecodeInner for RevDetails {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for RevDetails {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.cert_details.encoded_len(rules)
            + self
                .crl_entry_details
                .as_ref()
                .map_or(0, |v| v.encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.cert_details.encode_to_writer(rules, out)?;
        if let Some(v) = &self.crl_entry_details {
            v.encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for RevDetails {}

impl Tagged for RevDetails {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for RevDetails {}

impl Encode for RevDetails {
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
