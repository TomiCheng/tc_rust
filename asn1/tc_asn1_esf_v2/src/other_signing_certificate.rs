//! RFC 5126 §5.7.3.3 `OtherSigningCertificate`, the value of the other-signing-certificate
//! attribute (RFC 3126), for hashes other than SHA-1.
//!
//! ```text
//! OtherSigningCertificate ::= SEQUENCE {
//!     certs    SEQUENCE OF OtherCertID,
//!     policies SEQUENCE OF PolicyInformation OPTIONAL }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use std::vec::Vec;

use tc_asn1_v2::{
    Asn1SequenceOf, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};
use tc_asn1_x509_v2::ext::PolicyInformation;

use crate::OtherCertId;

/// The signing certificate and others in its path, and the policies that apply.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct OtherSigningCertificate {
    certs: Asn1SequenceOf<OtherCertId>,
    policies: Option<Asn1SequenceOf<PolicyInformation>>,
}

impl OtherSigningCertificate {
    /// The certificates, the signer's own first, without policies.
    /// Variable time: branches only on the encoding structure.
    pub fn new(certs: Vec<OtherCertId>) -> Self {
        Self {
            certs: Asn1SequenceOf::new(certs),
            policies: None,
        }
    }

    /// Sets the policies under which the signing certificate may be used.
    /// Variable time: branches only on the encoding structure.
    pub fn with_policies(mut self, policies: Vec<PolicyInformation>) -> Self {
        self.policies = Some(Asn1SequenceOf::new(policies));
        self
    }

    /// Returns the certificates in order, the signer's own first.
    /// Variable time: branches only on the encoding structure.
    pub fn certs(&self) -> &[OtherCertId] {
        self.certs.elements()
    }

    /// Returns the policies, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn policies(&self) -> Option<&[PolicyInformation]> {
        self.policies.as_ref().map(Asn1SequenceOf::elements)
    }
}

impl DecodeContent for OtherSigningCertificate {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let certs = fields.field(context)?;
        let policies = fields.field_opt(context)?;
        fields.finish()?;
        let value = Self { certs, policies };
        Ok(value)
    }
}

impl DecodeInner for OtherSigningCertificate {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for OtherSigningCertificate {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.certs.encoded_len(rules) + self.policies.as_ref().map_or(0, |v| v.encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.certs.encode_to_writer(rules, out)?;
        if let Some(v) = &self.policies {
            v.encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for OtherSigningCertificate {}

impl Tagged for OtherSigningCertificate {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for OtherSigningCertificate {}

impl Encode for OtherSigningCertificate {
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
