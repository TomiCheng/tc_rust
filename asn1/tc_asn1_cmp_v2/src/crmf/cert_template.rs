//! RFC 4211 §5 `CertTemplate`, the fields of the certificate asked for.
//!
//! ```text
//! CertTemplate ::= SEQUENCE {
//!     version      [0] Version               OPTIONAL,
//!     serialNumber [1] INTEGER               OPTIONAL,
//!     signingAlg   [2] AlgorithmIdentifier   OPTIONAL,
//!     issuer       [3] Name                  OPTIONAL,
//!     validity     [4] OptionalValidity      OPTIONAL,
//!     subject      [5] Name                  OPTIONAL,
//!     publicKey    [6] SubjectPublicKeyInfo  OPTIONAL,
//!     issuerUID    [7] UniqueIdentifier      OPTIONAL,
//!     subjectUID   [8] UniqueIdentifier      OPTIONAL,
//!     extensions   [9] Extensions            OPTIONAL }
//! ```
//!
//! The module uses implicit tags; `Name` is a CHOICE, so `issuer` and `subject`
//! are explicit.

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1BitString, Asn1Integer, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Explicit, Implicit, Tagged, tag,
};
use tc_asn1_x500_v2::Name;
use tc_asn1_x509_v2::alg::AlgorithmIdentifier;
use tc_asn1_x509_v2::cert::SubjectPublicKeyInfo;
use tc_asn1_x509_v2::ext::Extensions;

use crate::crmf::OptionalValidity;

/// Any of the fields of a certificate; the CA fills in the rest.
#[derive(Clone, Debug, Default, Eq, PartialEq, Hash)]
pub struct CertTemplate {
    version: Option<Asn1Integer>,
    serial_number: Option<Asn1Integer>,
    signing_alg: Option<AlgorithmIdentifier>,
    issuer: Option<Name>,
    validity: Option<OptionalValidity>,
    subject: Option<Name>,
    public_key: Option<SubjectPublicKeyInfo>,
    issuer_uid: Option<Asn1BitString>,
    subject_uid: Option<Asn1BitString>,
    extensions: Option<Extensions>,
}

impl CertTemplate {
    /// A template with every field absent.
    /// Variable time: branches only on the encoding structure.
    pub fn new() -> Self {
        Self {
            version: None,
            serial_number: None,
            signing_alg: None,
            issuer: None,
            validity: None,
            subject: None,
            public_key: None,
            issuer_uid: None,
            subject_uid: None,
            extensions: None,
        }
    }

    /// Sets the version.
    /// Variable time: branches only on the encoding structure.
    pub fn with_version(mut self, version: Asn1Integer) -> Self {
        self.version = Some(version);
        self
    }

    /// Sets the serial number.
    /// Variable time: branches only on the encoding structure.
    pub fn with_serial_number(mut self, serial_number: Asn1Integer) -> Self {
        self.serial_number = Some(serial_number);
        self
    }

    /// Sets the signing algorithm.
    /// Variable time: branches only on the encoding structure.
    pub fn with_signing_alg(mut self, signing_alg: AlgorithmIdentifier) -> Self {
        self.signing_alg = Some(signing_alg);
        self
    }

    /// Sets the issuer.
    /// Variable time: branches only on the encoding structure.
    pub fn with_issuer(mut self, issuer: Name) -> Self {
        self.issuer = Some(issuer);
        self
    }

    /// Sets the validity.
    /// Variable time: branches only on the encoding structure.
    pub fn with_validity(mut self, validity: OptionalValidity) -> Self {
        self.validity = Some(validity);
        self
    }

    /// Sets the subject.
    /// Variable time: branches only on the encoding structure.
    pub fn with_subject(mut self, subject: Name) -> Self {
        self.subject = Some(subject);
        self
    }

    /// Sets the public key.
    /// Variable time: branches only on the encoding structure.
    pub fn with_public_key(mut self, public_key: SubjectPublicKeyInfo) -> Self {
        self.public_key = Some(public_key);
        self
    }

    /// Sets the issuer unique identifier.
    /// Variable time: branches only on the encoding structure.
    pub fn with_issuer_uid(mut self, issuer_uid: Asn1BitString) -> Self {
        self.issuer_uid = Some(issuer_uid);
        self
    }

    /// Sets the subject unique identifier.
    /// Variable time: branches only on the encoding structure.
    pub fn with_subject_uid(mut self, subject_uid: Asn1BitString) -> Self {
        self.subject_uid = Some(subject_uid);
        self
    }

    /// Sets the extensions.
    /// Variable time: branches only on the encoding structure.
    pub fn with_extensions(mut self, extensions: Extensions) -> Self {
        self.extensions = Some(extensions);
        self
    }

    /// Returns the version, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn version(&self) -> Option<&Asn1Integer> {
        self.version.as_ref()
    }

    /// Returns the serial number, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn serial_number(&self) -> Option<&Asn1Integer> {
        self.serial_number.as_ref()
    }

    /// Returns the signing algorithm, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn signing_alg(&self) -> Option<&AlgorithmIdentifier> {
        self.signing_alg.as_ref()
    }

    /// Returns the issuer, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn issuer(&self) -> Option<&Name> {
        self.issuer.as_ref()
    }

    /// Returns the validity, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn validity(&self) -> Option<&OptionalValidity> {
        self.validity.as_ref()
    }

    /// Returns the subject, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn subject(&self) -> Option<&Name> {
        self.subject.as_ref()
    }

    /// Returns the public key, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn public_key(&self) -> Option<&SubjectPublicKeyInfo> {
        self.public_key.as_ref()
    }

    /// Returns the issuer unique identifier, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn issuer_uid(&self) -> Option<&Asn1BitString> {
        self.issuer_uid.as_ref()
    }

    /// Returns the subject unique identifier, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn subject_uid(&self) -> Option<&Asn1BitString> {
        self.subject_uid.as_ref()
    }

    /// Returns the extensions, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn extensions(&self) -> Option<&Extensions> {
        self.extensions.as_ref()
    }
}

impl DecodeContent for CertTemplate {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let version = fields.field_implicit_opt([0x80], context)?;
        let serial_number = fields.field_implicit_opt([0x81], context)?;
        let signing_alg = fields.field_implicit_opt([0xa2], context)?;
        let issuer = fields.field_explicit_opt::<Name>([0xa3], context)?;
        let validity = fields.field_implicit_opt([0xa4], context)?;
        let subject = fields.field_explicit_opt::<Name>([0xa5], context)?;
        let public_key = fields.field_implicit_opt([0xa6], context)?;
        let issuer_uid = fields.field_implicit_opt([0x87], context)?;
        let subject_uid = fields.field_implicit_opt([0x88], context)?;
        let extensions = fields.field_implicit_opt([0xa9], context)?;
        fields.finish()?;
        let value = Self {
            version,
            serial_number,
            signing_alg,
            issuer,
            validity,
            subject,
            public_key,
            issuer_uid,
            subject_uid,
            extensions,
        };
        Ok(value)
    }
}

impl DecodeInner for CertTemplate {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for CertTemplate {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.version
            .as_ref()
            .map_or(0, |v| Implicit::new(&[0x80], v).encoded_len(rules))
            + self
                .serial_number
                .as_ref()
                .map_or(0, |v| Implicit::new(&[0x81], v).encoded_len(rules))
            + self
                .signing_alg
                .as_ref()
                .map_or(0, |v| Implicit::new(&[0xa2], v).encoded_len(rules))
            + self
                .issuer
                .as_ref()
                .map_or(0, |v| Explicit::new(&[0xa3], v).encoded_len(rules))
            + self
                .validity
                .as_ref()
                .map_or(0, |v| Implicit::new(&[0xa4], v).encoded_len(rules))
            + self
                .subject
                .as_ref()
                .map_or(0, |v| Explicit::new(&[0xa5], v).encoded_len(rules))
            + self
                .public_key
                .as_ref()
                .map_or(0, |v| Implicit::new(&[0xa6], v).encoded_len(rules))
            + self
                .issuer_uid
                .as_ref()
                .map_or(0, |v| Implicit::new(&[0x87], v).encoded_len(rules))
            + self
                .subject_uid
                .as_ref()
                .map_or(0, |v| Implicit::new(&[0x88], v).encoded_len(rules))
            + self
                .extensions
                .as_ref()
                .map_or(0, |v| Implicit::new(&[0xa9], v).encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        if let Some(v) = &self.version {
            Implicit::new(&[0x80], v).encode_to_writer(rules, out)?;
        }
        if let Some(v) = &self.serial_number {
            Implicit::new(&[0x81], v).encode_to_writer(rules, out)?;
        }
        if let Some(v) = &self.signing_alg {
            Implicit::new(&[0xa2], v).encode_to_writer(rules, out)?;
        }
        if let Some(v) = &self.issuer {
            Explicit::new(&[0xa3], v).encode_to_writer(rules, out)?;
        }
        if let Some(v) = &self.validity {
            Implicit::new(&[0xa4], v).encode_to_writer(rules, out)?;
        }
        if let Some(v) = &self.subject {
            Explicit::new(&[0xa5], v).encode_to_writer(rules, out)?;
        }
        if let Some(v) = &self.public_key {
            Implicit::new(&[0xa6], v).encode_to_writer(rules, out)?;
        }
        if let Some(v) = &self.issuer_uid {
            Implicit::new(&[0x87], v).encode_to_writer(rules, out)?;
        }
        if let Some(v) = &self.subject_uid {
            Implicit::new(&[0x88], v).encode_to_writer(rules, out)?;
        }
        if let Some(v) = &self.extensions {
            Implicit::new(&[0xa9], v).encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for CertTemplate {}

impl Tagged for CertTemplate {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for CertTemplate {}

impl Encode for CertTemplate {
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
