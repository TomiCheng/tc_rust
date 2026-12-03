//! RFC 4210 §5.3.4 `CertifiedKeyPair`, an issued certificate and, optionally, its
//! private key.
//!
//! ```text
//! CertifiedKeyPair ::= SEQUENCE {
//!     certOrEncCert   CertOrEncCert,
//!     privateKey      [0] EncryptedKey       OPTIONAL,
//!     publicationInfo [1] PKIPublicationInfo OPTIONAL }
//! ```
//!
//! The module uses explicit tags.

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent, EncodeTagged,
    EncodingOptions, Explicit, Tagged, tag,
};

use crate::CertOrEncCert;
use crate::crmf::{EncryptedKey, PkiPublicationInfo};

/// The certificate, a private key the CA generated, and publication details.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct CertifiedKeyPair {
    cert_or_enc_cert: CertOrEncCert,
    private_key: Option<EncryptedKey>,
    publication_info: Option<PkiPublicationInfo>,
}

impl CertifiedKeyPair {
    /// The certificate alone.
    /// Variable time: branches only on the encoding structure.
    pub fn new(cert_or_enc_cert: CertOrEncCert) -> Self {
        Self {
            cert_or_enc_cert,
            private_key: None,
            publication_info: None,
        }
    }

    /// Sets the encrypted private key.
    /// Variable time: branches only on the encoding structure.
    pub fn with_private_key(mut self, private_key: EncryptedKey) -> Self {
        self.private_key = Some(private_key);
        self
    }

    /// Sets the publication details.
    /// Variable time: branches only on the encoding structure.
    pub fn with_publication_info(mut self, publication_info: PkiPublicationInfo) -> Self {
        self.publication_info = Some(publication_info);
        self
    }

    /// Returns the certificate.
    /// Variable time: branches only on the encoding structure.
    pub fn cert_or_enc_cert(&self) -> &CertOrEncCert {
        &self.cert_or_enc_cert
    }

    /// Returns the encrypted private key, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn private_key(&self) -> Option<&EncryptedKey> {
        self.private_key.as_ref()
    }

    /// Returns the publication details, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn publication_info(&self) -> Option<&PkiPublicationInfo> {
        self.publication_info.as_ref()
    }
}

impl DecodeContent for CertifiedKeyPair {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let cert_or_enc_cert = fields.field(context)?;
        let private_key = fields.field_explicit_opt::<EncryptedKey>([0xa0], context)?;
        let publication_info = fields.field_explicit_opt::<PkiPublicationInfo>([0xa1], context)?;
        fields.finish()?;
        let value = Self {
            cert_or_enc_cert,
            private_key,
            publication_info,
        };
        Ok(value)
    }
}

impl DecodeInner for CertifiedKeyPair {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for CertifiedKeyPair {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.cert_or_enc_cert.encoded_len(rules)
            + self
                .private_key
                .as_ref()
                .map_or(0, |v| Explicit::new(&[0xa0], v).encoded_len(rules))
            + self
                .publication_info
                .as_ref()
                .map_or(0, |v| Explicit::new(&[0xa1], v).encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.cert_or_enc_cert.encode_to_writer(rules, out)?;
        if let Some(v) = &self.private_key {
            Explicit::new(&[0xa0], v).encode_to_writer(rules, out)?;
        }
        if let Some(v) = &self.publication_info {
            Explicit::new(&[0xa1], v).encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for CertifiedKeyPair {}

impl Tagged for CertifiedKeyPair {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for CertifiedKeyPair {}

impl Encode for CertifiedKeyPair {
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
