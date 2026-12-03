//! RFC 6960 §4.2.1 `CertStatus`, the status of one certificate.
//!
//! ```text
//! CertStatus ::= CHOICE {
//!     good    [0] IMPLICIT NULL,
//!     revoked [1] IMPLICIT RevokedInfo,
//!     unknown [2] IMPLICIT UnknownInfo }
//! UnknownInfo ::= NULL
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Error, Decode, DecodeInner, DecodingContext, Encode, EncodeContent, EncodeTagged,
    EncodingOptions, Implicit,
};

use crate::RevokedInfo;

/// Good, revoked with its time and reason, or unknown to the responder.
///
/// A CHOICE has no tag of its own, so this type does not implement `Tagged`.
///
/// ```
/// use tc_asn1_v2::{Decode, DecodingOptions, Encode, EncodingOptions};
/// use tc_asn1_ocsp_v2::CertStatus;
///
/// let der = CertStatus::Good.encode_to_vec(&EncodingOptions::DER)?;
/// assert_eq!(der, [0x80, 0]);
/// assert_eq!(CertStatus::decode_der(&der, &DecodingOptions::default())?.1, CertStatus::Good);
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum CertStatus {
    /// `[0]`: not revoked, which does not say the certificate was ever issued.
    Good,
    /// `[1]`: revoked or on hold.
    Revoked(RevokedInfo),
    /// `[2]`: the responder does not know the certificate.
    Unknown,
}

impl From<RevokedInfo> for CertStatus {
    /// Variable time: branches only on the encoding structure.
    fn from(value: RevokedInfo) -> Self {
        Self::Revoked(value)
    }
}

impl DecodeInner for CertStatus {
    /// The identifier picks the alternative; any other is `UnexpectedTag`.
    /// A NULL alternative with contents is `MalformedValue`.
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let value = match reader.tag() {
            [0x80] => Self::Good,
            [0xa1] => Self::Revoked(reader.decode_contents::<RevokedInfo>(context)?),
            [0x82] => Self::Unknown,
            _ => return Err(Asn1Error::UnexpectedTag.into()),
        };
        if matches!(value, Self::Good | Self::Unknown)
            && reader.length() != Some(tc_asn1_v2::Asn1Length::Definite(0))
        {
            return Err(Asn1Error::MalformedValue.into());
        }
        if context.is_der()
            && !reader.is_der_length()
            && matches!(value, Self::Good | Self::Unknown)
        {
            return Err(Asn1Error::NotDer.into());
        }
        Ok(value)
    }
}

impl Decode for CertStatus {}

impl EncodeContent for CertStatus {
    /// The contents under the alternative's identifier.
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::Revoked(inner) => inner.content_len(rules),
            Self::Good | Self::Unknown => 0,
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::Revoked(inner) => inner.encode_content_to_writer(rules, out),
            Self::Good | Self::Unknown => Ok(()),
        }
    }
}

impl EncodeTagged for CertStatus {}

impl Encode for CertStatus {
    /// Variable time: branches only on the encoding structure.
    fn encoded_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::Good => 2,
            Self::Revoked(inner) => Implicit::new(&[0xa1], inner).encoded_len(rules),
            Self::Unknown => 2,
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        let tag = match self {
            Self::Good => 0x80,
            Self::Revoked(inner) => {
                return Implicit::new(&[0xa1], inner).encode_to_writer(rules, out);
            }
            Self::Unknown => 0x82,
        };
        out.primitive(&[tag], tc_asn1_v2::Asn1Length::Definite(0))
    }
}
