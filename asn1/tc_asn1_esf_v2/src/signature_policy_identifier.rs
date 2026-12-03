//! RFC 5126 §5.8.1 `SignaturePolicyIdentifier`, the value of the
//! signature-policy-identifier attribute.
//!
//! ```text
//! SignaturePolicyIdentifier ::= CHOICE {
//!     signaturePolicyId      SignaturePolicyId,
//!     signaturePolicyImplied SignaturePolicyImplied }
//! SignaturePolicyImplied ::= NULL
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Error, Decode, DecodeInner, DecodingContext, Encode, EncodeContent, EncodeTagged,
    EncodingOptions, tag,
};

use crate::SignaturePolicyId;

/// An explicit policy, or a policy implied by the context.
///
/// A CHOICE has no tag of its own, so this type does not implement `Tagged`.
///
/// ```
/// use tc_asn1_v2::{Decode, DecodingOptions, Encode, EncodingOptions};
/// use tc_asn1_esf_v2::SignaturePolicyIdentifier;
///
/// let implied = SignaturePolicyIdentifier::SignaturePolicyImplied;
/// assert_eq!(implied.encode_to_vec(&EncodingOptions::DER)?, [0x05, 0]);
/// assert_eq!(SignaturePolicyIdentifier::decode_der(&[0x05, 0], &DecodingOptions::default())?.1, implied);
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum SignaturePolicyIdentifier {
    /// The policy by identifier and hash.
    SignaturePolicyId(SignaturePolicyId),
    /// NULL: the policy follows from the context.
    SignaturePolicyImplied,
}

impl From<SignaturePolicyId> for SignaturePolicyIdentifier {
    /// Variable time: branches only on the encoding structure.
    fn from(value: SignaturePolicyId) -> Self {
        Self::SignaturePolicyId(value)
    }
}

impl DecodeInner for SignaturePolicyIdentifier {
    /// The identifier picks the alternative; any other is `UnexpectedTag`.
    /// A NULL with contents is `MalformedValue`.
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let value = match reader.tag() {
            tag::SEQUENCE => {
                Self::SignaturePolicyId(DecodeInner::decode_inner_from_reader(reader, context)?)
            }
            tag::NULL => {
                if reader.length() != Some(tc_asn1_v2::Asn1Length::Definite(0)) {
                    return Err(Asn1Error::MalformedValue.into());
                }
                if context.is_der() && !reader.is_der_length() {
                    return Err(Asn1Error::NotDer.into());
                }
                Self::SignaturePolicyImplied
            }
            _ => return Err(Asn1Error::UnexpectedTag.into()),
        };
        Ok(value)
    }
}

impl Decode for SignaturePolicyIdentifier {}

impl EncodeContent for SignaturePolicyIdentifier {
    /// The contents under the alternative's own identifier.
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::SignaturePolicyId(inner) => inner.content_len(rules),
            Self::SignaturePolicyImplied => 0,
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::SignaturePolicyId(inner) => inner.encode_content_to_writer(rules, out),
            Self::SignaturePolicyImplied => Ok(()),
        }
    }
}

impl EncodeTagged for SignaturePolicyIdentifier {}

impl Encode for SignaturePolicyIdentifier {
    /// Variable time: branches only on the encoding structure.
    fn encoded_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::SignaturePolicyId(inner) => inner.encoded_len(rules),
            Self::SignaturePolicyImplied => 2,
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::SignaturePolicyId(inner) => inner.encode_to_writer(rules, out),
            Self::SignaturePolicyImplied => {
                out.primitive(tag::NULL, tc_asn1_v2::Asn1Length::Definite(0))
            }
        }
    }
}
