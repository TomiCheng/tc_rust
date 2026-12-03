//! RFC 5126 §5.8.1 `SignaturePolicyId`, an explicit signature policy.
//!
//! ```text
//! SignaturePolicyId ::= SEQUENCE {
//!     sigPolicyId         SigPolicyId,
//!     sigPolicyHash       SigPolicyHash,
//!     sigPolicyQualifiers SEQUENCE SIZE (1..MAX) OF SigPolicyQualifierInfo OPTIONAL }
//! SigPolicyId ::= OBJECT IDENTIFIER
//! SigPolicyHash ::= OtherHashAlgAndValue
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use std::vec::Vec;

use tc_asn1_v2::{
    Asn1Oid, Asn1SequenceOf, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Tagged, tag,
};

use crate::{OtherHashAlgAndValue, SigPolicyQualifierInfo};

/// The policy, the hash of its document, and qualifiers such as where to find it.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct SignaturePolicyId {
    sig_policy_identifier: Asn1Oid,
    sig_policy_hash: OtherHashAlgAndValue,
    sig_policy_qualifiers: Option<Asn1SequenceOf<SigPolicyQualifierInfo>>,
}

impl SignaturePolicyId {
    /// The policy and its hash, without qualifiers.
    /// Variable time: branches only on the encoding structure.
    pub fn new(sig_policy_identifier: Asn1Oid, sig_policy_hash: OtherHashAlgAndValue) -> Self {
        Self {
            sig_policy_identifier,
            sig_policy_hash,
            sig_policy_qualifiers: None,
        }
    }

    /// Sets the qualifiers.
    /// Variable time: branches only on the encoding structure.
    pub fn with_sig_policy_qualifiers(
        mut self,
        sig_policy_qualifiers: Vec<SigPolicyQualifierInfo>,
    ) -> Self {
        self.sig_policy_qualifiers = Some(Asn1SequenceOf::new(sig_policy_qualifiers));
        self
    }

    /// Returns the policy.
    /// Variable time: branches only on the encoding structure.
    pub fn sig_policy_identifier(&self) -> &Asn1Oid {
        &self.sig_policy_identifier
    }

    /// Returns the hash of the policy document.
    /// Variable time: branches only on the encoding structure.
    pub fn sig_policy_hash(&self) -> &OtherHashAlgAndValue {
        &self.sig_policy_hash
    }

    /// Returns the qualifiers, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn sig_policy_qualifiers(&self) -> Option<&[SigPolicyQualifierInfo]> {
        self.sig_policy_qualifiers
            .as_ref()
            .map(Asn1SequenceOf::elements)
    }
}

impl DecodeContent for SignaturePolicyId {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let sig_policy_identifier = fields.field(context)?;
        let sig_policy_hash = fields.field(context)?;
        let sig_policy_qualifiers = fields.field_opt(context)?;
        fields.finish()?;
        let value = Self {
            sig_policy_identifier,
            sig_policy_hash,
            sig_policy_qualifiers,
        };
        Ok(value)
    }
}

impl DecodeInner for SignaturePolicyId {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for SignaturePolicyId {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.sig_policy_identifier.encoded_len(rules)
            + self.sig_policy_hash.encoded_len(rules)
            + self
                .sig_policy_qualifiers
                .as_ref()
                .map_or(0, |v| v.encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.sig_policy_identifier.encode_to_writer(rules, out)?;
        self.sig_policy_hash.encode_to_writer(rules, out)?;
        if let Some(v) = &self.sig_policy_qualifiers {
            v.encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for SignaturePolicyId {}

impl Tagged for SignaturePolicyId {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for SignaturePolicyId {}

impl Encode for SignaturePolicyId {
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
