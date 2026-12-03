//! RFC 5126 §5.8.1 `SigPolicyQualifierInfo`, a qualifier of a signature
//! policy.
//!
//! ```text
//! SigPolicyQualifierInfo ::= SEQUENCE {
//!     sigPolicyQualifierId SigPolicyQualifierId,
//!     sigQualifier         ANY DEFINED BY sigPolicyQualifierId }
//! SigPolicyQualifierId ::= OBJECT IDENTIFIER
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Any, Asn1Oid, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};

/// A qualifier, such as the policy's URI or a user notice, kept as found.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct SigPolicyQualifierInfo {
    sig_policy_qualifier_id: Asn1Oid,
    sig_qualifier: Asn1Any,
}

impl SigPolicyQualifierInfo {
    /// The qualifier type and its value.
    /// Variable time: branches only on the encoding structure.
    pub fn new(sig_policy_qualifier_id: Asn1Oid, sig_qualifier: Asn1Any) -> Self {
        Self {
            sig_policy_qualifier_id,
            sig_qualifier,
        }
    }

    /// Returns the type of the qualifier.
    /// Variable time: branches only on the encoding structure.
    pub fn sig_policy_qualifier_id(&self) -> &Asn1Oid {
        &self.sig_policy_qualifier_id
    }

    /// Returns the qualifier.
    /// Variable time: branches only on the encoding structure.
    pub fn sig_qualifier(&self) -> &Asn1Any {
        &self.sig_qualifier
    }
}

impl DecodeContent for SigPolicyQualifierInfo {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let sig_policy_qualifier_id = fields.field(context)?;
        let sig_qualifier = fields.field(context)?;
        fields.finish()?;
        let value = Self {
            sig_policy_qualifier_id,
            sig_qualifier,
        };
        Ok(value)
    }
}

impl DecodeInner for SigPolicyQualifierInfo {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for SigPolicyQualifierInfo {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.sig_policy_qualifier_id.encoded_len(rules) + self.sig_qualifier.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.sig_policy_qualifier_id.encode_to_writer(rules, out)?;
        self.sig_qualifier.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for SigPolicyQualifierInfo {}

impl Tagged for SigPolicyQualifierInfo {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for SigPolicyQualifierInfo {}

impl Encode for SigPolicyQualifierInfo {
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
