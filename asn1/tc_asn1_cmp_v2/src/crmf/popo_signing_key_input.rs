//! RFC 4211 §4.1 `POPOSigningKeyInput`, what a signature proof of possession signs
//! when the template lacks the subject or key.
//!
//! ```text
//! POPOSigningKeyInput ::= SEQUENCE {
//!     authInfo  CHOICE {
//!         sender       [0] GeneralName,
//!         publicKeyMAC PKMACValue },
//!     publicKey SubjectPublicKeyInfo }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent, EncodeTagged,
    EncodingOptions, Tagged, tag,
};
use tc_asn1_x509_v2::cert::SubjectPublicKeyInfo;

use crate::crmf::AuthInfo;

/// The sender or a MAC, and the public key.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct PopoSigningKeyInput {
    auth_info: AuthInfo,
    public_key: SubjectPublicKeyInfo,
}

impl PopoSigningKeyInput {
    /// The sender and the public key.
    /// Variable time: branches only on the encoding structure.
    pub fn new(auth_info: AuthInfo, public_key: SubjectPublicKeyInfo) -> Self {
        Self {
            auth_info,
            public_key,
        }
    }

    /// Returns the sender or MAC.
    /// Variable time: branches only on the encoding structure.
    pub fn auth_info(&self) -> &AuthInfo {
        &self.auth_info
    }

    /// Returns the public key.
    /// Variable time: branches only on the encoding structure.
    pub fn public_key(&self) -> &SubjectPublicKeyInfo {
        &self.public_key
    }
}

impl DecodeContent for PopoSigningKeyInput {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let auth_info = fields.field(context)?;
        let public_key = fields.field(context)?;
        fields.finish()?;
        let value = Self {
            auth_info,
            public_key,
        };
        Ok(value)
    }
}

impl DecodeInner for PopoSigningKeyInput {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for PopoSigningKeyInput {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.auth_info.encoded_len(rules) + self.public_key.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.auth_info.encode_to_writer(rules, out)?;
        self.public_key.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for PopoSigningKeyInput {}

impl Tagged for PopoSigningKeyInput {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for PopoSigningKeyInput {}

impl Encode for PopoSigningKeyInput {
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
