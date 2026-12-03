//! RFC 4211 §4.2 `SubsequentMessage`, how possession will be proven later.
//!
//! ```text
//! SubsequentMessage ::= INTEGER {
//!     encrCert      (0),
//!     challengeResp (1) }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Error, Asn1Integer, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Tagged, tag,
};

/// An encrypted certificate to decrypt, or a challenge to answer.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum SubsequentMessage {
    /// `encrCert (0)`: the CA returns the certificate encrypted for the key.
    EncrCert = 0,
    /// `challengeResp (1)`: the CA sends a challenge to decrypt.
    ChallengeResp = 1,
}

impl SubsequentMessage {
    /// Returns the INTEGER value.
    /// Variable time: branches only on the encoding structure.
    pub fn number(self) -> u8 {
        self as u8
    }
}

impl DecodeContent for SubsequentMessage {
    const CONSTRUCTED: bool = false;
    /// Values other than 0 and 1 are `MalformedValue`.
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let number = Asn1Integer::decode_content_from_reader(reader, context)?;
        match u8::try_from(&number) {
            Ok(0) => Ok(Self::EncrCert),
            Ok(1) => Ok(Self::ChallengeResp),
            _ => Err(Asn1Error::MalformedValue.into()),
        }
    }
}

impl DecodeInner for SubsequentMessage {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for SubsequentMessage {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, _rules: &EncodingOptions) -> u64 {
        1
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        _rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        out.value(&[self.number()])
    }
}

impl Decode for SubsequentMessage {}

impl Tagged for SubsequentMessage {
    const TAG: &'static [u8] = tag::INTEGER;
}

impl EncodeTagged for SubsequentMessage {}

impl Encode for SubsequentMessage {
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
