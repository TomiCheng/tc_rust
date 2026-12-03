//! RFC 4210 §5.1.2 `PKIBody`, the message-specific part of a CMP message.
//!
//! ```text
//! PKIBody ::= CHOICE {
//!     ir       [0]  CertReqMessages,
//!     ip       [1]  CertRepMessage,
//!     cr       [2]  CertReqMessages,
//!     cp       [3]  CertRepMessage,
//!     p10cr    [4]  CertificationRequest,
//!     popdecc  [5]  POPODecKeyChallContent,
//!     popdecr  [6]  POPODecKeyRespContent,
//!     kur      [7]  CertReqMessages,
//!     kup      [8]  CertRepMessage,
//!     krr      [9]  CertReqMessages,
//!     krp      [10] KeyRecRepContent,
//!     rr       [11] RevReqContent,
//!     rp       [12] RevRepContent,
//!     ccr      [13] CertReqMessages,
//!     ccp      [14] CertRepMessage,
//!     ckuann   [15] CAKeyUpdAnnContent,
//!     cann     [16] CertAnnContent,
//!     rann     [17] RevAnnContent,
//!     crlann   [18] CRLAnnContent,
//!     pkiconf  [19] PKIConfirmContent,
//!     nested   [20] NestedMessageContent,
//!     genm     [21] GenMsgContent,
//!     genp     [22] GenRepContent,
//!     error    [23] ErrorMsgContent,
//!     certConf [24] CertConfirmContent,
//!     pollReq  [25] PollReqContent,
//!     pollRep  [26] PollRepContent }
//! PKIConfirmContent ::= NULL
//! ```
//!
//! The module uses explicit tags. `CertAnnContent` is a `CmpCertificate` and
//! `NestedMessageContent` is `PKIMessages`.

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_pkcs_v2::CertificationRequest;
use tc_asn1_v2::{
    Asn1Error, Asn1Null, Decode, DecodeInner, DecodingContext, Encode, EncodeContent, EncodeTagged,
    EncodingOptions, Explicit,
};

use crate::crmf::CertReqMessages;
use crate::{
    CaKeyUpdAnnContent, CertConfirmContent, CertRepMessage, CmpCertificate, CrlAnnContent,
    ErrorMsgContent, GenMsgContent, GenRepContent, KeyRecRepContent, PkiMessages, PollRepContent,
    PollReqContent, PopoDecKeyChallContent, PopoDecKeyRespContent, RevAnnContent, RevRepContent,
    RevReqContent,
};

/// One of the 27 CMP message bodies.
///
/// A CHOICE has no tag of its own, so this type does not implement `Tagged`.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
// Keep every alternative inline as part of the public value API, without an extra allocation.
#[allow(clippy::large_enum_variant)]
pub enum PkiBody {
    /// `[0]`, Initialization Request.
    Ir(CertReqMessages),
    /// `[1]`, Initialization Response.
    Ip(CertRepMessage),
    /// `[2]`, Certification Request.
    Cr(CertReqMessages),
    /// `[3]`, Certification Response.
    Cp(CertRepMessage),
    /// `[4]`, PKCS #10 Certification Request.
    P10cr(CertificationRequest),
    /// `[5]`, POP Challenge.
    Popdecc(PopoDecKeyChallContent),
    /// `[6]`, POP Response.
    Popdecr(PopoDecKeyRespContent),
    /// `[7]`, Key Update Request.
    Kur(CertReqMessages),
    /// `[8]`, Key Update Response.
    Kup(CertRepMessage),
    /// `[9]`, Key Recovery Request.
    Krr(CertReqMessages),
    /// `[10]`, Key Recovery Response.
    Krp(KeyRecRepContent),
    /// `[11]`, Revocation Request.
    Rr(RevReqContent),
    /// `[12]`, Revocation Response.
    Rp(RevRepContent),
    /// `[13]`, Cross-Certification Request.
    Ccr(CertReqMessages),
    /// `[14]`, Cross-Certification Response.
    Ccp(CertRepMessage),
    /// `[15]`, CA Key Update Announcement.
    Ckuann(CaKeyUpdAnnContent),
    /// `[16]`, Certificate Announcement.
    Cann(CmpCertificate),
    /// `[17]`, Revocation Announcement.
    Rann(RevAnnContent),
    /// `[18]`, CRL Announcement.
    Crlann(CrlAnnContent),
    /// `[19]`, Confirmation.
    Pkiconf,
    /// `[20]`, Nested Message.
    Nested(PkiMessages),
    /// `[21]`, General Message.
    Genm(GenMsgContent),
    /// `[22]`, General Response.
    Genp(GenRepContent),
    /// `[23]`, Error Message.
    Error(ErrorMsgContent),
    /// `[24]`, Certificate Confirmation.
    CertConf(CertConfirmContent),
    /// `[25]`, Polling Request.
    PollReq(PollReqContent),
    /// `[26]`, Polling Response.
    PollRep(PollRepContent),
}

impl DecodeInner for PkiBody {
    /// The identifier picks the alternative; any other is `UnexpectedTag`.
    /// A NULL alternative with contents is `MalformedValue`.
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let value = match reader.tag() {
            [0xa0] => Self::Ir(reader.decode_explicit(context)?),
            [0xa1] => Self::Ip(reader.decode_explicit(context)?),
            [0xa2] => Self::Cr(reader.decode_explicit(context)?),
            [0xa3] => Self::Cp(reader.decode_explicit(context)?),
            [0xa4] => Self::P10cr(reader.decode_explicit(context)?),
            [0xa5] => Self::Popdecc(reader.decode_explicit(context)?),
            [0xa6] => Self::Popdecr(reader.decode_explicit(context)?),
            [0xa7] => Self::Kur(reader.decode_explicit(context)?),
            [0xa8] => Self::Kup(reader.decode_explicit(context)?),
            [0xa9] => Self::Krr(reader.decode_explicit(context)?),
            [0xaa] => Self::Krp(reader.decode_explicit(context)?),
            [0xab] => Self::Rr(reader.decode_explicit(context)?),
            [0xac] => Self::Rp(reader.decode_explicit(context)?),
            [0xad] => Self::Ccr(reader.decode_explicit(context)?),
            [0xae] => Self::Ccp(reader.decode_explicit(context)?),
            [0xaf] => Self::Ckuann(reader.decode_explicit(context)?),
            [0xb0] => Self::Cann(reader.decode_explicit(context)?),
            [0xb1] => Self::Rann(reader.decode_explicit(context)?),
            [0xb2] => Self::Crlann(reader.decode_explicit(context)?),
            [0xb3] => {
                reader.decode_explicit::<Asn1Null>(context)?;
                Self::Pkiconf
            }
            [0xb4] => Self::Nested(reader.decode_explicit(context)?),
            [0xb5] => Self::Genm(reader.decode_explicit(context)?),
            [0xb6] => Self::Genp(reader.decode_explicit(context)?),
            [0xb7] => Self::Error(reader.decode_explicit(context)?),
            [0xb8] => Self::CertConf(reader.decode_explicit(context)?),
            [0xb9] => Self::PollReq(reader.decode_explicit(context)?),
            [0xba] => Self::PollRep(reader.decode_explicit(context)?),
            _ => return Err(Asn1Error::UnexpectedTag.into()),
        };
        Ok(value)
    }
}

impl Decode for PkiBody {}

impl EncodeContent for PkiBody {
    /// The contents under the alternative's identifier.
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::Ir(inner) => inner.encoded_len(rules),
            Self::Ip(inner) => inner.encoded_len(rules),
            Self::Cr(inner) => inner.encoded_len(rules),
            Self::Cp(inner) => inner.encoded_len(rules),
            Self::P10cr(inner) => inner.encoded_len(rules),
            Self::Popdecc(inner) => inner.encoded_len(rules),
            Self::Popdecr(inner) => inner.encoded_len(rules),
            Self::Kur(inner) => inner.encoded_len(rules),
            Self::Kup(inner) => inner.encoded_len(rules),
            Self::Krr(inner) => inner.encoded_len(rules),
            Self::Krp(inner) => inner.encoded_len(rules),
            Self::Rr(inner) => inner.encoded_len(rules),
            Self::Rp(inner) => inner.encoded_len(rules),
            Self::Ccr(inner) => inner.encoded_len(rules),
            Self::Ccp(inner) => inner.encoded_len(rules),
            Self::Ckuann(inner) => inner.encoded_len(rules),
            Self::Cann(inner) => inner.encoded_len(rules),
            Self::Rann(inner) => inner.encoded_len(rules),
            Self::Crlann(inner) => inner.encoded_len(rules),
            Self::Pkiconf => Asn1Null.encoded_len(rules),
            Self::Nested(inner) => inner.encoded_len(rules),
            Self::Genm(inner) => inner.encoded_len(rules),
            Self::Genp(inner) => inner.encoded_len(rules),
            Self::Error(inner) => inner.encoded_len(rules),
            Self::CertConf(inner) => inner.encoded_len(rules),
            Self::PollReq(inner) => inner.encoded_len(rules),
            Self::PollRep(inner) => inner.encoded_len(rules),
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::Ir(inner) => inner.encode_to_writer(rules, out),
            Self::Ip(inner) => inner.encode_to_writer(rules, out),
            Self::Cr(inner) => inner.encode_to_writer(rules, out),
            Self::Cp(inner) => inner.encode_to_writer(rules, out),
            Self::P10cr(inner) => inner.encode_to_writer(rules, out),
            Self::Popdecc(inner) => inner.encode_to_writer(rules, out),
            Self::Popdecr(inner) => inner.encode_to_writer(rules, out),
            Self::Kur(inner) => inner.encode_to_writer(rules, out),
            Self::Kup(inner) => inner.encode_to_writer(rules, out),
            Self::Krr(inner) => inner.encode_to_writer(rules, out),
            Self::Krp(inner) => inner.encode_to_writer(rules, out),
            Self::Rr(inner) => inner.encode_to_writer(rules, out),
            Self::Rp(inner) => inner.encode_to_writer(rules, out),
            Self::Ccr(inner) => inner.encode_to_writer(rules, out),
            Self::Ccp(inner) => inner.encode_to_writer(rules, out),
            Self::Ckuann(inner) => inner.encode_to_writer(rules, out),
            Self::Cann(inner) => inner.encode_to_writer(rules, out),
            Self::Rann(inner) => inner.encode_to_writer(rules, out),
            Self::Crlann(inner) => inner.encode_to_writer(rules, out),
            Self::Pkiconf => Asn1Null.encode_to_writer(rules, out),
            Self::Nested(inner) => inner.encode_to_writer(rules, out),
            Self::Genm(inner) => inner.encode_to_writer(rules, out),
            Self::Genp(inner) => inner.encode_to_writer(rules, out),
            Self::Error(inner) => inner.encode_to_writer(rules, out),
            Self::CertConf(inner) => inner.encode_to_writer(rules, out),
            Self::PollReq(inner) => inner.encode_to_writer(rules, out),
            Self::PollRep(inner) => inner.encode_to_writer(rules, out),
        }
    }
}

impl EncodeTagged for PkiBody {}

impl Encode for PkiBody {
    /// Variable time: branches only on the encoding structure.
    fn encoded_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::Ir(inner) => Explicit::new(&[0xa0], inner).encoded_len(rules),
            Self::Ip(inner) => Explicit::new(&[0xa1], inner).encoded_len(rules),
            Self::Cr(inner) => Explicit::new(&[0xa2], inner).encoded_len(rules),
            Self::Cp(inner) => Explicit::new(&[0xa3], inner).encoded_len(rules),
            Self::P10cr(inner) => Explicit::new(&[0xa4], inner).encoded_len(rules),
            Self::Popdecc(inner) => Explicit::new(&[0xa5], inner).encoded_len(rules),
            Self::Popdecr(inner) => Explicit::new(&[0xa6], inner).encoded_len(rules),
            Self::Kur(inner) => Explicit::new(&[0xa7], inner).encoded_len(rules),
            Self::Kup(inner) => Explicit::new(&[0xa8], inner).encoded_len(rules),
            Self::Krr(inner) => Explicit::new(&[0xa9], inner).encoded_len(rules),
            Self::Krp(inner) => Explicit::new(&[0xaa], inner).encoded_len(rules),
            Self::Rr(inner) => Explicit::new(&[0xab], inner).encoded_len(rules),
            Self::Rp(inner) => Explicit::new(&[0xac], inner).encoded_len(rules),
            Self::Ccr(inner) => Explicit::new(&[0xad], inner).encoded_len(rules),
            Self::Ccp(inner) => Explicit::new(&[0xae], inner).encoded_len(rules),
            Self::Ckuann(inner) => Explicit::new(&[0xaf], inner).encoded_len(rules),
            Self::Cann(inner) => Explicit::new(&[0xb0], inner).encoded_len(rules),
            Self::Rann(inner) => Explicit::new(&[0xb1], inner).encoded_len(rules),
            Self::Crlann(inner) => Explicit::new(&[0xb2], inner).encoded_len(rules),
            Self::Pkiconf => Explicit::new(&[0xb3], &Asn1Null).encoded_len(rules),
            Self::Nested(inner) => Explicit::new(&[0xb4], inner).encoded_len(rules),
            Self::Genm(inner) => Explicit::new(&[0xb5], inner).encoded_len(rules),
            Self::Genp(inner) => Explicit::new(&[0xb6], inner).encoded_len(rules),
            Self::Error(inner) => Explicit::new(&[0xb7], inner).encoded_len(rules),
            Self::CertConf(inner) => Explicit::new(&[0xb8], inner).encoded_len(rules),
            Self::PollReq(inner) => Explicit::new(&[0xb9], inner).encoded_len(rules),
            Self::PollRep(inner) => Explicit::new(&[0xba], inner).encoded_len(rules),
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::Ir(inner) => Explicit::new(&[0xa0], inner).encode_to_writer(rules, out),
            Self::Ip(inner) => Explicit::new(&[0xa1], inner).encode_to_writer(rules, out),
            Self::Cr(inner) => Explicit::new(&[0xa2], inner).encode_to_writer(rules, out),
            Self::Cp(inner) => Explicit::new(&[0xa3], inner).encode_to_writer(rules, out),
            Self::P10cr(inner) => Explicit::new(&[0xa4], inner).encode_to_writer(rules, out),
            Self::Popdecc(inner) => Explicit::new(&[0xa5], inner).encode_to_writer(rules, out),
            Self::Popdecr(inner) => Explicit::new(&[0xa6], inner).encode_to_writer(rules, out),
            Self::Kur(inner) => Explicit::new(&[0xa7], inner).encode_to_writer(rules, out),
            Self::Kup(inner) => Explicit::new(&[0xa8], inner).encode_to_writer(rules, out),
            Self::Krr(inner) => Explicit::new(&[0xa9], inner).encode_to_writer(rules, out),
            Self::Krp(inner) => Explicit::new(&[0xaa], inner).encode_to_writer(rules, out),
            Self::Rr(inner) => Explicit::new(&[0xab], inner).encode_to_writer(rules, out),
            Self::Rp(inner) => Explicit::new(&[0xac], inner).encode_to_writer(rules, out),
            Self::Ccr(inner) => Explicit::new(&[0xad], inner).encode_to_writer(rules, out),
            Self::Ccp(inner) => Explicit::new(&[0xae], inner).encode_to_writer(rules, out),
            Self::Ckuann(inner) => Explicit::new(&[0xaf], inner).encode_to_writer(rules, out),
            Self::Cann(inner) => Explicit::new(&[0xb0], inner).encode_to_writer(rules, out),
            Self::Rann(inner) => Explicit::new(&[0xb1], inner).encode_to_writer(rules, out),
            Self::Crlann(inner) => Explicit::new(&[0xb2], inner).encode_to_writer(rules, out),
            Self::Pkiconf => Explicit::new(&[0xb3], &Asn1Null).encode_to_writer(rules, out),
            Self::Nested(inner) => Explicit::new(&[0xb4], inner).encode_to_writer(rules, out),
            Self::Genm(inner) => Explicit::new(&[0xb5], inner).encode_to_writer(rules, out),
            Self::Genp(inner) => Explicit::new(&[0xb6], inner).encode_to_writer(rules, out),
            Self::Error(inner) => Explicit::new(&[0xb7], inner).encode_to_writer(rules, out),
            Self::CertConf(inner) => Explicit::new(&[0xb8], inner).encode_to_writer(rules, out),
            Self::PollReq(inner) => Explicit::new(&[0xb9], inner).encode_to_writer(rules, out),
            Self::PollRep(inner) => Explicit::new(&[0xba], inner).encode_to_writer(rules, out),
        }
    }
}
