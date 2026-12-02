//! 串流讀取 RFC 5083 `AuthEnvelopedData`，方法依下列欄位順序呼叫。
//!
//! ```text
//! AuthEnvelopedData ::= SEQUENCE {                  -- begin
//!     version CMSVersion,                           -- read_version
//!     originatorInfo [0] IMPLICIT OriginatorInfo OPTIONAL,
//!                                                   -- read_originator_info
//!     recipientInfos RecipientInfos,                -- next_recipient_info，逐筆
//!     authEncryptedContentInfo EncryptedContentInfo,
//!                                                   -- auth_encrypted_content_info
//!     authAttrs [1] IMPLICIT AuthAttributes OPTIONAL,
//!                                                   -- read_auth_attrs
//!     mac MessageAuthenticationCode,                -- read_mac
//!     unauthAttrs [2] IMPLICIT UnauthAttributes OPTIONAL }
//!                                                   -- read_unauth_attrs
//!                                                   -- end
//! RecipientInfos ::= SET SIZE (1..MAX) OF RecipientInfo
//! MessageAuthenticationCode ::= OCTET STRING
//! ```
//!
//! 不需要的欄位可以不呼叫，下一個方法會跳過。

use std::io;
use std::vec::Vec;

use tc_asn1::{Asn1Integer, Asn1OctetString, Asn1SetOf};
use tc_asn1_x500::Attribute;

use super::field::{drain, enter, misuse, read_implicit_opt, read_required, read_tag, skip_if};
use super::{Asn1PeekRead, EncryptedContentInfoReader};
use crate::content::OriginatorInfo;
use crate::recipient::RecipientInfo;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Start,
    Begun,
    Version,
    OriginatorInfo,
    RecipientInfos,
    RecipientInfosEnded,
    AuthEncryptedContentInfo,
    AuthAttrs,
    Mac,
    UnauthAttrs,
    Ended,
}

pub struct AuthEnvelopedDataReader<'a, T: Asn1PeekRead> {
    reader: &'a mut T,
    step: Step,
}

impl<'a, T: Asn1PeekRead> AuthEnvelopedDataReader<'a, T> {
    pub fn new(reader: &'a mut T) -> Self {
        Self {
            reader,
            step: Step::Start,
        }
    }

    pub fn begin(&mut self) -> io::Result<()> {
        self.expect(Step::Start, Step::Start, "begin once, first")?;
        enter(self.reader, 0x30)?;
        self.step = Step::Begun;
        Ok(())
    }

    pub fn read_version(&mut self) -> io::Result<Asn1Integer> {
        self.expect(Step::Begun, Step::Begun, "read_version right after begin")?;
        let version = read_required(self.reader)?;
        self.step = Step::Version;
        Ok(version)
    }

    pub fn read_originator_info(&mut self) -> io::Result<Option<OriginatorInfo>> {
        self.expect(
            Step::Version,
            Step::Version,
            "read_originator_info right after read_version",
        )?;
        let originator_info = read_implicit_opt(self.reader, 0xA0)?;
        self.step = Step::OriginatorInfo;
        Ok(originator_info)
    }

    pub fn next_recipient_info(&mut self) -> io::Result<Option<RecipientInfo>> {
        self.expect(
            Step::Version,
            Step::RecipientInfosEnded,
            "next_recipient_info after read_version, before auth_encrypted_content_info",
        )?;
        if self.step == Step::RecipientInfosEnded {
            return Ok(None);
        }
        self.skip_to(Step::RecipientInfos)?;
        let recipient_info = self.reader.read_value::<RecipientInfo>()?;
        if recipient_info.is_none() {
            self.step = Step::RecipientInfosEnded;
        }
        Ok(recipient_info)
    }

    pub fn auth_encrypted_content_info(&mut self) -> io::Result<EncryptedContentInfoReader<'_, T>> {
        self.expect(
            Step::Version,
            Step::RecipientInfosEnded,
            "auth_encrypted_content_info after read_version, once",
        )?;
        self.skip_to(Step::RecipientInfosEnded)?;
        self.step = Step::AuthEncryptedContentInfo;
        Ok(EncryptedContentInfoReader::new(&mut *self.reader))
    }

    pub fn read_auth_attrs(&mut self) -> io::Result<Option<Vec<Attribute>>> {
        self.expect(
            Step::Version,
            Step::AuthEncryptedContentInfo,
            "read_auth_attrs after read_version, once",
        )?;
        self.skip_to(Step::AuthEncryptedContentInfo)?;
        let attrs = read_implicit_opt::<Asn1SetOf<Attribute>, _>(self.reader, 0xA1)?;
        self.step = Step::AuthAttrs;
        Ok(attrs.map(Asn1SetOf::into_members))
    }

    pub fn read_mac(&mut self) -> io::Result<Asn1OctetString> {
        self.expect(
            Step::Version,
            Step::AuthAttrs,
            "read_mac after read_version, once",
        )?;
        self.skip_to(Step::AuthAttrs)?;
        let mac = read_required(self.reader)?;
        self.step = Step::Mac;
        Ok(mac)
    }

    pub fn read_unauth_attrs(&mut self) -> io::Result<Option<Vec<Attribute>>> {
        self.expect(
            Step::Version,
            Step::Mac,
            "read_unauth_attrs after read_version, once",
        )?;
        self.skip_to(Step::Mac)?;
        let attrs = read_implicit_opt::<Asn1SetOf<Attribute>, _>(self.reader, 0xA2)?;
        self.step = Step::UnauthAttrs;
        Ok(attrs.map(Asn1SetOf::into_members))
    }

    pub fn end(&mut self) -> io::Result<()> {
        self.expect(Step::Begun, Step::UnauthAttrs, "end after begin, once")?;
        if self.step == Step::RecipientInfos {
            drain(self.reader)?;
        }
        drain(self.reader)?;
        self.step = Step::Ended;
        Ok(())
    }

    // 跳過 step 之前還沒讀的欄位
    fn skip_to(&mut self, step: Step) -> io::Result<()> {
        while self.step < step {
            match self.step {
                Step::Version => {
                    skip_if(self.reader, &[0xA0])?;
                    self.step = Step::OriginatorInfo;
                }
                Step::OriginatorInfo => {
                    enter(self.reader, 0x31)?;
                    self.step = Step::RecipientInfos;
                }
                Step::RecipientInfos => {
                    drain(self.reader)?;
                    self.step = Step::RecipientInfosEnded;
                }
                Step::RecipientInfosEnded => {
                    read_tag(self.reader, &[0x30])?;
                    self.step = Step::AuthEncryptedContentInfo;
                }
                Step::AuthEncryptedContentInfo => {
                    skip_if(self.reader, &[0xA1])?;
                    self.step = Step::AuthAttrs;
                }
                Step::AuthAttrs => {
                    read_tag(self.reader, &[0x04, 0x24])?;
                    self.step = Step::Mac;
                }
                _ => return Err(misuse("read_version first")),
            }
        }
        Ok(())
    }

    fn expect(&self, from: Step, to: Step, message: &'static str) -> io::Result<()> {
        if self.step < from || self.step > to {
            return Err(misuse(message));
        }
        Ok(())
    }
}
