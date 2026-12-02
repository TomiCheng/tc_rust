//! 串流讀取 RFC 5652 §6.1 `EnvelopedData`，方法依下列欄位順序呼叫。
//!
//! ```text
//! EnvelopedData ::= SEQUENCE {                      -- begin
//!     version CMSVersion,                           -- read_version
//!     originatorInfo [0] IMPLICIT OriginatorInfo OPTIONAL,
//!                                                   -- read_originator_info
//!     recipientInfos RecipientInfos,                -- next_recipient_info，逐筆
//!     encryptedContentInfo EncryptedContentInfo,    -- encrypted_content_info
//!     unprotectedAttrs [1] IMPLICIT UnprotectedAttributes OPTIONAL }
//!                                                   -- read_unprotected_attrs
//!                                                   -- end
//! RecipientInfos ::= SET SIZE (1..MAX) OF RecipientInfo
//! UnprotectedAttributes ::= SET SIZE (1..MAX) OF Attribute
//! ```
//!
//! 不需要的欄位可以不呼叫，下一個方法會跳過。

use std::io;
use std::vec::Vec;

use tc_asn1::{Asn1Integer, Asn1SetOf};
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
    EncryptedContentInfo,
    UnprotectedAttrs,
    Ended,
}

pub struct EnvelopedDataReader<'a, T: Asn1PeekRead> {
    reader: &'a mut T,
    step: Step,
}

impl<'a, T: Asn1PeekRead> EnvelopedDataReader<'a, T> {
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
            "next_recipient_info after read_version, before encrypted_content_info",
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

    pub fn encrypted_content_info(&mut self) -> io::Result<EncryptedContentInfoReader<'_, T>> {
        self.expect(
            Step::Version,
            Step::RecipientInfosEnded,
            "encrypted_content_info after read_version, once",
        )?;
        self.skip_to(Step::RecipientInfosEnded)?;
        self.step = Step::EncryptedContentInfo;
        Ok(EncryptedContentInfoReader::new(&mut *self.reader))
    }

    pub fn read_unprotected_attrs(&mut self) -> io::Result<Option<Vec<Attribute>>> {
        self.expect(
            Step::Version,
            Step::EncryptedContentInfo,
            "read_unprotected_attrs after read_version, once",
        )?;
        self.skip_to(Step::EncryptedContentInfo)?;
        let attrs = read_implicit_opt::<Asn1SetOf<Attribute>, _>(self.reader, 0xA1)?;
        self.step = Step::UnprotectedAttrs;
        Ok(attrs.map(Asn1SetOf::into_members))
    }

    pub fn end(&mut self) -> io::Result<()> {
        self.expect(Step::Begun, Step::UnprotectedAttrs, "end after begin, once")?;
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
                    self.step = Step::EncryptedContentInfo;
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
