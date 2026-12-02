//! 串流讀取 RFC 5652 §6.1 `EnvelopedData`，方法依下列欄位順序呼叫。
//!
//! ```text
//! EnvelopedData ::= SEQUENCE {                      -- begin
//!     version CMSVersion,                           -- read_version
//!     originatorInfo [0] IMPLICIT OriginatorInfo OPTIONAL,
//!                                                   -- read_originator_info
//!     recipientInfos RecipientInfos,                -- next_recipient_info，逐筆
//!     encryptedContentInfo EncryptedContentInfo,    -- （等 EncryptedContentInfoReader）
//!     unprotectedAttrs [1] IMPLICIT UnprotectedAttributes OPTIONAL }
//!                                                   -- read_unprotected_attrs
//!                                                   -- end
//! RecipientInfos ::= SET SIZE (1..MAX) OF RecipientInfo
//! UnprotectedAttributes ::= SET SIZE (1..MAX) OF Attribute
//! ```
//!
//! 不需要的欄位可以不呼叫，下一個方法會跳過。

use std::io::{self, Read};
use std::vec::Vec;

use tc_asn1::io::Asn1Reader;
use tc_asn1::{Asn1Integer, Asn1SetOf, DecodingOptions};
use tc_asn1_x500::Attribute;

use super::ReaderContext;
use super::reader_context::{ContextRef, misuse};
use super::scope::Scope;
use crate::content::OriginatorInfo;
use crate::io::{Asn1PeekRead, Asn1PeekReader};
use crate::recipient::RecipientInfo;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Begun,
    Version,
    OriginatorInfo,
    RecipientInfos,
    RecipientInfosEnded,
    EncryptedContentInfo,
    UnprotectedAttrs,
}

impl Step {
    // 依 as u8 的順序，用來把 context 裡的 u8 換回 Step
    const ALL: [Step; 7] = [
        Step::Begun,
        Step::Version,
        Step::OriginatorInfo,
        Step::RecipientInfos,
        Step::RecipientInfosEnded,
        Step::EncryptedContentInfo,
        Step::UnprotectedAttrs,
    ];
}

pub struct EnvelopedDataReader<'a, R: Asn1PeekRead> {
    scope: Scope<'a, R>,
}

impl<R: Read> EnvelopedDataReader<'static, Asn1PeekReader<Asn1Reader<R>>> {
    pub fn from_read(inner: R, options: DecodingOptions) -> Self {
        Self::new(Asn1PeekReader::new(Asn1Reader::new(inner, options)))
    }
}

impl<R: Asn1PeekRead> EnvelopedDataReader<'static, R> {
    // root：自己擁有 context
    pub fn new(reader: R) -> Self {
        Self {
            scope: Scope::new(ContextRef::Owned(ReaderContext::new(reader))),
        }
    }
}

impl<'a, R: Asn1PeekRead> EnvelopedDataReader<'a, R> {
    // sub：借用 context
    pub fn with_context(ctx: &'a mut ReaderContext<R>) -> Self {
        Self {
            scope: Scope::new(ContextRef::Borrowed(ctx)),
        }
    }

    // 只有 root 拿得回游標
    pub fn into_inner(self) -> Option<R> {
        self.scope.into_inner()
    }

    pub fn begin(&mut self) -> io::Result<()> {
        self.scope.begin(Step::Begun as u8)
    }

    pub fn read_version(&mut self) -> io::Result<Asn1Integer> {
        self.at(Step::Begun, Step::Begun, "read_version right after begin")?;
        let version = self.scope.read_required()?;
        self.scope.set(Step::Version as u8);
        Ok(version)
    }

    pub fn read_originator_info(&mut self) -> io::Result<Option<OriginatorInfo>> {
        self.at(
            Step::Version,
            Step::Version,
            "read_originator_info right after read_version",
        )?;
        let originator_info = self.scope.read_implicit_opt(0xA0)?;
        self.scope.set(Step::OriginatorInfo as u8);
        Ok(originator_info)
    }

    pub fn next_recipient_info(&mut self) -> io::Result<Option<RecipientInfo>> {
        let step = self.at(
            Step::Version,
            Step::RecipientInfosEnded,
            "next_recipient_info after read_version",
        )?;
        if step == Step::RecipientInfosEnded {
            return Ok(None);
        }
        self.skip_to(step, Step::RecipientInfos)?;
        let recipient_info = self.scope.read_value::<RecipientInfo>()?;
        if recipient_info.is_none() {
            self.scope.set(Step::RecipientInfosEnded as u8);
        }
        Ok(recipient_info)
    }

    pub fn read_unprotected_attrs(&mut self) -> io::Result<Option<Vec<Attribute>>> {
        let step = self.at(
            Step::Version,
            Step::EncryptedContentInfo,
            "read_unprotected_attrs after read_version, once",
        )?;
        self.skip_to(step, Step::EncryptedContentInfo)?;
        let attrs = self.scope.read_implicit_opt::<Asn1SetOf<Attribute>>(0xA1)?;
        self.scope.set(Step::UnprotectedAttrs as u8);
        Ok(attrs.map(Asn1SetOf::into_members))
    }

    pub fn end(&mut self) -> io::Result<()> {
        let step = self.at(Step::Begun, Step::UnprotectedAttrs, "end after begin, once")?;
        self.scope.end(usize::from(step == Step::RecipientInfos))
    }

    // 跳過 target 之前還沒讀的欄位
    fn skip_to(&mut self, mut step: Step, target: Step) -> io::Result<()> {
        while step < target {
            step = match step {
                Step::Version => {
                    self.scope.skip_if(&[0xA0])?;
                    Step::OriginatorInfo
                }
                Step::OriginatorInfo => {
                    self.scope.enter(0x31)?;
                    Step::RecipientInfos
                }
                Step::RecipientInfos => {
                    self.scope.drain()?;
                    Step::RecipientInfosEnded
                }
                Step::RecipientInfosEnded => {
                    self.scope.read_tag(&[0x30])?;
                    Step::EncryptedContentInfo
                }
                _ => return Err(misuse("read_version first")),
            };
            self.scope.set(step as u8);
        }
        Ok(())
    }

    fn at(&mut self, from: Step, to: Step, message: &'static str) -> io::Result<Step> {
        let step = self.scope.at(from as u8, to as u8, message)?;
        Ok(Step::ALL[usize::from(step)])
    }
}
