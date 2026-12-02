//! 串流寫出 RFC 5652 §6.1 `EnvelopedData`，方法依下列欄位順序呼叫。
//!
//! ```text
//! EnvelopedData ::= SEQUENCE {                      -- begin
//!     version CMSVersion,                           -- write_version
//!     originatorInfo [0] IMPLICIT OriginatorInfo OPTIONAL,
//!                                                   -- write_originator_info，或不寫
//!     recipientInfos RecipientInfos,                -- write_recipient_info，至少一次
//!     encryptedContentInfo EncryptedContentInfo,    -- encrypted_content_info
//!     unprotectedAttrs [1] IMPLICIT UnprotectedAttributes OPTIONAL }
//!                                                   -- write_unprotected_attrs，或不寫
//!                                                   -- end
//! RecipientInfos ::= SET SIZE (1..MAX) OF RecipientInfo
//! UnprotectedAttributes ::= SET SIZE (1..MAX) OF Attribute
//! ```

use std::io;

use tc_asn1::io::{Asn1Length, Asn1Write};
use tc_asn1::{Asn1Integer, Asn1SetOf, Implicit};
use tc_asn1_x500::Attribute;

use super::EncryptedContentInfoWriter;
use super::field::{failed, misuse};
use crate::content::OriginatorInfo;
use crate::recipient::RecipientInfo;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Start,
    Begun,
    Version,
    OriginatorInfo,
    RecipientInfos,
    EncryptedContentInfo,
    UnprotectedAttrs,
    Ended,
    Failed,
}

pub struct EnvelopedDataWriter<'a, T: Asn1Write> {
    writer: &'a mut T,
    step: Step,
}

impl<'a, T: Asn1Write> EnvelopedDataWriter<'a, T> {
    pub fn new(writer: &'a mut T) -> Self {
        Self {
            writer,
            step: Step::Start,
        }
    }

    pub(crate) fn is_ended(&self) -> bool {
        self.step == Step::Ended
    }

    pub(crate) fn into_writer(self) -> &'a mut T {
        self.writer
    }

    pub fn begin(&mut self) -> io::Result<()> {
        self.guard(|this| {
            this.expect(Step::Start, Step::Start, "begin once, first")?;
            this.writer.write_header(&[0x30])?;
            this.writer.write_len(Asn1Length::Indefinite)?;
            this.step = Step::Begun;
            Ok(())
        })
    }

    pub fn write_version(&mut self, version: &Asn1Integer) -> io::Result<()> {
        self.guard(|this| {
            this.expect(Step::Begun, Step::Begun, "write_version right after begin")?;
            this.writer.write_value(version)?;
            this.step = Step::Version;
            Ok(())
        })
    }

    pub fn write_originator_info(&mut self, originator_info: &OriginatorInfo) -> io::Result<()> {
        self.guard(|this| {
            this.expect(
                Step::Version,
                Step::Version,
                "write_originator_info right after write_version",
            )?;
            this.writer
                .write_value(&Implicit::new(&[0xA0], originator_info))?;
            this.step = Step::OriginatorInfo;
            Ok(())
        })
    }

    pub fn write_recipient_info(&mut self, recipient_info: &RecipientInfo) -> io::Result<()> {
        self.guard(|this| {
            this.expect(
                Step::Version,
                Step::RecipientInfos,
                "write_recipient_info after write_version, before encrypted_content_info",
            )?;
            if this.step != Step::RecipientInfos {
                this.writer.write_header(&[0x31])?;
                this.writer.write_len(Asn1Length::Indefinite)?;
                this.step = Step::RecipientInfos;
            }
            this.writer.write_value(recipient_info)
        })
    }

    pub fn encrypted_content_info(&mut self) -> io::Result<EncryptedContentInfoWriter<'_, T>> {
        self.guard(|this| {
            this.expect(
                Step::RecipientInfos,
                Step::RecipientInfos,
                "encrypted_content_info after write_recipient_info, once",
            )?;
            this.writer.write_foot()?;
            this.step = Step::EncryptedContentInfo;
            Ok(())
        })?;
        Ok(EncryptedContentInfoWriter::new(&mut *self.writer))
    }

    pub fn write_unprotected_attrs(&mut self, attrs: &[Attribute]) -> io::Result<()> {
        self.guard(|this| {
            this.expect(
                Step::EncryptedContentInfo,
                Step::EncryptedContentInfo,
                "write_unprotected_attrs after encrypted_content_info, once",
            )?;
            let attrs = Asn1SetOf::new(attrs.to_vec());
            this.writer.write_value(&Implicit::new(&[0xA1], &attrs))?;
            this.step = Step::UnprotectedAttrs;
            Ok(())
        })
    }

    pub fn end(&mut self) -> io::Result<()> {
        self.guard(|this| {
            this.expect(
                Step::EncryptedContentInfo,
                Step::UnprotectedAttrs,
                "end after encrypted_content_info, once",
            )?;
            this.writer.write_foot()?;
            this.step = Step::Ended;
            Ok(())
        })
    }

    // 讀寫出錯後停在 Failed，之後都拒絕；呼叫順序錯誤（InvalidInput）什麼都沒動，不算
    fn guard<V>(&mut self, f: impl FnOnce(&mut Self) -> io::Result<V>) -> io::Result<V> {
        if self.step == Step::Failed {
            return Err(failed());
        }
        let result = f(self);
        if matches!(&result, Err(error) if error.kind() != io::ErrorKind::InvalidInput) {
            self.step = Step::Failed;
        }
        result
    }

    fn expect(&self, from: Step, to: Step, message: &'static str) -> io::Result<()> {
        if self.step < from || self.step > to {
            return Err(misuse(message));
        }
        Ok(())
    }
}
