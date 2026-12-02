//! 串流寫出 RFC 5652 §8 `EncryptedData`，方法依下列欄位順序呼叫。
//!
//! ```text
//! EncryptedData ::= SEQUENCE {                      -- begin
//!     version CMSVersion,                           -- write_version
//!     encryptedContentInfo EncryptedContentInfo,    -- encrypted_content_info
//!     unprotectedAttrs [1] IMPLICIT UnprotectedAttributes OPTIONAL }
//!                                                   -- write_unprotected_attrs，或不寫
//!                                                   -- end
//! UnprotectedAttributes ::= SET SIZE (1..MAX) OF Attribute
//! ```

use std::io;

use tc_asn1::io::{Asn1Length, Asn1Write};
use tc_asn1::{Asn1Integer, Asn1SetOf, Implicit};
use tc_asn1_x500::Attribute;

use super::EncryptedContentInfoWriter;
use super::field::misuse;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Start,
    Begun,
    Version,
    EncryptedContentInfo,
    UnprotectedAttrs,
    Ended,
}

pub struct EncryptedDataWriter<'a, T: Asn1Write> {
    writer: &'a mut T,
    step: Step,
}

impl<'a, T: Asn1Write> EncryptedDataWriter<'a, T> {
    pub fn new(writer: &'a mut T) -> Self {
        Self {
            writer,
            step: Step::Start,
        }
    }

    pub fn begin(&mut self) -> io::Result<()> {
        self.expect(Step::Start, Step::Start, "begin once, first")?;
        self.writer.write_header(&[0x30])?;
        self.writer.write_len(Asn1Length::Indefinite)?;
        self.step = Step::Begun;
        Ok(())
    }

    pub fn write_version(&mut self, version: &Asn1Integer) -> io::Result<()> {
        self.expect(Step::Begun, Step::Begun, "write_version right after begin")?;
        self.writer.write_value(version)?;
        self.step = Step::Version;
        Ok(())
    }

    pub fn encrypted_content_info(&mut self) -> io::Result<EncryptedContentInfoWriter<'_, T>> {
        self.expect(
            Step::Version,
            Step::Version,
            "encrypted_content_info right after write_version",
        )?;
        self.step = Step::EncryptedContentInfo;
        Ok(EncryptedContentInfoWriter::new(&mut *self.writer))
    }

    pub fn write_unprotected_attrs(&mut self, attrs: &[Attribute]) -> io::Result<()> {
        self.expect(
            Step::EncryptedContentInfo,
            Step::EncryptedContentInfo,
            "write_unprotected_attrs after encrypted_content_info, once",
        )?;
        let attrs = Asn1SetOf::new(attrs.to_vec());
        self.writer.write_value(&Implicit::new(&[0xA1], &attrs))?;
        self.step = Step::UnprotectedAttrs;
        Ok(())
    }

    pub fn end(&mut self) -> io::Result<()> {
        self.expect(
            Step::EncryptedContentInfo,
            Step::UnprotectedAttrs,
            "end after encrypted_content_info, once",
        )?;
        self.writer.write_foot()?;
        self.step = Step::Ended;
        Ok(())
    }

    fn expect(&self, from: Step, to: Step, message: &'static str) -> io::Result<()> {
        if self.step < from || self.step > to {
            return Err(misuse(message));
        }
        Ok(())
    }
}
