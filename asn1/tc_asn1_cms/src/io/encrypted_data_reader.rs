//! 串流讀取 RFC 5652 §8 `EncryptedData`，方法依下列欄位順序呼叫。
//!
//! ```text
//! EncryptedData ::= SEQUENCE {                      -- begin
//!     version CMSVersion,                           -- read_version
//!     encryptedContentInfo EncryptedContentInfo,    -- encrypted_content_info
//!     unprotectedAttrs [1] IMPLICIT UnprotectedAttributes OPTIONAL }
//!                                                   -- read_unprotected_attrs
//!                                                   -- end
//! UnprotectedAttributes ::= SET SIZE (1..MAX) OF Attribute
//! ```
//!
//! 不需要的欄位可以不呼叫，下一個方法會跳過。

use std::io;
use std::vec::Vec;

use tc_asn1::{Asn1Integer, Asn1SetOf};
use tc_asn1_x500::Attribute;

use super::field::{drain, enter, misuse, read_implicit_opt, read_required, read_tag};
use super::{Asn1PeekRead, EncryptedContentInfoReader};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Start,
    Begun,
    Version,
    EncryptedContentInfo,
    UnprotectedAttrs,
    Ended,
}

pub struct EncryptedDataReader<'a, T: Asn1PeekRead> {
    reader: &'a mut T,
    step: Step,
}

impl<'a, T: Asn1PeekRead> EncryptedDataReader<'a, T> {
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

    pub fn encrypted_content_info(&mut self) -> io::Result<EncryptedContentInfoReader<'_, T>> {
        self.expect(
            Step::Version,
            Step::Version,
            "encrypted_content_info right after read_version",
        )?;
        self.step = Step::EncryptedContentInfo;
        Ok(EncryptedContentInfoReader::new(&mut *self.reader))
    }

    pub fn read_unprotected_attrs(&mut self) -> io::Result<Option<Vec<Attribute>>> {
        self.expect(
            Step::Version,
            Step::EncryptedContentInfo,
            "read_unprotected_attrs after read_version, once",
        )?;
        if self.step == Step::Version {
            read_tag(self.reader, &[0x30])?;
        }
        let attrs = read_implicit_opt::<Asn1SetOf<Attribute>, _>(self.reader, 0xA1)?;
        self.step = Step::UnprotectedAttrs;
        Ok(attrs.map(Asn1SetOf::into_members))
    }

    pub fn end(&mut self) -> io::Result<()> {
        self.expect(Step::Begun, Step::UnprotectedAttrs, "end after begin, once")?;
        drain(self.reader)?;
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
