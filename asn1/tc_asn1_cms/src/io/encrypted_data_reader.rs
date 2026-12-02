//! 串流讀取 RFC 5652 §8 `EncryptedData`，方法依下列欄位順序呼叫，每個都要呼叫。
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

use std::io;
use std::vec::Vec;

use tc_asn1::{Asn1Integer, Asn1SetOf};
use tc_asn1_x500::Attribute;

use super::field::{drain, enter, failed, misuse, read_implicit_opt, read_required};
use super::{Asn1PeekRead, EncryptedContentInfoReader};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Start,
    Begun,
    Version,
    EncryptedContentInfo,
    UnprotectedAttrs,
    Ended,
    Failed,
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
        self.guard(|this| {
            this.expect(Step::Start, Step::Start, "begin once, first")?;
            enter(this.reader, 0x30)?;
            this.step = Step::Begun;
            Ok(())
        })
    }

    pub fn read_version(&mut self) -> io::Result<Asn1Integer> {
        self.guard(|this| {
            this.expect(Step::Begun, Step::Begun, "read_version right after begin")?;
            let version = read_required(this.reader)?;
            this.step = Step::Version;
            Ok(version)
        })
    }

    pub fn encrypted_content_info(&mut self) -> io::Result<EncryptedContentInfoReader<'_, T>> {
        self.guard(|this| {
            this.expect(
                Step::Version,
                Step::Version,
                "encrypted_content_info right after read_version",
            )?;
            this.step = Step::EncryptedContentInfo;
            Ok(())
        })?;
        Ok(EncryptedContentInfoReader::new(&mut *self.reader))
    }

    pub fn read_unprotected_attrs(&mut self) -> io::Result<Option<Vec<Attribute>>> {
        self.guard(|this| {
            this.expect(
                Step::EncryptedContentInfo,
                Step::EncryptedContentInfo,
                "read_unprotected_attrs right after encrypted_content_info",
            )?;
            let attrs = read_implicit_opt::<Asn1SetOf<Attribute>, _>(this.reader, 0xA1)?;
            this.step = Step::UnprotectedAttrs;
            Ok(attrs.map(Asn1SetOf::into_members))
        })
    }

    pub fn end(&mut self) -> io::Result<()> {
        self.guard(|this| {
            this.expect(
                Step::UnprotectedAttrs,
                Step::UnprotectedAttrs,
                "end right after read_unprotected_attrs",
            )?;
            drain(this.reader)?;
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
