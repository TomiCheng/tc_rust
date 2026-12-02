//! 串流寫出 RFC 5652 §6.1 `EncryptedContentInfo`，方法依下列欄位順序呼叫。
//!
//! ```text
//! EncryptedContentInfo ::= SEQUENCE {               -- begin
//!     contentType ContentType,                      -- write_content_type
//!     contentEncryptionAlgorithm ContentEncryptionAlgorithmIdentifier,
//!                                                   -- write_content_encryption_algorithm
//!     encryptedContent [0] IMPLICIT EncryptedContent OPTIONAL }
//!                                                   -- content_octet，或不寫
//!                                                   -- end
//! EncryptedContent ::= OCTET STRING
//! ```

use std::io;

use tc_asn1::Asn1Oid;
use tc_asn1::io::{Asn1Length, Asn1Write};

use super::Asn1OctetWriter;
use tc_asn1_x509::alg::AlgorithmIdentifier;

use super::field::{failed, misuse};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Start,
    Begun,
    ContentType,
    Algorithm,
    InContent,
    Ended,
    Failed,
}

pub struct EncryptedContentInfoWriter<'a, T: Asn1Write> {
    writer: &'a mut T,
    step: Step,
}

impl<'a, T: Asn1Write> EncryptedContentInfoWriter<'a, T> {
    pub fn new(writer: &'a mut T) -> Self {
        Self {
            writer,
            step: Step::Start,
        }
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

    pub fn write_content_type(&mut self, content_type: &Asn1Oid) -> io::Result<()> {
        self.guard(|this| {
            this.expect(
                Step::Begun,
                Step::Begun,
                "write_content_type right after begin",
            )?;
            this.writer.write_value(content_type)?;
            this.step = Step::ContentType;
            Ok(())
        })
    }

    pub fn write_content_encryption_algorithm(
        &mut self,
        algorithm: &AlgorithmIdentifier,
    ) -> io::Result<()> {
        self.guard(|this| {
            this.expect(
                Step::ContentType,
                Step::ContentType,
                "write_content_encryption_algorithm right after write_content_type",
            )?;
            this.writer.write_value(algorithm)?;
            this.step = Step::Algorithm;
            Ok(())
        })
    }

    pub fn content_octet(&mut self) -> io::Result<Asn1OctetWriter<'_, T>> {
        self.guard(|this| {
            this.expect(
                Step::Algorithm,
                Step::Algorithm,
                "content_octet after write_content_encryption_algorithm, once",
            )?;
            this.step = Step::InContent;
            Ok(())
        })?;
        match Asn1OctetWriter::with_tag(&mut *self.writer, &[0xA0]) {
            Ok(octets) => Ok(octets),
            Err(error) => {
                self.step = Step::Failed;
                Err(error)
            }
        }
    }

    pub fn end(&mut self) -> io::Result<()> {
        self.guard(|this| {
            this.expect(
                Step::Algorithm,
                Step::InContent,
                "end after write_content_encryption_algorithm, once",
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
