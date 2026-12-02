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
use tc_asn1::io::{Asn1Length, Asn1OctetWriter, Asn1Write};
use tc_asn1_x509::alg::AlgorithmIdentifier;

use super::field::misuse;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Start,
    Begun,
    ContentType,
    Algorithm,
    InContent,
    Ended,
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
        self.expect(Step::Start, Step::Start, "begin once, first")?;
        self.writer.write_header(&[0x30])?;
        self.writer.write_len(Asn1Length::Indefinite)?;
        self.step = Step::Begun;
        Ok(())
    }

    pub fn write_content_type(&mut self, content_type: &Asn1Oid) -> io::Result<()> {
        self.expect(
            Step::Begun,
            Step::Begun,
            "write_content_type right after begin",
        )?;
        self.writer.write_value(content_type)?;
        self.step = Step::ContentType;
        Ok(())
    }

    pub fn write_content_encryption_algorithm(
        &mut self,
        algorithm: &AlgorithmIdentifier,
    ) -> io::Result<()> {
        self.expect(
            Step::ContentType,
            Step::ContentType,
            "write_content_encryption_algorithm right after write_content_type",
        )?;
        self.writer.write_value(algorithm)?;
        self.step = Step::Algorithm;
        Ok(())
    }

    pub fn content_octet(&mut self) -> io::Result<Asn1OctetWriter<'_, T>> {
        self.expect(
            Step::Algorithm,
            Step::Algorithm,
            "content_octet after write_content_encryption_algorithm, once",
        )?;
        self.step = Step::InContent;
        Asn1OctetWriter::with_tag(&mut *self.writer, &[0xA0])
    }

    pub fn end(&mut self) -> io::Result<()> {
        self.expect(
            Step::Algorithm,
            Step::InContent,
            "end after write_content_encryption_algorithm, once",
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
