//! 串流讀取 RFC 5652 §6.1 `EncryptedContentInfo`，方法依下列欄位順序呼叫。
//!
//! ```text
//! EncryptedContentInfo ::= SEQUENCE {               -- begin
//!     contentType ContentType,                      -- content_type
//!     contentEncryptionAlgorithm ContentEncryptionAlgorithmIdentifier,
//!                                                   -- read_content_encryption_algorithm
//!     encryptedContent [0] IMPLICIT EncryptedContent OPTIONAL }
//!                                                   -- has_content，再 content_octet
//!                                                   -- end
//! EncryptedContent ::= OCTET STRING
//! ```

use std::io;

use tc_asn1::Asn1Oid;
use tc_asn1::io::Asn1OctetReader;
use tc_asn1_x509::alg::AlgorithmIdentifier;

use super::Asn1PeekRead;
use super::field::{drain, enter, misuse, peek_is, read_required};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Start,
    Begun,
    ContentType,
    Algorithm,
    NoContent,
    HasContent,
    InContent,
    Ended,
}

pub struct EncryptedContentInfoReader<'a, T: Asn1PeekRead> {
    reader: &'a mut T,
    step: Step,
}

impl<'a, T: Asn1PeekRead> EncryptedContentInfoReader<'a, T> {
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

    pub fn content_type(&mut self) -> io::Result<Asn1Oid> {
        self.expect(Step::Begun, Step::Begun, "content_type right after begin")?;
        let content_type = read_required(self.reader)?;
        self.step = Step::ContentType;
        Ok(content_type)
    }

    pub fn read_content_encryption_algorithm(&mut self) -> io::Result<AlgorithmIdentifier> {
        self.expect(
            Step::ContentType,
            Step::ContentType,
            "read_content_encryption_algorithm right after content_type",
        )?;
        let algorithm = read_required(self.reader)?;
        self.step = Step::Algorithm;
        Ok(algorithm)
    }

    pub fn has_content(&mut self) -> io::Result<bool> {
        self.expect(
            Step::Algorithm,
            Step::HasContent,
            "has_content after read_content_encryption_algorithm",
        )?;
        if self.step == Step::Algorithm {
            self.step = if peek_is(self.reader, &[0x80, 0xA0])? {
                Step::HasContent
            } else {
                Step::NoContent
            };
        }
        Ok(self.step == Step::HasContent)
    }

    pub fn content_octet(&mut self) -> io::Result<Asn1OctetReader<'_, T>> {
        self.expect(
            Step::HasContent,
            Step::HasContent,
            "content_octet after has_content gives true",
        )?;
        self.step = Step::InContent;
        Asn1OctetReader::new(&mut *self.reader, &[0xA0])
    }

    pub fn end(&mut self) -> io::Result<()> {
        self.expect(Step::Begun, Step::InContent, "end after begin, once")?;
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
