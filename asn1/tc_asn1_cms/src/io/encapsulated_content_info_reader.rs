//! 串流讀取 RFC 5652 §5.2 `EncapsulatedContentInfo`，方法依下列欄位順序呼叫。
//!
//! ```text
//! EncapsulatedContentInfo ::= SEQUENCE {            -- begin
//!     eContentType ContentType,                     -- content_type
//!     eContent [0] EXPLICIT OCTET STRING OPTIONAL } -- has_content，再 content_octet／content
//!                                                   -- end
//! ```
//!
//! PKCS #7 的 eContent 可以不是 OCTET STRING（例如 Authenticode），這時用 `content`。

use std::io;

use tc_asn1::io::Asn1OctetReader;
use tc_asn1::{Asn1Error, Asn1Oid};

use super::Asn1PeekRead;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Start,
    Begun,
    ContentType,
    NoContent,
    HasContent,
    InContent,
    Ended,
}

pub struct EncapsulatedContentInfoReader<'a, T: Asn1PeekRead> {
    reader: &'a mut T,
    step: Step,
}

impl<'a, T: Asn1PeekRead> EncapsulatedContentInfoReader<'a, T> {
    pub fn new(reader: &'a mut T) -> Self {
        Self {
            reader,
            step: Step::Start,
        }
    }

    pub fn begin(&mut self) -> io::Result<()> {
        self.expect(Step::Start, Step::Start, "begin once, first")?;
        let tag = self
            .reader
            .read_header()?
            .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
        if tag.as_bytes() != [0x30] {
            return Err(invalid(Asn1Error::UnexpectedTag));
        }
        self.reader.read_len()?;
        self.step = Step::Begun;
        Ok(())
    }

    pub fn content_type(&mut self) -> io::Result<Asn1Oid> {
        self.expect(Step::Begun, Step::Begun, "content_type right after begin")?;
        let content_type = self
            .reader
            .read_value::<Asn1Oid>()?
            .ok_or_else(|| invalid(Asn1Error::MalformedValue))?;
        self.step = Step::ContentType;
        Ok(content_type)
    }

    pub fn has_content(&mut self) -> io::Result<bool> {
        self.expect(
            Step::ContentType,
            Step::HasContent,
            "has_content after content_type",
        )?;
        if self.step == Step::ContentType {
            let present =
                matches!(self.reader.peek_header()?, Some(tag) if tag.as_bytes() == [0xA0]);
            self.step = if present {
                Step::HasContent
            } else {
                Step::NoContent
            };
        }
        Ok(self.step == Step::HasContent)
    }

    pub fn content(&mut self) -> io::Result<&mut T> {
        self.expect(
            Step::HasContent,
            Step::HasContent,
            "content after has_content gives true",
        )?;
        self.reader.read_header()?;
        self.reader.read_len()?;
        self.step = Step::InContent;
        Ok(&mut *self.reader)
    }

    pub fn content_octet(&mut self) -> io::Result<Asn1OctetReader<'_, T>> {
        self.expect(
            Step::HasContent,
            Step::HasContent,
            "content_octet after has_content gives true",
        )?;
        self.reader.read_header()?;
        self.reader.read_len()?;
        self.step = Step::InContent;
        Asn1OctetReader::new(&mut *self.reader, &[0x24])
    }

    pub fn end(&mut self) -> io::Result<()> {
        self.expect(Step::Begun, Step::InContent, "end after begin, once")?;
        if self.step == Step::InContent {
            while self.reader.read_header()?.is_some() {}
        }
        while self.reader.read_header()?.is_some() {}
        self.step = Step::Ended;
        Ok(())
    }

    fn expect(&self, from: Step, to: Step, message: &'static str) -> io::Result<()> {
        if self.step < from || self.step > to {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, message));
        }
        Ok(())
    }
}

fn invalid(error: Asn1Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}
