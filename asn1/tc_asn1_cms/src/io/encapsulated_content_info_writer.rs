//! 串流寫出 RFC 5652 §5.2 `EncapsulatedContentInfo`，方法依下列欄位順序呼叫。
//!
//! ```text
//! EncapsulatedContentInfo ::= SEQUENCE {            -- begin
//!     eContentType ContentType,                     -- write_content_type
//!     eContent [0] EXPLICIT OCTET STRING OPTIONAL } -- content_octet／content，或不寫
//!                                                   -- end
//! ```
//!
//! PKCS #7 的 eContent 可以不是 OCTET STRING（例如 Authenticode），這時用 `content`。

use std::io;

use tc_asn1::Asn1Oid;
use tc_asn1::io::{Asn1Length, Asn1OctetWriter, Asn1Write};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Start,
    Begun,
    ContentType,
    InContent,
    Ended,
}

pub struct EncapsulatedContentInfoWriter<'a, T: Asn1Write> {
    writer: &'a mut T,
    step: Step,
}

impl<'a, T: Asn1Write> EncapsulatedContentInfoWriter<'a, T> {
    pub fn new(writer: &'a mut T) -> Self {
        Self {
            writer,
            step: Step::Start,
        }
    }

    pub fn begin(&mut self) -> io::Result<()> {
        self.expect(Step::Start, "begin once, first")?;
        self.writer.write_header(&[0x30])?;
        self.writer.write_len(Asn1Length::Indefinite)?;
        self.step = Step::Begun;
        Ok(())
    }

    pub fn write_content_type(&mut self, content_type: &Asn1Oid) -> io::Result<()> {
        self.expect(Step::Begun, "write_content_type right after begin")?;
        self.writer.write_value(content_type)?;
        self.step = Step::ContentType;
        Ok(())
    }

    pub fn content(&mut self) -> io::Result<&mut T> {
        self.open_content("content after write_content_type, once")?;
        Ok(&mut *self.writer)
    }

    pub fn content_octet(&mut self) -> io::Result<Asn1OctetWriter<'_, T>> {
        self.open_content("content_octet after write_content_type, once")?;
        Asn1OctetWriter::with_writer(&mut *self.writer)
    }

    fn open_content(&mut self, message: &'static str) -> io::Result<()> {
        self.expect(Step::ContentType, message)?;
        self.writer.write_header(&[0xA0])?;
        self.writer.write_len(Asn1Length::Indefinite)?;
        self.step = Step::InContent;
        Ok(())
    }

    pub fn end(&mut self) -> io::Result<()> {
        if self.step != Step::ContentType && self.step != Step::InContent {
            return Err(misuse("end after write_content_type, once"));
        }
        if self.step == Step::InContent {
            self.writer.write_foot()?;
        }
        self.writer.write_foot()?;
        self.step = Step::Ended;
        Ok(())
    }

    fn expect(&self, step: Step, message: &'static str) -> io::Result<()> {
        if self.step != step {
            return Err(misuse(message));
        }
        Ok(())
    }
}

fn misuse(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
