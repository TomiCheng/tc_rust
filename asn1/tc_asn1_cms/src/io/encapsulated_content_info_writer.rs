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
use tc_asn1::io::{Asn1Length, Asn1Write};

use super::Asn1OctetWriter;

use super::field::failed;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Start,
    Begun,
    ContentType,
    InContent,
    Ended,
    Failed,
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
        self.guard(|this| {
            this.expect(Step::Start, "begin once, first")?;
            this.writer.write_header(&[0x30])?;
            this.writer.write_len(Asn1Length::Indefinite)?;
            this.step = Step::Begun;
            Ok(())
        })
    }

    pub fn write_content_type(&mut self, content_type: &Asn1Oid) -> io::Result<()> {
        self.guard(|this| {
            this.expect(Step::Begun, "write_content_type right after begin")?;
            this.writer.write_value(content_type)?;
            this.step = Step::ContentType;
            Ok(())
        })
    }

    pub fn content(&mut self) -> io::Result<&mut T> {
        self.guard(|this| this.open_content("content after write_content_type, once"))?;
        Ok(&mut *self.writer)
    }

    pub fn content_octet(&mut self) -> io::Result<Asn1OctetWriter<'_, T>> {
        self.guard(|this| this.open_content("content_octet after write_content_type, once"))?;
        match Asn1OctetWriter::with_writer(&mut *self.writer) {
            Ok(octets) => Ok(octets),
            Err(error) => {
                self.step = Step::Failed;
                Err(error)
            }
        }
    }

    fn open_content(&mut self, message: &'static str) -> io::Result<()> {
        self.expect(Step::ContentType, message)?;
        self.writer.write_header(&[0xA0])?;
        self.writer.write_len(Asn1Length::Indefinite)?;
        self.step = Step::InContent;
        Ok(())
    }

    pub fn end(&mut self) -> io::Result<()> {
        self.guard(|this| {
            if this.step != Step::ContentType && this.step != Step::InContent {
                return Err(misuse("end after write_content_type, once"));
            }
            if this.step == Step::InContent {
                this.writer.write_foot()?;
            }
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
