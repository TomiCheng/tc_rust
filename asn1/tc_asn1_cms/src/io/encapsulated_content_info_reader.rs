//! 串流讀取 RFC 5652 §5.2 `EncapsulatedContentInfo`，方法依下列欄位順序呼叫，每個都要呼叫。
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
use super::field::failed;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Start,
    Begun,
    ContentType,
    NoContent,
    HasContent,
    InContent,
    Ended,
    Failed,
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
        self.guard(|this| {
            this.expect(Step::Start, Step::Start, "begin once, first")?;
            let tag = this
                .reader
                .read_header()?
                .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
            if tag.as_bytes() != [0x30] {
                return Err(invalid(Asn1Error::UnexpectedTag));
            }
            this.reader.read_len()?;
            this.step = Step::Begun;
            Ok(())
        })
    }

    pub fn content_type(&mut self) -> io::Result<Asn1Oid> {
        self.guard(|this| {
            this.expect(Step::Begun, Step::Begun, "content_type right after begin")?;
            let content_type = this
                .reader
                .read_value::<Asn1Oid>()?
                .ok_or_else(|| invalid(Asn1Error::MalformedValue))?;
            this.step = Step::ContentType;
            Ok(content_type)
        })
    }

    pub fn has_content(&mut self) -> io::Result<bool> {
        self.guard(|this| {
            this.expect(
                Step::ContentType,
                Step::HasContent,
                "has_content after content_type",
            )?;
            if this.step == Step::ContentType {
                let present =
                    matches!(this.reader.peek_header()?, Some(tag) if tag.as_bytes() == [0xA0]);
                this.step = if present {
                    Step::HasContent
                } else {
                    Step::NoContent
                };
            }
            Ok(this.step == Step::HasContent)
        })
    }

    pub fn content(&mut self) -> io::Result<&mut T> {
        self.guard(|this| {
            this.expect(
                Step::HasContent,
                Step::HasContent,
                "content after has_content gives true",
            )?;
            this.reader.read_header()?;
            this.reader.read_len()?;
            this.step = Step::InContent;
            Ok(())
        })?;
        Ok(&mut *self.reader)
    }

    pub fn content_octet(&mut self) -> io::Result<Asn1OctetReader<'_, T>> {
        self.guard(|this| {
            this.expect(
                Step::HasContent,
                Step::HasContent,
                "content_octet after has_content gives true",
            )?;
            this.reader.read_header()?;
            this.reader.read_len()?;
            this.step = Step::InContent;
            Ok(())
        })?;
        match Asn1OctetReader::new(&mut *self.reader, &[0x24]) {
            Ok(octets) => Ok(octets),
            Err(error) => {
                self.step = Step::Failed;
                Err(error)
            }
        }
    }

    pub fn end(&mut self) -> io::Result<()> {
        self.guard(|this| {
            if this.step != Step::NoContent && this.step != Step::InContent {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "end after has_content, and content_xxx when it gives true",
                ));
            }
            if this.step == Step::InContent {
                while this.reader.read_header()?.is_some() {}
            }
            while this.reader.read_header()?.is_some() {}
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
            return Err(io::Error::new(io::ErrorKind::InvalidInput, message));
        }
        Ok(())
    }
}

fn invalid(error: Asn1Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}
