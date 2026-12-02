//! 串流讀取 RFC 5652 §3 `ContentInfo`，方法依下列欄位順序呼叫。
//!
//! ```text
//! ContentInfo ::= SEQUENCE {                        -- begin
//!     contentType ContentType,                      -- content_type
//!     content [0] EXPLICIT ANY DEFINED BY contentType OPTIONAL }
//!                                                   -- has_content，再 content_enveloped_data／content_octet／content
//!                                                   -- end
//! ```

use std::io::{self, Read};

use tc_asn1::io::{Asn1OctetReader, Asn1Reader};
use tc_asn1::{Asn1Oid, DecodingOptions};

use super::reader_context::ContextRef;
use super::scope::Scope;
use super::{EnvelopedDataReader, ReaderContext};
use crate::io::{Asn1PeekRead, Asn1PeekReader};

#[derive(Clone, Copy)]
enum Step {
    Begun,
    ContentType,
    NoContent,
    HasContent,
    InContent,
}

pub struct ContentInfoReader<'a, R: Asn1PeekRead> {
    scope: Scope<'a, R>,
}

impl<R: Read> ContentInfoReader<'static, Asn1PeekReader<Asn1Reader<R>>> {
    pub fn from_read(inner: R, options: DecodingOptions) -> Self {
        Self::new(Asn1PeekReader::new(Asn1Reader::new(inner, options)))
    }
}

impl<R: Asn1PeekRead> ContentInfoReader<'static, R> {
    // root：自己擁有 context
    pub fn new(reader: R) -> Self {
        Self {
            scope: Scope::new(ContextRef::Owned(ReaderContext::new(reader))),
        }
    }
}

impl<'a, R: Asn1PeekRead> ContentInfoReader<'a, R> {
    // sub：借用 context
    pub fn with_context(ctx: &'a mut ReaderContext<R>) -> Self {
        Self {
            scope: Scope::new(ContextRef::Borrowed(ctx)),
        }
    }

    // 只有 root 拿得回游標
    pub fn into_inner(self) -> Option<R> {
        self.scope.into_inner()
    }

    pub fn begin(&mut self) -> io::Result<()> {
        self.scope.begin(Step::Begun as u8)
    }

    pub fn content_type(&mut self) -> io::Result<Asn1Oid> {
        self.at(Step::Begun, Step::Begun, "content_type right after begin")?;
        let content_type = self.scope.read_required()?;
        self.scope.set(Step::ContentType as u8);
        Ok(content_type)
    }

    pub fn has_content(&mut self) -> io::Result<bool> {
        let mut step = self.at(
            Step::ContentType,
            Step::HasContent,
            "has_content after content_type",
        )?;
        if step == Step::ContentType as u8 {
            step = if self.scope.peek_is(&[0xA0])? {
                Step::HasContent as u8
            } else {
                Step::NoContent as u8
            };
            self.scope.set(step);
        }
        Ok(step == Step::HasContent as u8)
    }

    pub fn content_enveloped_data(&mut self) -> io::Result<EnvelopedDataReader<'_, R>> {
        self.open_content("content_enveloped_data after has_content gives true")?;
        Ok(EnvelopedDataReader::with_context(self.scope.context()))
    }

    pub fn content(&mut self) -> io::Result<&mut R> {
        self.open_content("content after has_content gives true")?;
        Ok(self.scope.reader())
    }

    pub fn content_octet(&mut self) -> io::Result<Asn1OctetReader<'_, R>> {
        self.open_content("content_octet after has_content gives true")?;
        self.scope.octet_reader(&[0x24])
    }

    pub fn end(&mut self) -> io::Result<()> {
        let step = self.at(Step::Begun, Step::InContent, "end after begin, once")?;
        self.scope.end(usize::from(step == Step::InContent as u8))
    }

    fn open_content(&mut self, message: &'static str) -> io::Result<()> {
        self.at(Step::HasContent, Step::HasContent, message)?;
        self.scope.enter(0xA0)?;
        self.scope.set(Step::InContent as u8);
        Ok(())
    }

    fn at(&mut self, from: Step, to: Step, message: &'static str) -> io::Result<u8> {
        self.scope.at(from as u8, to as u8, message)
    }
}
