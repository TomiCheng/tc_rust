//! 串流寫出 RFC 5652 §3 `ContentInfo`，方法依下列欄位順序呼叫。
//!
//! ```text
//! ContentInfo ::= SEQUENCE {                        -- begin
//!     contentType ContentType,                      -- write_content_type
//!     content [0] EXPLICIT ANY DEFINED BY contentType OPTIONAL }
//!                                                   -- content_xxx／content_octet／content，或不寫
//!                                                   -- end
//! ```

use std::io;

use tc_asn1::Asn1Oid;
use tc_asn1::io::{Asn1Length, Asn1OctetWriter, Asn1Write};

use super::field::failed;
use super::{
    AuthEnvelopedDataWriter, AuthenticatedDataWriter, CompressedDataWriter, DigestedDataWriter,
    EncryptedDataWriter, EnvelopedDataWriter, SignedDataWriter, TimeStampedDataWriter,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Start,
    Begun,
    ContentType,
    InContent,
    Ended,
    Failed,
}

/// ```
/// use std::io::Write;
///
/// use tc_asn1::EncodingOptions;
/// use tc_asn1::io::Asn1Writer;
/// use tc_asn1_cms::content::ContentType;
/// use tc_asn1_cms::io::ContentInfoWriter;
///
/// let mut cursor = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
///
/// let mut info = ContentInfoWriter::new(&mut cursor);
/// info.begin()?;
/// info.write_content_type(&ContentType::DATA.oid())?;
/// let mut data = info.content_octet()?;
/// data.write_all(b"hello")?;
/// data.finish()?;
/// info.end()?;
///
/// let encoding: Vec<u8> = cursor.finish()?;
/// # Ok::<(), std::io::Error>(())
/// ```
pub struct ContentInfoWriter<'a, T: Asn1Write> {
    writer: &'a mut T,
    step: Step,
}

impl<'a, T: Asn1Write> ContentInfoWriter<'a, T> {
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

    pub fn content_signed_data(&mut self) -> io::Result<SignedDataWriter<'_, T>> {
        self.guard(|this| this.open_content("content_signed_data after write_content_type, once"))?;
        Ok(SignedDataWriter::new(&mut *self.writer))
    }

    pub fn content_enveloped_data(&mut self) -> io::Result<EnvelopedDataWriter<'_, T>> {
        self.guard(|this| {
            this.open_content("content_enveloped_data after write_content_type, once")
        })?;
        Ok(EnvelopedDataWriter::new(&mut *self.writer))
    }

    pub fn content_digested_data(&mut self) -> io::Result<DigestedDataWriter<'_, T>> {
        self.guard(|this| {
            this.open_content("content_digested_data after write_content_type, once")
        })?;
        Ok(DigestedDataWriter::new(&mut *self.writer))
    }

    pub fn content_encrypted_data(&mut self) -> io::Result<EncryptedDataWriter<'_, T>> {
        self.guard(|this| {
            this.open_content("content_encrypted_data after write_content_type, once")
        })?;
        Ok(EncryptedDataWriter::new(&mut *self.writer))
    }

    pub fn content_authenticated_data(&mut self) -> io::Result<AuthenticatedDataWriter<'_, T>> {
        self.guard(|this| {
            this.open_content("content_authenticated_data after write_content_type, once")
        })?;
        Ok(AuthenticatedDataWriter::new(&mut *self.writer))
    }

    pub fn content_compressed_data(&mut self) -> io::Result<CompressedDataWriter<'_, T>> {
        self.guard(|this| {
            this.open_content("content_compressed_data after write_content_type, once")
        })?;
        Ok(CompressedDataWriter::new(&mut *self.writer))
    }

    pub fn content_auth_enveloped_data(&mut self) -> io::Result<AuthEnvelopedDataWriter<'_, T>> {
        self.guard(|this| {
            this.open_content("content_auth_enveloped_data after write_content_type, once")
        })?;
        Ok(AuthEnvelopedDataWriter::new(&mut *self.writer))
    }

    pub fn content_timestamped_data(&mut self) -> io::Result<TimeStampedDataWriter<'_, T>> {
        self.guard(|this| {
            this.open_content("content_timestamped_data after write_content_type, once")
        })?;
        Ok(TimeStampedDataWriter::new(&mut *self.writer))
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

    fn open_content(&mut self, message: &'static str) -> io::Result<()> {
        self.expect(Step::ContentType, message)?;
        self.writer.write_header(&[0xA0])?;
        self.writer.write_len(Asn1Length::Indefinite)?;
        self.step = Step::InContent;
        Ok(())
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
