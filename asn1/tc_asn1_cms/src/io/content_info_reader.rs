//! 串流讀取 RFC 5652 §3 `ContentInfo`，方法依下列欄位順序呼叫，每個都要呼叫。
//!
//! ```text
//! ContentInfo ::= SEQUENCE {                        -- begin
//!     contentType ContentType,                      -- content_type
//!     content [0] EXPLICIT ANY DEFINED BY contentType OPTIONAL }
//!                                                   -- has_content，再 content_xxx／content_octet／content
//!                                                   -- end
//! ```

use std::io;

use tc_asn1::io::Asn1OctetReader;
use tc_asn1::{Asn1Error, Asn1Oid};

use super::field::failed;
use super::{
    Asn1PeekRead, AuthEnvelopedDataReader, AuthenticatedDataReader, CompressedDataReader,
    DigestedDataReader, EncryptedDataReader, EnvelopedDataReader, SignedDataReader,
    TimeStampedDataReader,
};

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

/// ```
/// use std::io::Read;
///
/// use tc_asn1::DecodingOptions;
/// use tc_asn1::io::Asn1Reader;
/// use tc_asn1_cms::content::ContentType;
/// use tc_asn1_cms::io::{Asn1PeekReader, ContentInfoReader};
///
/// // ContentInfo { id-data, [0] OCTET STRING "hello" }
/// let input: &[u8] = &[
///     0x30, 0x14, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01,
///     0xA0, 0x07, 0x04, 0x05, b'h', b'e', b'l', b'l', b'o',
/// ];
/// let mut cursor = Asn1PeekReader::new(Asn1Reader::new(input, DecodingOptions::default()));
///
/// let mut info = ContentInfoReader::new(&mut cursor);
/// info.begin()?;
/// let content_type = info.content_type()?;
/// if info.has_content()? {
///     if content_type == ContentType::DATA.oid() {
///         let mut data = Vec::new();
///         info.content_octet()?.read_to_end(&mut data)?;
///         println!("{}", String::from_utf8_lossy(&data));
///     } else {
///         info.content()?; // 不認識的內容不讀，交給 end 跳過
///     }
/// }
/// info.end()?;
/// # Ok::<(), std::io::Error>(())
/// ```
pub struct ContentInfoReader<'a, T: Asn1PeekRead> {
    reader: &'a mut T,
    step: Step,
}

impl<'a, T: Asn1PeekRead> ContentInfoReader<'a, T> {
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

    pub fn content_signed_data(&mut self) -> io::Result<SignedDataReader<'_, T>> {
        self.guard(|this| this.open_content("content_signed_data after has_content gives true"))?;
        Ok(SignedDataReader::new(&mut *self.reader))
    }

    pub fn content_enveloped_data(&mut self) -> io::Result<EnvelopedDataReader<'_, T>> {
        self.guard(|this| {
            this.open_content("content_enveloped_data after has_content gives true")
        })?;
        Ok(EnvelopedDataReader::new(&mut *self.reader))
    }

    pub fn content_digested_data(&mut self) -> io::Result<DigestedDataReader<'_, T>> {
        self.guard(|this| this.open_content("content_digested_data after has_content gives true"))?;
        Ok(DigestedDataReader::new(&mut *self.reader))
    }

    pub fn content_encrypted_data(&mut self) -> io::Result<EncryptedDataReader<'_, T>> {
        self.guard(|this| {
            this.open_content("content_encrypted_data after has_content gives true")
        })?;
        Ok(EncryptedDataReader::new(&mut *self.reader))
    }

    pub fn content_authenticated_data(&mut self) -> io::Result<AuthenticatedDataReader<'_, T>> {
        self.guard(|this| {
            this.open_content("content_authenticated_data after has_content gives true")
        })?;
        Ok(AuthenticatedDataReader::new(&mut *self.reader))
    }

    pub fn content_compressed_data(&mut self) -> io::Result<CompressedDataReader<'_, T>> {
        self.guard(|this| {
            this.open_content("content_compressed_data after has_content gives true")
        })?;
        Ok(CompressedDataReader::new(&mut *self.reader))
    }

    pub fn content_auth_enveloped_data(&mut self) -> io::Result<AuthEnvelopedDataReader<'_, T>> {
        self.guard(|this| {
            this.open_content("content_auth_enveloped_data after has_content gives true")
        })?;
        Ok(AuthEnvelopedDataReader::new(&mut *self.reader))
    }

    pub fn content_timestamped_data(&mut self) -> io::Result<TimeStampedDataReader<'_, T>> {
        self.guard(|this| {
            this.open_content("content_timestamped_data after has_content gives true")
        })?;
        Ok(TimeStampedDataReader::new(&mut *self.reader))
    }

    pub fn content(&mut self) -> io::Result<&mut T> {
        self.guard(|this| this.open_content("content after has_content gives true"))?;
        Ok(&mut *self.reader)
    }

    pub fn content_octet(&mut self) -> io::Result<Asn1OctetReader<'_, T>> {
        self.guard(|this| this.open_content("content_octet after has_content gives true"))?;
        match Asn1OctetReader::new(&mut *self.reader, &[0x24]) {
            Ok(octets) => Ok(octets),
            Err(error) => {
                self.step = Step::Failed;
                Err(error)
            }
        }
    }

    fn open_content(&mut self, message: &'static str) -> io::Result<()> {
        self.expect(Step::HasContent, Step::HasContent, message)?;
        self.reader.read_header()?;
        self.reader.read_len()?;
        self.step = Step::InContent;
        Ok(())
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
