//! 串流寫出 RFC 5652 §6.1 `EnvelopedData`，方法依下列欄位順序呼叫。
//!
//! ```text
//! EnvelopedData ::= SEQUENCE {                      -- begin
//!     version CMSVersion,                           -- write_version
//!     originatorInfo [0] IMPLICIT OriginatorInfo OPTIONAL,
//!                                                   -- （未實作）
//!     recipientInfos RecipientInfos,                -- （未實作）
//!     encryptedContentInfo EncryptedContentInfo,    -- （未實作）
//!     unprotectedAttrs [1] IMPLICIT UnprotectedAttributes OPTIONAL }
//!                                                   -- （未實作）
//!                                                   -- end
//! RecipientInfos ::= SET SIZE (1..MAX) OF RecipientInfo
//! UnprotectedAttributes ::= SET SIZE (1..MAX) OF Attribute
//! ```

use std::io::{self, Write};

use tc_asn1::io::{Asn1Length, Asn1Write, Asn1Writer};
use tc_asn1::{Asn1Integer, EncodingOptions};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Start,
    Begun,
    Version,
    Ended,
}

pub struct EnvelopedDataWriter<T: Asn1Write> {
    writer: T,
    step: Step,
}

impl<W: Write> EnvelopedDataWriter<Asn1Writer<W>> {
    pub fn from_write(inner: W, options: EncodingOptions) -> Self {
        Self::new(Asn1Writer::new(inner, options))
    }
}

impl<T: Asn1Write> EnvelopedDataWriter<T> {
    pub fn new(writer: T) -> Self {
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

    pub fn write_version(&mut self, version: &Asn1Integer) -> io::Result<()> {
        self.expect(Step::Begun, Step::Begun, "write_version right after begin")?;
        self.writer.write_value(version)?;
        self.step = Step::Version;
        Ok(())
    }

    pub fn end(&mut self) -> io::Result<()> {
        self.expect(
            Step::Version,
            Step::Version,
            "end after every required field",
        )?;
        self.writer.write_foot()?;
        self.step = Step::Ended;
        Ok(())
    }

    pub fn into_inner(self) -> T {
        self.writer
    }

    fn expect(&self, from: Step, to: Step, message: &'static str) -> io::Result<()> {
        if self.step < from || self.step > to {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, message));
        }
        Ok(())
    }
}
