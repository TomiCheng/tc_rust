//! 串流讀取 RFC 5652 §6.1 `EnvelopedData`，方法依下列欄位順序呼叫。
//!
//! ```text
//! EnvelopedData ::= SEQUENCE {                      -- begin
//!     version CMSVersion,                           -- read_version
//!     originatorInfo [0] IMPLICIT OriginatorInfo OPTIONAL,
//!                                                   -- read_originator_info
//!     recipientInfos RecipientInfos,                -- next_recipient_info，逐筆
//!     encryptedContentInfo EncryptedContentInfo,    -- （未實作）
//!     unprotectedAttrs [1] IMPLICIT UnprotectedAttributes OPTIONAL }
//!                                                   -- （未實作）
//!                                                   -- end
//! RecipientInfos ::= SET SIZE (1..MAX) OF RecipientInfo
//! UnprotectedAttributes ::= SET SIZE (1..MAX) OF Attribute
//! ```

use std::io::{self, Read};

use tc_asn1::io::Asn1Reader;
use tc_asn1::{Asn1Any, Asn1Error, Asn1Integer, DecodeContent, DecodingContext, DecodingOptions};

use super::{Asn1PeekRead, Asn1PeekReader};
use crate::content::OriginatorInfo;
use crate::recipient::RecipientInfo;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Start,
    Begun,
    Version,
    OriginatorInfo,
    RecipientInfos,
    RecipientInfosEnded,
    Ended,
}

pub struct EnvelopedDataReader<T: Asn1PeekRead> {
    reader: T,
    step: Step,
}

impl<R: Read> EnvelopedDataReader<Asn1PeekReader<Asn1Reader<R>>> {
    pub fn from_read(inner: R, options: DecodingOptions) -> Self {
        Self::new(Asn1PeekReader::new(Asn1Reader::new(inner, options)))
    }
}

impl<T: Asn1PeekRead> EnvelopedDataReader<T> {
    pub fn new(reader: T) -> Self {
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

    pub fn read_version(&mut self) -> io::Result<Asn1Integer> {
        self.expect(Step::Begun, Step::Begun, "read_version right after begin")?;
        let version = self
            .reader
            .read_value::<Asn1Integer>()?
            .ok_or_else(|| invalid(Asn1Error::MalformedValue))?;
        self.step = Step::Version;
        Ok(version)
    }

    pub fn read_originator_info(&mut self) -> io::Result<Option<OriginatorInfo>> {
        self.expect(
            Step::Version,
            Step::Version,
            "read_originator_info right after read_version",
        )?;
        let present = matches!(self.reader.peek_header()?, Some(tag) if tag.as_bytes() == [0xA0]);
        let originator_info = if present {
            let value: Asn1Any = self
                .reader
                .read_value()?
                .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
            let mut context = DecodingContext::new(self.reader.options().clone());
            let info = OriginatorInfo::decode_content(value.as_ref().value(), &mut context)
                .map_err(invalid)?;
            Some(info)
        } else {
            None
        };
        self.step = Step::OriginatorInfo;
        Ok(originator_info)
    }

    pub fn next_recipient_info(&mut self) -> io::Result<Option<RecipientInfo>> {
        self.expect(
            Step::Version,
            Step::RecipientInfosEnded,
            "next_recipient_info after read_version",
        )?;
        if self.step == Step::RecipientInfosEnded {
            return Ok(None);
        }
        if self.step < Step::RecipientInfos {
            if self.step == Step::Version
                && matches!(self.reader.peek_header()?, Some(tag) if tag.as_bytes() == [0xA0])
            {
                self.reader.read_header()?;
            }
            let tag = self
                .reader
                .read_header()?
                .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
            if tag.as_bytes() != [0x31] {
                return Err(invalid(Asn1Error::UnexpectedTag));
            }
            self.reader.read_len()?;
            self.step = Step::RecipientInfos;
        }
        let recipient_info = self.reader.read_value::<RecipientInfo>()?;
        if recipient_info.is_none() {
            self.step = Step::RecipientInfosEnded;
        }
        Ok(recipient_info)
    }

    pub fn end(&mut self) -> io::Result<()> {
        self.expect(
            Step::Begun,
            Step::RecipientInfosEnded,
            "end after begin, once",
        )?;
        if self.step == Step::RecipientInfos {
            while self.reader.read_header()?.is_some() {}
        }
        while self.reader.read_header()?.is_some() {}
        self.step = Step::Ended;
        Ok(())
    }

    pub fn into_inner(self) -> T {
        self.reader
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
