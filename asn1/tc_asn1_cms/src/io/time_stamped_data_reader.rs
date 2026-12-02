//! 串流讀取 RFC 5544 `TimeStampedData`，方法依下列欄位順序呼叫。
//!
//! ```text
//! TimeStampedData ::= SEQUENCE {                    -- begin
//!     version INTEGER { v1(1) },                    -- read_version
//!     dataUri IA5String OPTIONAL,                   -- read_data_uri
//!     metaData MetaData OPTIONAL,                   -- read_meta_data
//!     content OCTET STRING OPTIONAL,                -- has_content，再 content_octet
//!     temporalEvidence Evidence }                   -- read_temporal_evidence
//!                                                   -- end
//! ```
//!
//! 不需要的欄位可以不呼叫，下一個方法會跳過。

use std::io;

use tc_asn1::io::Asn1OctetReader;
use tc_asn1::{Asn1Ia5String, Asn1Integer};

use super::Asn1PeekRead;
use super::field::{drain, enter, misuse, peek_is, read_opt, read_required, read_tag, skip_if};
use crate::tsd::{Evidence, MetaData};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Start,
    Begun,
    Version,
    DataUri,
    MetaData,
    NoContent,
    HasContent,
    InContent,
    TemporalEvidence,
    Ended,
}

pub struct TimeStampedDataReader<'a, T: Asn1PeekRead> {
    reader: &'a mut T,
    step: Step,
}

impl<'a, T: Asn1PeekRead> TimeStampedDataReader<'a, T> {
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

    pub fn read_version(&mut self) -> io::Result<Asn1Integer> {
        self.expect(Step::Begun, Step::Begun, "read_version right after begin")?;
        let version = read_required(self.reader)?;
        self.step = Step::Version;
        Ok(version)
    }

    pub fn read_data_uri(&mut self) -> io::Result<Option<Asn1Ia5String>> {
        self.expect(
            Step::Version,
            Step::Version,
            "read_data_uri right after read_version",
        )?;
        let data_uri = read_opt(self.reader, &[0x16])?;
        self.step = Step::DataUri;
        Ok(data_uri)
    }

    pub fn read_meta_data(&mut self) -> io::Result<Option<MetaData>> {
        self.expect(
            Step::Version,
            Step::DataUri,
            "read_meta_data after read_version, once",
        )?;
        self.skip_to(Step::DataUri)?;
        let meta_data = read_opt(self.reader, &[0x30])?;
        self.step = Step::MetaData;
        Ok(meta_data)
    }

    pub fn has_content(&mut self) -> io::Result<bool> {
        self.expect(
            Step::Version,
            Step::HasContent,
            "has_content after read_version",
        )?;
        self.skip_to(Step::NoContent)?;
        Ok(self.step == Step::HasContent)
    }

    pub fn content_octet(&mut self) -> io::Result<Asn1OctetReader<'_, T>> {
        self.expect(
            Step::HasContent,
            Step::HasContent,
            "content_octet after has_content gives true",
        )?;
        self.step = Step::InContent;
        Asn1OctetReader::new(&mut *self.reader, &[0x24])
    }

    pub fn read_temporal_evidence(&mut self) -> io::Result<Evidence> {
        self.expect(
            Step::Version,
            Step::InContent,
            "read_temporal_evidence after read_version, once",
        )?;
        self.skip_to(Step::NoContent)?;
        if self.step == Step::HasContent {
            read_tag(self.reader, &[0x04, 0x24])?;
        }
        let evidence = read_required(self.reader)?;
        self.step = Step::TemporalEvidence;
        Ok(evidence)
    }

    pub fn end(&mut self) -> io::Result<()> {
        self.expect(Step::Begun, Step::TemporalEvidence, "end after begin, once")?;
        drain(self.reader)?;
        self.step = Step::Ended;
        Ok(())
    }

    // 跳過 step 之前還沒讀的欄位；到 NoContent 時依有沒有 content 停在 NoContent 或 HasContent
    fn skip_to(&mut self, step: Step) -> io::Result<()> {
        while self.step < step {
            match self.step {
                Step::Version => {
                    skip_if(self.reader, &[0x16])?;
                    self.step = Step::DataUri;
                }
                Step::DataUri => {
                    skip_if(self.reader, &[0x30])?;
                    self.step = Step::MetaData;
                }
                Step::MetaData => {
                    self.step = if peek_is(self.reader, &[0x04, 0x24])? {
                        Step::HasContent
                    } else {
                        Step::NoContent
                    };
                }
                _ => return Err(misuse("read_version first")),
            }
        }
        Ok(())
    }

    fn expect(&self, from: Step, to: Step, message: &'static str) -> io::Result<()> {
        if self.step < from || self.step > to {
            return Err(misuse(message));
        }
        Ok(())
    }
}
