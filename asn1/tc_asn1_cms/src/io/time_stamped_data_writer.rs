//! 串流寫出 RFC 5544 `TimeStampedData`，方法依下列欄位順序呼叫。
//!
//! ```text
//! TimeStampedData ::= SEQUENCE {                    -- begin
//!     version INTEGER { v1(1) },                    -- write_version
//!     dataUri IA5String OPTIONAL,                   -- write_data_uri，或不寫
//!     metaData MetaData OPTIONAL,                   -- write_meta_data，或不寫
//!     content OCTET STRING OPTIONAL,                -- content_octet，或不寫
//!     temporalEvidence Evidence }                   -- write_temporal_evidence
//!                                                   -- end
//! ```

use std::io;

use tc_asn1::io::{Asn1Length, Asn1Write};

use super::Asn1OctetWriter;
use tc_asn1::{Asn1Ia5String, Asn1Integer};

use super::field::{failed, misuse};
use crate::tsd::{Evidence, MetaData};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Start,
    Begun,
    Version,
    DataUri,
    MetaData,
    Content,
    TemporalEvidence,
    Ended,
    Failed,
}

pub struct TimeStampedDataWriter<'a, T: Asn1Write> {
    writer: &'a mut T,
    step: Step,
}

impl<'a, T: Asn1Write> TimeStampedDataWriter<'a, T> {
    pub fn new(writer: &'a mut T) -> Self {
        Self {
            writer,
            step: Step::Start,
        }
    }

    pub(crate) fn is_ended(&self) -> bool {
        self.step == Step::Ended
    }

    pub(crate) fn into_writer(self) -> &'a mut T {
        self.writer
    }

    pub fn begin(&mut self) -> io::Result<()> {
        self.guard(|this| {
            this.expect(Step::Start, Step::Start, "begin once, first")?;
            this.writer.write_header(&[0x30])?;
            this.writer.write_len(Asn1Length::Indefinite)?;
            this.step = Step::Begun;
            Ok(())
        })
    }

    pub fn write_version(&mut self, version: &Asn1Integer) -> io::Result<()> {
        self.guard(|this| {
            this.expect(Step::Begun, Step::Begun, "write_version right after begin")?;
            this.writer.write_value(version)?;
            this.step = Step::Version;
            Ok(())
        })
    }

    pub fn write_data_uri(&mut self, data_uri: &Asn1Ia5String) -> io::Result<()> {
        self.guard(|this| {
            this.expect(
                Step::Version,
                Step::Version,
                "write_data_uri right after write_version",
            )?;
            this.writer.write_value(data_uri)?;
            this.step = Step::DataUri;
            Ok(())
        })
    }

    pub fn write_meta_data(&mut self, meta_data: &MetaData) -> io::Result<()> {
        self.guard(|this| {
            this.expect(
                Step::Version,
                Step::DataUri,
                "write_meta_data after write_version, once",
            )?;
            this.writer.write_value(meta_data)?;
            this.step = Step::MetaData;
            Ok(())
        })
    }

    pub fn content_octet(&mut self) -> io::Result<Asn1OctetWriter<'_, T>> {
        self.guard(|this| {
            this.expect(
                Step::Version,
                Step::MetaData,
                "content_octet after write_version, once",
            )?;
            this.step = Step::Content;
            Ok(())
        })?;
        match Asn1OctetWriter::with_writer(&mut *self.writer) {
            Ok(octets) => Ok(octets),
            Err(error) => {
                self.step = Step::Failed;
                Err(error)
            }
        }
    }

    pub fn write_temporal_evidence(&mut self, evidence: &Evidence) -> io::Result<()> {
        self.guard(|this| {
            this.expect(
                Step::Version,
                Step::Content,
                "write_temporal_evidence after write_version, once",
            )?;
            this.writer.write_value(evidence)?;
            this.step = Step::TemporalEvidence;
            Ok(())
        })
    }

    pub fn end(&mut self) -> io::Result<()> {
        self.guard(|this| {
            this.expect(
                Step::TemporalEvidence,
                Step::TemporalEvidence,
                "end after write_temporal_evidence, once",
            )?;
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

    fn expect(&self, from: Step, to: Step, message: &'static str) -> io::Result<()> {
        if self.step < from || self.step > to {
            return Err(misuse(message));
        }
        Ok(())
    }
}
