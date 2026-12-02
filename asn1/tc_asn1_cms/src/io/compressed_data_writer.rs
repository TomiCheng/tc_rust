//! 串流寫出 RFC 3274 `CompressedData`，方法依下列欄位順序呼叫。
//!
//! ```text
//! CompressedData ::= SEQUENCE {                     -- begin
//!     version CMSVersion,                           -- write_version
//!     compressionAlgorithm CompressionAlgorithmIdentifier,
//!                                                   -- write_compression_algorithm
//!     encapContentInfo EncapsulatedContentInfo }    -- encap_content_info
//!                                                   -- end
//! ```

use std::io;

use tc_asn1::Asn1Integer;
use tc_asn1::io::{Asn1Length, Asn1Write};
use tc_asn1_x509::alg::AlgorithmIdentifier;

use super::EncapsulatedContentInfoWriter;
use super::field::{failed, misuse};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Start,
    Begun,
    Version,
    CompressionAlgorithm,
    EncapContentInfo,
    Ended,
    Failed,
}

pub struct CompressedDataWriter<'a, T: Asn1Write> {
    writer: &'a mut T,
    step: Step,
}

impl<'a, T: Asn1Write> CompressedDataWriter<'a, T> {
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
            this.expect(Step::Start, "begin once, first")?;
            this.writer.write_header(&[0x30])?;
            this.writer.write_len(Asn1Length::Indefinite)?;
            this.step = Step::Begun;
            Ok(())
        })
    }

    pub fn write_version(&mut self, version: &Asn1Integer) -> io::Result<()> {
        self.guard(|this| {
            this.expect(Step::Begun, "write_version right after begin")?;
            this.writer.write_value(version)?;
            this.step = Step::Version;
            Ok(())
        })
    }

    pub fn write_compression_algorithm(
        &mut self,
        algorithm: &AlgorithmIdentifier,
    ) -> io::Result<()> {
        self.guard(|this| {
            this.expect(
                Step::Version,
                "write_compression_algorithm right after write_version",
            )?;
            this.writer.write_value(algorithm)?;
            this.step = Step::CompressionAlgorithm;
            Ok(())
        })
    }

    pub fn encap_content_info(&mut self) -> io::Result<EncapsulatedContentInfoWriter<'_, T>> {
        self.guard(|this| {
            this.expect(
                Step::CompressionAlgorithm,
                "encap_content_info right after write_compression_algorithm",
            )?;
            this.step = Step::EncapContentInfo;
            Ok(())
        })?;
        Ok(EncapsulatedContentInfoWriter::new(&mut *self.writer))
    }

    pub fn end(&mut self) -> io::Result<()> {
        self.guard(|this| {
            this.expect(Step::EncapContentInfo, "end after encap_content_info, once")?;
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
