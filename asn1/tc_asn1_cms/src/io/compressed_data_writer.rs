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
use super::field::misuse;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Start,
    Begun,
    Version,
    CompressionAlgorithm,
    EncapContentInfo,
    Ended,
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

    pub fn begin(&mut self) -> io::Result<()> {
        self.expect(Step::Start, "begin once, first")?;
        self.writer.write_header(&[0x30])?;
        self.writer.write_len(Asn1Length::Indefinite)?;
        self.step = Step::Begun;
        Ok(())
    }

    pub fn write_version(&mut self, version: &Asn1Integer) -> io::Result<()> {
        self.expect(Step::Begun, "write_version right after begin")?;
        self.writer.write_value(version)?;
        self.step = Step::Version;
        Ok(())
    }

    pub fn write_compression_algorithm(
        &mut self,
        algorithm: &AlgorithmIdentifier,
    ) -> io::Result<()> {
        self.expect(
            Step::Version,
            "write_compression_algorithm right after write_version",
        )?;
        self.writer.write_value(algorithm)?;
        self.step = Step::CompressionAlgorithm;
        Ok(())
    }

    pub fn encap_content_info(&mut self) -> io::Result<EncapsulatedContentInfoWriter<'_, T>> {
        self.expect(
            Step::CompressionAlgorithm,
            "encap_content_info right after write_compression_algorithm",
        )?;
        self.step = Step::EncapContentInfo;
        Ok(EncapsulatedContentInfoWriter::new(&mut *self.writer))
    }

    pub fn end(&mut self) -> io::Result<()> {
        self.expect(Step::EncapContentInfo, "end after encap_content_info, once")?;
        self.writer.write_foot()?;
        self.step = Step::Ended;
        Ok(())
    }

    fn expect(&self, step: Step, message: &'static str) -> io::Result<()> {
        if self.step != step {
            return Err(misuse(message));
        }
        Ok(())
    }
}
