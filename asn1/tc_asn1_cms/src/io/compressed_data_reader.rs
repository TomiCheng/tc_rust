//! 串流讀取 RFC 3274 `CompressedData`，方法依下列欄位順序呼叫。
//!
//! ```text
//! CompressedData ::= SEQUENCE {                     -- begin
//!     version CMSVersion,                           -- read_version
//!     compressionAlgorithm CompressionAlgorithmIdentifier,
//!                                                   -- read_compression_algorithm
//!     encapContentInfo EncapsulatedContentInfo }    -- encap_content_info
//!                                                   -- end
//! ```
//!
//! 不需要的欄位可以不呼叫，下一個方法會跳過。

use std::io;

use tc_asn1::Asn1Integer;
use tc_asn1_x509::alg::AlgorithmIdentifier;

use super::field::{drain, enter, misuse, read_required, read_tag};
use super::{Asn1PeekRead, EncapsulatedContentInfoReader};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Start,
    Begun,
    Version,
    CompressionAlgorithm,
    EncapContentInfo,
    Ended,
}

pub struct CompressedDataReader<'a, T: Asn1PeekRead> {
    reader: &'a mut T,
    step: Step,
}

impl<'a, T: Asn1PeekRead> CompressedDataReader<'a, T> {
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

    pub fn read_compression_algorithm(&mut self) -> io::Result<AlgorithmIdentifier> {
        self.expect(
            Step::Version,
            Step::Version,
            "read_compression_algorithm right after read_version",
        )?;
        let algorithm = read_required(self.reader)?;
        self.step = Step::CompressionAlgorithm;
        Ok(algorithm)
    }

    pub fn encap_content_info(&mut self) -> io::Result<EncapsulatedContentInfoReader<'_, T>> {
        self.expect(
            Step::Version,
            Step::CompressionAlgorithm,
            "encap_content_info after read_version, once",
        )?;
        if self.step == Step::Version {
            read_tag(self.reader, &[0x30])?;
        }
        self.step = Step::EncapContentInfo;
        Ok(EncapsulatedContentInfoReader::new(&mut *self.reader))
    }

    pub fn end(&mut self) -> io::Result<()> {
        self.expect(Step::Begun, Step::EncapContentInfo, "end after begin, once")?;
        drain(self.reader)?;
        self.step = Step::Ended;
        Ok(())
    }

    fn expect(&self, from: Step, to: Step, message: &'static str) -> io::Result<()> {
        if self.step < from || self.step > to {
            return Err(misuse(message));
        }
        Ok(())
    }
}
