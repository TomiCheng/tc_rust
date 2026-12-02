//! 串流讀取 RFC 5652 §7 `DigestedData`，方法依下列欄位順序呼叫。
//!
//! ```text
//! DigestedData ::= SEQUENCE {                       -- begin
//!     version CMSVersion,                           -- read_version
//!     digestAlgorithm DigestAlgorithmIdentifier,    -- read_digest_algorithm
//!     encapContentInfo EncapsulatedContentInfo,     -- encap_content_info
//!     digest Digest }                               -- read_digest
//!                                                   -- end
//! Digest ::= OCTET STRING
//! ```
//!
//! 不需要的欄位可以不呼叫，下一個方法會跳過。

use std::io;

use tc_asn1::{Asn1Integer, Asn1OctetString};
use tc_asn1_x509::alg::AlgorithmIdentifier;

use super::field::{drain, enter, misuse, read_required, read_tag};
use super::{Asn1PeekRead, EncapsulatedContentInfoReader};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Start,
    Begun,
    Version,
    DigestAlgorithm,
    EncapContentInfo,
    Digest,
    Ended,
}

pub struct DigestedDataReader<'a, T: Asn1PeekRead> {
    reader: &'a mut T,
    step: Step,
}

impl<'a, T: Asn1PeekRead> DigestedDataReader<'a, T> {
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

    pub fn read_digest_algorithm(&mut self) -> io::Result<AlgorithmIdentifier> {
        self.expect(
            Step::Version,
            Step::Version,
            "read_digest_algorithm right after read_version",
        )?;
        let algorithm = read_required(self.reader)?;
        self.step = Step::DigestAlgorithm;
        Ok(algorithm)
    }

    pub fn encap_content_info(&mut self) -> io::Result<EncapsulatedContentInfoReader<'_, T>> {
        self.expect(
            Step::Version,
            Step::DigestAlgorithm,
            "encap_content_info after read_version, once",
        )?;
        self.skip_to(Step::DigestAlgorithm)?;
        self.step = Step::EncapContentInfo;
        Ok(EncapsulatedContentInfoReader::new(&mut *self.reader))
    }

    pub fn read_digest(&mut self) -> io::Result<Asn1OctetString> {
        self.expect(
            Step::Version,
            Step::EncapContentInfo,
            "read_digest after read_version, once",
        )?;
        self.skip_to(Step::EncapContentInfo)?;
        let digest = read_required(self.reader)?;
        self.step = Step::Digest;
        Ok(digest)
    }

    pub fn end(&mut self) -> io::Result<()> {
        self.expect(Step::Begun, Step::Digest, "end after begin, once")?;
        drain(self.reader)?;
        self.step = Step::Ended;
        Ok(())
    }

    // 跳過 step 之前還沒讀的欄位
    fn skip_to(&mut self, step: Step) -> io::Result<()> {
        while self.step < step {
            match self.step {
                Step::Version => {
                    read_tag(self.reader, &[0x30])?;
                    self.step = Step::DigestAlgorithm;
                }
                Step::DigestAlgorithm => {
                    read_tag(self.reader, &[0x30])?;
                    self.step = Step::EncapContentInfo;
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
