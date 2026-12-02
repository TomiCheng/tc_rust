//! 串流寫出 RFC 5652 §7 `DigestedData`，方法依下列欄位順序呼叫。
//!
//! ```text
//! DigestedData ::= SEQUENCE {                       -- begin
//!     version CMSVersion,                           -- write_version
//!     digestAlgorithm DigestAlgorithmIdentifier,    -- write_digest_algorithm
//!     encapContentInfo EncapsulatedContentInfo,     -- encap_content_info
//!     digest Digest }                               -- write_digest
//!                                                   -- end
//! Digest ::= OCTET STRING
//! ```

use std::io;

use tc_asn1::io::{Asn1Length, Asn1Write};
use tc_asn1::{Asn1Integer, Asn1OctetString};
use tc_asn1_x509::alg::AlgorithmIdentifier;

use super::EncapsulatedContentInfoWriter;
use super::field::misuse;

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

pub struct DigestedDataWriter<'a, T: Asn1Write> {
    writer: &'a mut T,
    step: Step,
}

impl<'a, T: Asn1Write> DigestedDataWriter<'a, T> {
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

    pub fn write_digest_algorithm(&mut self, algorithm: &AlgorithmIdentifier) -> io::Result<()> {
        self.expect(
            Step::Version,
            "write_digest_algorithm right after write_version",
        )?;
        self.writer.write_value(algorithm)?;
        self.step = Step::DigestAlgorithm;
        Ok(())
    }

    pub fn encap_content_info(&mut self) -> io::Result<EncapsulatedContentInfoWriter<'_, T>> {
        self.expect(
            Step::DigestAlgorithm,
            "encap_content_info right after write_digest_algorithm",
        )?;
        self.step = Step::EncapContentInfo;
        Ok(EncapsulatedContentInfoWriter::new(&mut *self.writer))
    }

    pub fn write_digest(&mut self, digest: &Asn1OctetString) -> io::Result<()> {
        self.expect(
            Step::EncapContentInfo,
            "write_digest after encap_content_info, once",
        )?;
        self.writer.write_value(digest)?;
        self.step = Step::Digest;
        Ok(())
    }

    pub fn end(&mut self) -> io::Result<()> {
        self.expect(Step::Digest, "end after write_digest, once")?;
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
