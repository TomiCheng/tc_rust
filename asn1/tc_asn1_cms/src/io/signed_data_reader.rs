use std::io;
use std::vec::Vec;

use tc_asn1::{Asn1Error, Asn1Integer, Asn1SetOf};
use tc_asn1_x509::alg::AlgorithmIdentifier;

use super::{Asn1PeekRead, EncapsulatedContentInfoReader};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Start,
    Begun,
    Version,
    DigestAlgorithms,
    EncapContentInfo,
    Ended,
}

pub struct SignedDataReader<'a, T: Asn1PeekRead> {
    reader: &'a mut T,
    step: Step,
}

impl<'a, T: Asn1PeekRead> SignedDataReader<'a, T> {
    pub fn new(reader: &'a mut T) -> Self {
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

    pub fn read_digest_algorithms(&mut self) -> io::Result<Vec<AlgorithmIdentifier>> {
        self.expect(
            Step::Version,
            Step::Version,
            "read_digest_algorithms right after read_version",
        )?;
        let algorithms = self
            .reader
            .read_value::<Asn1SetOf<AlgorithmIdentifier>>()?
            .ok_or_else(|| invalid(Asn1Error::MalformedValue))?;
        self.step = Step::DigestAlgorithms;
        Ok(algorithms.into_members())
    }

    pub fn encap_content_info(&mut self) -> io::Result<EncapsulatedContentInfoReader<'_, T>> {
        self.expect(
            Step::DigestAlgorithms,
            Step::DigestAlgorithms,
            "encap_content_info right after read_digest_algorithms",
        )?;
        self.step = Step::EncapContentInfo;
        Ok(EncapsulatedContentInfoReader::new(&mut *self.reader))
    }

    pub fn end(&mut self) -> io::Result<()> {
        self.expect(Step::Begun, Step::EncapContentInfo, "end after begin, once")?;
        while self.reader.read_header()?.is_some() {}
        self.step = Step::Ended;
        Ok(())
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
