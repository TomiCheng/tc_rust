use std::io::{self, Read};

use tc_asn1::io::Asn1Reader;
use tc_asn1::{Asn1Error, Asn1Integer, DecodingOptions};

use super::{Asn1PeekRead, Asn1PeekReader};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Start,
    Begun,
    Version,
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

    pub fn end(&mut self) -> io::Result<()> {
        self.expect(Step::Begun, Step::Version, "end after begin, once")?;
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
