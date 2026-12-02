use std::io;

use tc_asn1::Asn1Oid;
use tc_asn1::io::{Asn1Length, Asn1OctetWriter, Asn1Write};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Start,
    Begun,
    ContentType,
    InContent,
    Ended,
}

pub struct EncapsulatedContentInfoWriter<'a, T: Asn1Write> {
    writer: &'a mut T,
    step: Step,
}

impl<'a, T: Asn1Write> EncapsulatedContentInfoWriter<'a, T> {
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

    pub fn write_content_type(&mut self, content_type: &Asn1Oid) -> io::Result<()> {
        self.expect(Step::Begun, "write_content_type right after begin")?;
        self.writer.write_value(content_type)?;
        self.step = Step::ContentType;
        Ok(())
    }

    pub fn content_octet(&mut self) -> io::Result<Asn1OctetWriter<'_, T>> {
        self.expect(
            Step::ContentType,
            "content_octet after write_content_type, once",
        )?;
        self.writer.write_header(&[0xA0])?;
        self.writer.write_len(Asn1Length::Indefinite)?;
        self.step = Step::InContent;
        Asn1OctetWriter::with_writer(&mut *self.writer)
    }

    pub fn end(&mut self) -> io::Result<()> {
        if self.step != Step::ContentType && self.step != Step::InContent {
            return Err(misuse("end after write_content_type, once"));
        }
        if self.step == Step::InContent {
            self.writer.write_foot()?;
        }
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

fn misuse(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
