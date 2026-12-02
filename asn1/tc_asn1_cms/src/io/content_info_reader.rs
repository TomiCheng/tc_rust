use std::io::{self, Read};

use tc_asn1::io::{Asn1Read, Asn1Reader};
use tc_asn1::{Asn1Error, Asn1Oid, DecodingOptions};

pub struct ContentInfoReader<T: Asn1Read> {
    reader: T,
    content_type: Option<Asn1Oid>,
    has_content: Option<bool>,
}

impl<R: Read> ContentInfoReader<Asn1Reader<R>> {
    pub fn from_read(inner: R, options: DecodingOptions) -> Self {
        Self::new(Asn1Reader::new(inner, options))
    }
}

impl<T: Asn1Read> ContentInfoReader<T> {
    pub fn new(reader: T) -> Self {
        Self {
            reader,
            content_type: None,
            has_content: None,
        }
    }

    pub fn content_type(&mut self) -> io::Result<&Asn1Oid> {
        if self.content_type.is_none() {
            let tag = self
                .reader
                .read_header()?
                .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
            if tag.as_bytes() != [0x30] {
                return Err(invalid(Asn1Error::UnexpectedTag));
            }
            self.reader.read_len()?;
            let content_type = self
                .reader
                .read_value::<Asn1Oid>()?
                .ok_or_else(|| invalid(Asn1Error::MalformedValue))?;
            self.content_type = Some(content_type);
        }
        Ok(self.content_type.as_ref().unwrap_or_else(|| unreachable!()))
    }

    pub fn has_content(&mut self) -> io::Result<bool> {
        if let Some(has_content) = self.has_content {
            return Ok(has_content);
        }
        self.content_type()?;
        let has_content = match self.reader.read_header()? {
            Some(tag) if tag.as_bytes() == [0xA0] => {
                self.reader.read_len()?;
                true
            }
            Some(_) => return Err(invalid(Asn1Error::UnexpectedTag)),
            None => false,
        };
        self.has_content = Some(has_content);
        Ok(has_content)
    }

    pub fn into_inner(self) -> T {
        self.reader
    }
}

fn invalid(error: Asn1Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}
