use std::io;
use tc_asn1::io::Asn1Read;
use tc_asn1::{Asn1Error, Asn1Oid};

/// ```
/// use std::io::Read;
/// use tc_asn1::io::{Asn1OctetReader, Asn1Reader};
/// use tc_asn1::{Asn1Any, DecodingOptions, Encode, EncodingOptions, tag};
/// use tc_asn1_cms::content::{ContentInfo, ContentInfoParser, ContentType};
///
/// let message = ContentInfo::new(ContentType::DATA.oid())
///     .with_content(Asn1Any::primitive(tag::OCTET_STRING, b"hello, world"))
///     .encode_to_vec(&EncodingOptions::DER)?;
/// let mut reader = Asn1Reader::new(message.as_slice(), DecodingOptions::default());
///
/// let mut parser = ContentInfoParser::new(&mut reader)?;
/// if ContentType::from_oid(parser.content_type()) == Some(ContentType::DATA) && parser.content()? {
///     let mut octets = Asn1OctetReader::with_reader(&mut reader)?;
///     let mut output = Vec::new();
///     octets.read_to_end(&mut output)?;
///     assert_eq!(output, b"hello, world");
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct ContentInfoParser<'a, T: Asn1Read> {
    reader: &'a mut T,
    content_type: Asn1Oid,
}

impl<'a, T: Asn1Read> ContentInfoParser<'a, T> {
    pub fn new(reader: &'a mut T) -> io::Result<Self> {
        let tag = reader.read_header()?.ok_or(io::ErrorKind::UnexpectedEof)?;
        if tag.as_bytes() != [0x30] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                Asn1Error::UnexpectedTag,
            ));
        }
        reader.read_len()?;
        let content_type = reader
            .read_value::<Asn1Oid>()?
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing contentType"))?;
        Ok(Self {
            reader,
            content_type,
        })
    }

    pub fn content_type(&self) -> &Asn1Oid {
        &self.content_type
    }

    pub fn content(&mut self) -> io::Result<bool> {
        let Some(tag) = self.reader.read_header()? else {
            return Ok(false);
        };
        if tag.as_bytes() != [0xa0] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                Asn1Error::UnexpectedTag,
            ));
        }
        self.reader.read_len()?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::ContentInfoParser;
    use crate::content::{ContentInfo, ContentType};
    use std::io::Read;
    use std::vec::Vec;
    use tc_asn1::io::{Asn1OctetReader, Asn1Read, Asn1Reader};
    use tc_asn1::{Asn1Any, DecodingOptions, Encode, EncodingOptions, tag};

    #[test]
    fn a_data_message_is_read_field_by_field_and_its_content_in_parts() {
        let message = ContentInfo::new(ContentType::DATA.oid())
            .with_content(Asn1Any::primitive(tag::OCTET_STRING, b"hello, world"))
            .encode_to_vec(&EncodingOptions::DER)
            .unwrap();

        let mut reader = Asn1Reader::new(message.as_slice(), DecodingOptions::default());
        let mut parser = ContentInfoParser::new(&mut reader).unwrap();
        assert_eq!(
            ContentType::from_oid(parser.content_type()),
            Some(ContentType::DATA)
        );
        assert!(parser.content().unwrap());

        let mut octets = Asn1OctetReader::with_reader(&mut reader).unwrap();
        let mut buffer = [0u8; 4];
        let mut out = Vec::new();
        loop {
            let n = octets.read(&mut buffer).unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buffer[..n]);
        }
        assert_eq!(out, b"hello, world");
    }

    #[test]
    fn segmented_ber_data_is_read_and_the_cursor_returns_to_the_outer_level() {
        let message = [
            0x30, 0x80, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0xa0,
            0x80, 0x24, 0x80, 0x04, 0x02, b'a', b'b', 0x24, 0x80, 0x04, 0x01, b'c', 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00,
        ];
        let mut reader = Asn1Reader::new(message.as_slice(), DecodingOptions::default());
        let mut parser = ContentInfoParser::new(&mut reader).unwrap();
        assert_eq!(
            ContentType::from_oid(parser.content_type()),
            Some(ContentType::DATA)
        );
        assert!(parser.content().unwrap());

        let mut octets = Asn1OctetReader::with_reader(&mut reader).unwrap();
        let mut out = Vec::new();
        octets.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"abc");
        assert!(reader.read_header().unwrap().is_none());
        assert!(reader.read_header().unwrap().is_none());
        assert_eq!(reader.read_header().unwrap().unwrap().as_bytes(), [0x05]);
    }

    #[test]
    fn detached_content_info_reports_absent_content() {
        let message = ContentInfo::new(ContentType::DATA.oid())
            .encode_to_vec(&EncodingOptions::DER)
            .unwrap();
        let mut reader = Asn1Reader::new(message.as_slice(), DecodingOptions::default());
        let mut parser = ContentInfoParser::new(&mut reader).unwrap();
        assert!(!parser.content().unwrap());
    }
}
