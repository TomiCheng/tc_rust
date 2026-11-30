use std::io::{self, Read};
use tc_asn1::Asn1Oid;
use tc_asn1::io::Asn1Body;

/// ```
/// use std::io::Read;
/// use tc_asn1::io::Asn1Reader;
/// use tc_asn1::{Asn1Any, DecodingOptions, Encode, EncodingOptions, tag};
/// use tc_asn1_cms::content::{ContentInfo, ContentInfoParser, ContentType};
///
/// // 一個 data 訊息；實際上會是檔案，例如 BufReader::new(File::open("message.p7")?)。
/// let message = ContentInfo::new(ContentType::DATA.oid())
///     .with_content(Asn1Any::primitive(tag::OCTET_STRING, b"hello, world"))
///     .encode_to_vec(&EncodingOptions::DER)?;
/// let mut reader = Asn1Reader::new(message.as_slice(), DecodingOptions::default());
///
/// // 打開 ContentInfo 的 SEQUENCE，交給 parser。
/// let mut parser = ContentInfoParser::new(reader.read_sequence()?.unwrap())?;
///
/// // 先看 contentType，決定 [0] 裡面怎麼讀。
/// if ContentType::from_oid(parser.content_type()) == Some(ContentType::DATA) {
///     // data：[0] 裡面是 OCTET STRING，用自己的緩衝區分次讀出。
///     let mut content = parser.content()?.unwrap();
///     let mut octets = content.read_octet()?.unwrap();
///     let mut buffer = [0u8; 32 * 1024];
///     let mut output = Vec::new();
///     loop {
///         let n = Read::read(&mut octets, &mut buffer)?;
///         if n == 0 {
///             break;
///         }
///         output.extend_from_slice(&buffer[..n]);
///     }
///     assert_eq!(output, b"hello, world");
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct ContentInfoParser<'a, R> {
    body: Asn1Body<'a, R>,
    content_type: Asn1Oid,
}

impl<'a, R: Read> ContentInfoParser<'a, R> {
    pub fn new(mut body: Asn1Body<'a, R>) -> io::Result<Self> {
        let content_type = body
            .read_value::<Asn1Oid>()?
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing contentType"))?;
        Ok(Self { body, content_type })
    }

    pub fn content_type(&self) -> &Asn1Oid {
        &self.content_type
    }

    pub fn content(&mut self) -> io::Result<Option<Asn1Body<'_, R>>> {
        self.body.read_constructed(&[0xA0])
    }
}

#[cfg(test)]
mod tests {
    use super::ContentInfoParser;
    use crate::content::{ContentInfo, ContentType};
    use std::io::Read;
    use std::vec::Vec;
    use tc_asn1::io::Asn1Reader;
    use tc_asn1::{Asn1Any, DecodingOptions, Encode, EncodingOptions, tag};

    #[test]
    fn a_data_message_is_read_field_by_field_and_its_content_in_parts() {
        let message = ContentInfo::new(ContentType::DATA.oid())
            .with_content(Asn1Any::primitive(tag::OCTET_STRING, b"hello, world"))
            .encode_to_vec(&EncodingOptions::DER)
            .unwrap();

        let mut reader = Asn1Reader::new(message.as_slice(), DecodingOptions::default());
        let mut parser = ContentInfoParser::new(reader.read_sequence().unwrap().unwrap()).unwrap();
        assert_eq!(
            ContentType::from_oid(parser.content_type()),
            Some(ContentType::DATA)
        );

        let mut content = parser.content().unwrap().unwrap();
        let mut octets = content.read_octet().unwrap().unwrap();
        let mut buffer = [0u8; 4];
        let mut out = Vec::new();
        loop {
            let n = Read::read(&mut octets, &mut buffer).unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buffer[..n]);
        }
        assert_eq!(out, b"hello, world");
    }
}
