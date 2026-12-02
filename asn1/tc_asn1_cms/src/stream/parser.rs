use std::io::{self, Read};
use tc_asn1::io::Asn1Read;
use tc_asn1::{Asn1Ia5String, Asn1Integer, Asn1OctetString, Asn1Oid, Asn1SetOf};
use tc_asn1_x500::Attribute;
use tc_asn1_x509::alg::AlgorithmIdentifier;

use crate::content::{CertificateChoices, OriginatorInfo, RevocationInfoChoice};
use crate::recipient::RecipientInfo;
use crate::signed::SignerInfo;
use crate::tsd::{Evidence, MetaData};

use super::cursor::{Cursor, Field};

/// 讀取 CMS 的外層 ContentInfo。
///
/// ```
/// use tc_asn1::{Asn1Oid, DecodingOptions, Encode, EncodingOptions};
/// use tc_asn1::io::Asn1Reader;
/// use tc_asn1_cms::{content::ContentInfo, stream::ContentInfoParser};
/// let oid: Asn1Oid = "1.2.840.113549.1.7.1".parse()?;
/// let bytes = ContentInfo::new(oid).encode_to_vec(&EncodingOptions::DER)?;
/// let mut cursor = Asn1Reader::new(bytes.as_slice(), DecodingOptions::default());
/// let mut parser = ContentInfoParser::new(&mut cursor)?;
/// let _ = parser.content()?;
/// parser.finish()?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct ContentInfoParser<'a, T: Asn1Read> {
    cursor: Cursor<'a, T>,
    content_type: Asn1Oid,
    explicit_open: bool,
}

impl<'a, T: Asn1Read> ContentInfoParser<'a, T> {
    /// 進入 ContentInfo 並讀取內容型別。
    pub fn new(reader: &'a mut T) -> io::Result<Self> {
        const FIELDS: &[Field] = &[Field::required(&[6]), Field::optional(&[0xa0])];
        let mut cursor = Cursor::new(reader, FIELDS)?;
        let content_type = cursor.value(0)?;
        Ok(Self {
            cursor,
            content_type,
            explicit_open: false,
        })
    }

    /// 傳回內容型別。
    pub fn content_type(&self) -> &Asn1Oid {
        &self.content_type
    }

    /// 若有內容，將游標移到 [0] 內。
    pub fn content(&mut self) -> io::Result<bool> {
        if self.cursor.header(1)?.is_some() {
            self.cursor.reader()?.read_len()?;
            self.explicit_open = true;
            return Ok(true);
        }
        Ok(false)
    }

    /// 取得 [0] 內的游標。使用子 parser 時，先結束子 parser 再結束此結構。
    pub fn reader(&mut self) -> io::Result<&mut T> {
        if !self.explicit_open {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "CMS content is not open",
            ));
        }
        self.cursor.reader()
    }

    /// 結束 ContentInfo 並回到外層。
    pub fn finish(mut self) -> io::Result<()> {
        if self.explicit_open {
            while self.cursor.reader()?.read_header()?.is_some() {}
        }
        self.cursor.finish().map(|_| ())
    }
}

const SIGNED_DATA_PARSER: &[Field] = &[
    Field::required(&[0x02]),
    Field::required(&[0x31]),
    Field::required(&[0x30]),
    Field::optional(&[0xa0]),
    Field::optional(&[0xa1]),
    Field::required(&[0x31]),
];

/// 依 ASN.1 順序讀取 SignedData 的欄位。
///
/// ```no_run
/// use tc_asn1::DecodingOptions;
/// use tc_asn1::io::Asn1Reader;
/// use tc_asn1_cms::stream::SignedDataParser;
/// let mut input = Asn1Reader::new(std::io::stdin().lock(), DecodingOptions::default());
/// let mut value = SignedDataParser::new(&mut input)?;
/// let _ = value.version()?;
/// value.finish()?;
/// # Ok::<(), std::io::Error>(())
/// ```
pub struct SignedDataParser<'a, T: Asn1Read> {
    cursor: Cursor<'a, T>,
    child: Option<EncapsulatedContentInfoParser<'a, T>>,
}

impl<'a, T: Asn1Read> SignedDataParser<'a, T> {
    /// 進入 SEQUENCE。
    pub fn new(reader: &'a mut T) -> io::Result<Self> {
        Ok(Self {
            cursor: Cursor::new(reader, SIGNED_DATA_PARSER)?,
            child: None,
        })
    }

    fn finish_child(&mut self) -> io::Result<()> {
        if let Some(child) = self.child.take() {
            self.cursor.restore(child.cursor.finish()?);
        }
        Ok(())
    }

    /// 讀取 `version`。
    pub fn version(&mut self) -> io::Result<Asn1Integer> {
        self.cursor.value(0)
    }

    /// 讀取 `digest_algorithms`。
    pub fn digest_algorithms(&mut self) -> io::Result<Asn1SetOf<AlgorithmIdentifier>> {
        self.cursor.value(1)
    }

    /// 讀取 `encap_content_info`。
    pub fn encap_content_info(&mut self) -> io::Result<&mut EncapsulatedContentInfoParser<'a, T>> {
        self.finish_child()?;
        let child = EncapsulatedContentInfoParser {
            cursor: self.cursor.child(2, ENCAPSULATED_CONTENT_INFO_PARSER)?,
        };
        Ok(self.child.insert(child))
    }

    /// 查詢 certificates SET 是否存在，不取出項目。
    pub fn certificates_present(&mut self) -> io::Result<bool> {
        self.finish_child()?;
        self.cursor.set_present(3)
    }

    /// 查詢 crls SET 是否存在，不取出項目。
    pub fn crls_present(&mut self) -> io::Result<bool> {
        self.finish_child()?;
        self.cursor.set_present(4)
    }

    /// 讀取 certificate。
    pub fn next_certificate(&mut self) -> io::Result<Option<CertificateChoices>> {
        self.finish_child()?;
        self.cursor.next(3)
    }

    /// 讀取 `crl`。
    pub fn next_crl(&mut self) -> io::Result<Option<RevocationInfoChoice>> {
        self.finish_child()?;
        self.cursor.next(4)
    }

    /// 讀取 `signer_info`。
    pub fn next_signer_info(&mut self) -> io::Result<Option<SignerInfo>> {
        self.finish_child()?;
        self.cursor.next(5)
    }

    /// 略過其餘欄位並回到外層。
    pub fn finish(mut self) -> io::Result<()> {
        self.finish_child()?;
        self.cursor.finish().map(|_| ())
    }
}

const ENVELOPED_DATA_PARSER: &[Field] = &[
    Field::required(&[0x02]),
    Field::optional(&[0xa0]),
    Field::required(&[0x31]),
    Field::required(&[0x30]),
    Field::optional(&[0xa1]),
];

/// 依 ASN.1 順序讀取 EnvelopedData 的欄位。
///
/// ```no_run
/// use tc_asn1::DecodingOptions;
/// use tc_asn1::io::Asn1Reader;
/// use tc_asn1_cms::stream::EnvelopedDataParser;
/// let mut input = Asn1Reader::new(std::io::stdin().lock(), DecodingOptions::default());
/// let mut value = EnvelopedDataParser::new(&mut input)?;
/// let _ = value.version()?;
/// value.finish()?;
/// # Ok::<(), std::io::Error>(())
/// ```
pub struct EnvelopedDataParser<'a, T: Asn1Read> {
    cursor: Cursor<'a, T>,
    child: Option<EncryptedContentInfoParser<'a, T>>,
}

impl<'a, T: Asn1Read> EnvelopedDataParser<'a, T> {
    /// 進入 SEQUENCE。
    pub fn new(reader: &'a mut T) -> io::Result<Self> {
        Ok(Self {
            cursor: Cursor::new(reader, ENVELOPED_DATA_PARSER)?,
            child: None,
        })
    }

    fn finish_child(&mut self) -> io::Result<()> {
        if let Some(child) = self.child.take() {
            self.cursor.restore(child.cursor.finish()?);
        }
        Ok(())
    }

    /// 讀取 `version`。
    pub fn version(&mut self) -> io::Result<Asn1Integer> {
        self.cursor.value(0)
    }

    /// 讀取 `originator_info`。
    pub fn originator_info(&mut self) -> io::Result<Option<OriginatorInfo>> {
        self.cursor.implicit(1)
    }

    /// 讀取 `recipient_info`。
    pub fn next_recipient_info(&mut self) -> io::Result<Option<RecipientInfo>> {
        self.cursor.next(2)
    }

    /// 讀取 `encrypted_content_info`。
    pub fn encrypted_content_info(&mut self) -> io::Result<&mut EncryptedContentInfoParser<'a, T>> {
        self.finish_child()?;
        let child = EncryptedContentInfoParser {
            cursor: self.cursor.child(3, ENCRYPTED_CONTENT_INFO_PARSER)?,
        };
        Ok(self.child.insert(child))
    }

    /// 讀取 `unprotected_attrs`。
    pub fn unprotected_attrs(&mut self) -> io::Result<Option<Asn1SetOf<Attribute>>> {
        self.finish_child()?;
        self.cursor.implicit(4)
    }

    /// 略過其餘欄位並回到外層。
    pub fn finish(mut self) -> io::Result<()> {
        self.finish_child()?;
        self.cursor.finish().map(|_| ())
    }
}

const ENCRYPTED_CONTENT_INFO_PARSER: &[Field] = &[
    Field::required(&[0x06]),
    Field::required(&[0x30]),
    Field::optional(&[0x80, 0xa0]),
];

/// 依 ASN.1 順序讀取 EncryptedContentInfo 的欄位。
///
/// ```no_run
/// use tc_asn1::DecodingOptions;
/// use tc_asn1::io::Asn1Reader;
/// use tc_asn1_cms::stream::EncryptedContentInfoParser;
/// let mut input = Asn1Reader::new(std::io::stdin().lock(), DecodingOptions::default());
/// let mut value = EncryptedContentInfoParser::new(&mut input)?;
/// let _ = value.content_type()?;
/// value.finish()?;
/// # Ok::<(), std::io::Error>(())
/// ```
pub struct EncryptedContentInfoParser<'a, T: Asn1Read> {
    cursor: Cursor<'a, T>,
}

impl<'a, T: Asn1Read> EncryptedContentInfoParser<'a, T> {
    /// 進入 SEQUENCE。
    pub fn new(reader: &'a mut T) -> io::Result<Self> {
        Ok(Self {
            cursor: Cursor::new(reader, ENCRYPTED_CONTENT_INFO_PARSER)?,
        })
    }

    /// 讀取 `content_type`。
    pub fn content_type(&mut self) -> io::Result<Asn1Oid> {
        self.cursor.value(0)
    }

    /// 讀取 `content_encryption_algorithm`。
    pub fn content_encryption_algorithm(&mut self) -> io::Result<AlgorithmIdentifier> {
        self.cursor.value(1)
    }

    /// 讀取 `encrypted_content`。
    pub fn encrypted_content(&mut self) -> io::Result<Option<&mut impl Read>> {
        self.cursor.octets(2, &[0xa0], false)
    }

    /// 略過其餘欄位並回到外層。
    pub fn finish(self) -> io::Result<()> {
        self.cursor.finish().map(|_| ())
    }
}

const ENCAPSULATED_CONTENT_INFO_PARSER: &[Field] =
    &[Field::required(&[0x06]), Field::optional(&[0xa0])];

/// 依 ASN.1 順序讀取 EncapsulatedContentInfo 的欄位。
///
/// ```no_run
/// use tc_asn1::DecodingOptions;
/// use tc_asn1::io::Asn1Reader;
/// use tc_asn1_cms::stream::EncapsulatedContentInfoParser;
/// let mut input = Asn1Reader::new(std::io::stdin().lock(), DecodingOptions::default());
/// let mut value = EncapsulatedContentInfoParser::new(&mut input)?;
/// let _ = value.content_type()?;
/// value.finish()?;
/// # Ok::<(), std::io::Error>(())
/// ```
pub struct EncapsulatedContentInfoParser<'a, T: Asn1Read> {
    cursor: Cursor<'a, T>,
}

impl<'a, T: Asn1Read> EncapsulatedContentInfoParser<'a, T> {
    /// 進入 SEQUENCE。
    pub fn new(reader: &'a mut T) -> io::Result<Self> {
        Ok(Self {
            cursor: Cursor::new(reader, ENCAPSULATED_CONTENT_INFO_PARSER)?,
        })
    }

    /// 讀取 `content_type`。
    pub fn content_type(&mut self) -> io::Result<Asn1Oid> {
        self.cursor.value(0)
    }

    /// 讀取 `content`。
    pub fn content(&mut self) -> io::Result<Option<&mut impl Read>> {
        self.cursor.octets(1, &[0x24], true)
    }

    /// 略過其餘欄位並回到外層。
    pub fn finish(self) -> io::Result<()> {
        self.cursor.finish().map(|_| ())
    }
}

const AUTH_ENVELOPED_DATA_PARSER: &[Field] = &[
    Field::required(&[0x02]),
    Field::optional(&[0xa0]),
    Field::required(&[0x31]),
    Field::required(&[0x30]),
    Field::optional(&[0xa1]),
    Field::required(&[0x04]),
    Field::optional(&[0xa2]),
];

/// 依 ASN.1 順序讀取 AuthEnvelopedData 的欄位。
///
/// ```no_run
/// use tc_asn1::DecodingOptions;
/// use tc_asn1::io::Asn1Reader;
/// use tc_asn1_cms::stream::AuthEnvelopedDataParser;
/// let mut input = Asn1Reader::new(std::io::stdin().lock(), DecodingOptions::default());
/// let mut value = AuthEnvelopedDataParser::new(&mut input)?;
/// let _ = value.version()?;
/// value.finish()?;
/// # Ok::<(), std::io::Error>(())
/// ```
pub struct AuthEnvelopedDataParser<'a, T: Asn1Read> {
    cursor: Cursor<'a, T>,
    child: Option<EncryptedContentInfoParser<'a, T>>,
}

impl<'a, T: Asn1Read> AuthEnvelopedDataParser<'a, T> {
    /// 進入 SEQUENCE。
    pub fn new(reader: &'a mut T) -> io::Result<Self> {
        Ok(Self {
            cursor: Cursor::new(reader, AUTH_ENVELOPED_DATA_PARSER)?,
            child: None,
        })
    }

    fn finish_child(&mut self) -> io::Result<()> {
        if let Some(child) = self.child.take() {
            self.cursor.restore(child.cursor.finish()?);
        }
        Ok(())
    }

    /// 讀取 `version`。
    pub fn version(&mut self) -> io::Result<Asn1Integer> {
        self.cursor.value(0)
    }

    /// 讀取 `originator_info`。
    pub fn originator_info(&mut self) -> io::Result<Option<OriginatorInfo>> {
        self.cursor.implicit(1)
    }

    /// 讀取 `recipient_info`。
    pub fn next_recipient_info(&mut self) -> io::Result<Option<RecipientInfo>> {
        self.cursor.next(2)
    }

    /// 讀取 `auth_encrypted_content_info`。
    pub fn auth_encrypted_content_info(
        &mut self,
    ) -> io::Result<&mut EncryptedContentInfoParser<'a, T>> {
        self.finish_child()?;
        let child = EncryptedContentInfoParser {
            cursor: self.cursor.child(3, ENCRYPTED_CONTENT_INFO_PARSER)?,
        };
        Ok(self.child.insert(child))
    }

    /// 讀取 `auth_attrs`。
    pub fn auth_attrs(&mut self) -> io::Result<Option<Asn1SetOf<Attribute>>> {
        self.finish_child()?;
        self.cursor.implicit(4)
    }

    /// 讀取 `mac`。
    pub fn mac(&mut self) -> io::Result<Asn1OctetString> {
        self.finish_child()?;
        self.cursor.value(5)
    }

    /// 讀取 `unauth_attrs`。
    pub fn unauth_attrs(&mut self) -> io::Result<Option<Asn1SetOf<Attribute>>> {
        self.finish_child()?;
        self.cursor.implicit(6)
    }

    /// 略過其餘欄位並回到外層。
    pub fn finish(mut self) -> io::Result<()> {
        self.finish_child()?;
        self.cursor.finish().map(|_| ())
    }
}

const AUTHENTICATED_DATA_PARSER: &[Field] = &[
    Field::required(&[0x02]),
    Field::optional(&[0xa0]),
    Field::required(&[0x31]),
    Field::required(&[0x30]),
    Field::optional(&[0xa1]),
    Field::required(&[0x30]),
    Field::optional(&[0xa2]),
    Field::required(&[0x04]),
    Field::optional(&[0xa3]),
];

/// 依 ASN.1 順序讀取 AuthenticatedData 的欄位。
///
/// ```no_run
/// use tc_asn1::DecodingOptions;
/// use tc_asn1::io::Asn1Reader;
/// use tc_asn1_cms::stream::AuthenticatedDataParser;
/// let mut input = Asn1Reader::new(std::io::stdin().lock(), DecodingOptions::default());
/// let mut value = AuthenticatedDataParser::new(&mut input)?;
/// let _ = value.version()?;
/// value.finish()?;
/// # Ok::<(), std::io::Error>(())
/// ```
pub struct AuthenticatedDataParser<'a, T: Asn1Read> {
    cursor: Cursor<'a, T>,
    child: Option<EncapsulatedContentInfoParser<'a, T>>,
}

impl<'a, T: Asn1Read> AuthenticatedDataParser<'a, T> {
    /// 進入 SEQUENCE。
    pub fn new(reader: &'a mut T) -> io::Result<Self> {
        Ok(Self {
            cursor: Cursor::new(reader, AUTHENTICATED_DATA_PARSER)?,
            child: None,
        })
    }

    fn finish_child(&mut self) -> io::Result<()> {
        if let Some(child) = self.child.take() {
            self.cursor.restore(child.cursor.finish()?);
        }
        Ok(())
    }

    /// 讀取 `version`。
    pub fn version(&mut self) -> io::Result<Asn1Integer> {
        self.cursor.value(0)
    }

    /// 讀取 `originator_info`。
    pub fn originator_info(&mut self) -> io::Result<Option<OriginatorInfo>> {
        self.cursor.implicit(1)
    }

    /// 讀取 `recipient_info`。
    pub fn next_recipient_info(&mut self) -> io::Result<Option<RecipientInfo>> {
        self.cursor.next(2)
    }

    /// 讀取 `mac_algorithm`。
    pub fn mac_algorithm(&mut self) -> io::Result<AlgorithmIdentifier> {
        self.cursor.value(3)
    }

    /// 讀取 `digest_algorithm`。
    pub fn digest_algorithm(&mut self) -> io::Result<Option<AlgorithmIdentifier>> {
        self.cursor.implicit(4)
    }

    /// 讀取 `encap_content_info`。
    pub fn encap_content_info(&mut self) -> io::Result<&mut EncapsulatedContentInfoParser<'a, T>> {
        self.finish_child()?;
        let child = EncapsulatedContentInfoParser {
            cursor: self.cursor.child(5, ENCAPSULATED_CONTENT_INFO_PARSER)?,
        };
        Ok(self.child.insert(child))
    }

    /// 讀取 `auth_attrs`。
    pub fn auth_attrs(&mut self) -> io::Result<Option<Asn1SetOf<Attribute>>> {
        self.finish_child()?;
        self.cursor.implicit(6)
    }

    /// 讀取 `mac`。
    pub fn mac(&mut self) -> io::Result<Asn1OctetString> {
        self.finish_child()?;
        self.cursor.value(7)
    }

    /// 讀取 `unauth_attrs`。
    pub fn unauth_attrs(&mut self) -> io::Result<Option<Asn1SetOf<Attribute>>> {
        self.finish_child()?;
        self.cursor.implicit(8)
    }

    /// 略過其餘欄位並回到外層。
    pub fn finish(mut self) -> io::Result<()> {
        self.finish_child()?;
        self.cursor.finish().map(|_| ())
    }
}

const COMPRESSED_DATA_PARSER: &[Field] = &[
    Field::required(&[0x02]),
    Field::required(&[0x30]),
    Field::required(&[0x30]),
];

/// 依 ASN.1 順序讀取 CompressedData 的欄位。
///
/// ```no_run
/// use tc_asn1::DecodingOptions;
/// use tc_asn1::io::Asn1Reader;
/// use tc_asn1_cms::stream::CompressedDataParser;
/// let mut input = Asn1Reader::new(std::io::stdin().lock(), DecodingOptions::default());
/// let mut value = CompressedDataParser::new(&mut input)?;
/// let _ = value.version()?;
/// value.finish()?;
/// # Ok::<(), std::io::Error>(())
/// ```
pub struct CompressedDataParser<'a, T: Asn1Read> {
    cursor: Cursor<'a, T>,
    child: Option<EncapsulatedContentInfoParser<'a, T>>,
}

impl<'a, T: Asn1Read> CompressedDataParser<'a, T> {
    /// 進入 SEQUENCE。
    pub fn new(reader: &'a mut T) -> io::Result<Self> {
        Ok(Self {
            cursor: Cursor::new(reader, COMPRESSED_DATA_PARSER)?,
            child: None,
        })
    }

    fn finish_child(&mut self) -> io::Result<()> {
        if let Some(child) = self.child.take() {
            self.cursor.restore(child.cursor.finish()?);
        }
        Ok(())
    }

    /// 讀取 `version`。
    pub fn version(&mut self) -> io::Result<Asn1Integer> {
        self.cursor.value(0)
    }

    /// 讀取 `compression_algorithm`。
    pub fn compression_algorithm(&mut self) -> io::Result<AlgorithmIdentifier> {
        self.cursor.value(1)
    }

    /// 讀取 `encap_content_info`。
    pub fn encap_content_info(&mut self) -> io::Result<&mut EncapsulatedContentInfoParser<'a, T>> {
        self.finish_child()?;
        let child = EncapsulatedContentInfoParser {
            cursor: self.cursor.child(2, ENCAPSULATED_CONTENT_INFO_PARSER)?,
        };
        Ok(self.child.insert(child))
    }

    /// 略過其餘欄位並回到外層。
    pub fn finish(mut self) -> io::Result<()> {
        self.finish_child()?;
        self.cursor.finish().map(|_| ())
    }
}

const TIME_STAMPED_DATA_PARSER: &[Field] = &[
    Field::required(&[0x02]),
    Field::optional(&[0x16]),
    Field::optional(&[0x30]),
    Field::optional(&[0x04, 0x24]),
    Field::required(&[0xa0, 0xa1, 0xa2]),
];

/// 依 ASN.1 順序讀取 TimeStampedData 的欄位。
///
/// ```no_run
/// use tc_asn1::DecodingOptions;
/// use tc_asn1::io::Asn1Reader;
/// use tc_asn1_cms::stream::TimeStampedDataParser;
/// let mut input = Asn1Reader::new(std::io::stdin().lock(), DecodingOptions::default());
/// let mut value = TimeStampedDataParser::new(&mut input)?;
/// let _ = value.version()?;
/// value.finish()?;
/// # Ok::<(), std::io::Error>(())
/// ```
pub struct TimeStampedDataParser<'a, T: Asn1Read> {
    cursor: Cursor<'a, T>,
}

impl<'a, T: Asn1Read> TimeStampedDataParser<'a, T> {
    /// 進入 SEQUENCE。
    pub fn new(reader: &'a mut T) -> io::Result<Self> {
        Ok(Self {
            cursor: Cursor::new(reader, TIME_STAMPED_DATA_PARSER)?,
        })
    }

    /// 讀取 `version`。
    pub fn version(&mut self) -> io::Result<Asn1Integer> {
        self.cursor.value(0)
    }

    /// 讀取 `data_uri`。
    pub fn data_uri(&mut self) -> io::Result<Option<Asn1Ia5String>> {
        self.cursor.optional(1)
    }

    /// 讀取 `meta_data`。
    pub fn meta_data(&mut self) -> io::Result<Option<MetaData>> {
        self.cursor.optional(2)
    }

    /// 讀取 `content`。
    pub fn content(&mut self) -> io::Result<Option<&mut impl Read>> {
        self.cursor.octets(3, &[0x24], false)
    }

    /// 讀取 `temporal_evidence`。
    pub fn temporal_evidence(&mut self) -> io::Result<Evidence> {
        self.cursor.value(4)
    }

    /// 略過其餘欄位並回到外層。
    pub fn finish(self) -> io::Result<()> {
        self.cursor.finish().map(|_| ())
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

        let mut octets = Asn1OctetReader::with_reader(parser.reader().unwrap()).unwrap();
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

        let mut octets = Asn1OctetReader::with_reader(parser.reader().unwrap()).unwrap();
        let mut out = Vec::new();
        octets.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"abc");
        parser.finish().unwrap();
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
