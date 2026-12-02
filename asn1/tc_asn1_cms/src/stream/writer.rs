use std::io::{self, Write};

use tc_asn1::io::{Asn1Length, Asn1OctetWriter, Asn1Write};
use tc_asn1::{
    Asn1Error, Asn1Ia5String, Asn1Integer, Asn1OctetString, Asn1Oid, Asn1SetOf, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Explicit, Implicit,
};
use tc_asn1_x500::Attribute;
use tc_asn1_x509::alg::AlgorithmIdentifier;

use crate::content::{CertificateChoices, ContentType, OriginatorInfo, RevocationInfoChoice};
use crate::recipient::RecipientInfo;
use crate::signed::SignerInfo;
use crate::tsd::{Evidence, MetaData};

const SEGMENT_SIZE: usize = 4096;

// 讓必須採 DER 的欄位在 BER 外層保持原本的編碼規則。
struct DerField<'a>(&'a dyn Encode);

impl EncodeContent for DerField<'_> {
    fn content_len(&self, _: &EncodingOptions) -> usize {
        self.0.content_len(&EncodingOptions::DER)
    }

    fn encode_content(&self, _: &EncodingOptions, out: &mut [u8]) -> Result<usize, Asn1Error> {
        self.0.encode_content(&EncodingOptions::DER, out)
    }
}

impl EncodeTagged for DerField<'_> {}

impl Encode for DerField<'_> {
    fn encoded_len(&self, _: &EncodingOptions) -> usize {
        self.0.encoded_len(&EncodingOptions::DER)
    }

    fn encode(&self, _: &EncodingOptions, out: &mut [u8]) -> Result<usize, Asn1Error> {
        self.0.encode(&EncodingOptions::DER, out)
    }
}

fn out_of_order() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "CMS field is out of order or missing",
    )
}

fn open(writer: &mut (impl Asn1Write + ?Sized), tag: u8) -> io::Result<()> {
    writer.write_header(&[tag])?;
    writer.write_len(Asn1Length::Indefinite)
}

struct Frame<'a, T: Asn1Write + ?Sized> {
    writer: &'a mut T,
    next: usize,
    required: &'static [bool],
    parent_done: Option<&'a mut bool>,
    child_done: bool,
    explicit_open: bool,
}

impl<'a, T: Asn1Write + ?Sized> Frame<'a, T> {
    fn new(writer: &'a mut T, required: &'static [bool]) -> io::Result<Self> {
        if writer.options().is_canonical() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "CMS streaming requires BER",
            ));
        }
        open(writer, 0x30)?;
        Ok(Self {
            writer,
            next: 0,
            required,
            parent_done: None,
            child_done: true,
            explicit_open: false,
        })
    }

    fn position(&mut self, field: usize) -> io::Result<()> {
        if !self.child_done
            || field < self.next
            || self.required[self.next..field]
                .iter()
                .any(|required| *required)
        {
            return Err(out_of_order());
        }
        if self.explicit_open {
            self.writer.write_foot()?;
            self.explicit_open = false;
        }
        self.next = field + 1;
        Ok(())
    }

    fn value(&mut self, field: usize, value: &impl Encode) -> io::Result<()> {
        self.position(field)?;
        self.writer.write_value(value)
    }

    fn tagged(&mut self, field: usize, tag: u8, value: &impl Encode) -> io::Result<()> {
        self.value(field, &Implicit::new(&[tag], value))
    }

    fn octets(&mut self, field: usize, tag: u8, explicit: bool) -> io::Result<CmsOctetWriter<'_, T>>
    where
        T: Sized,
    {
        self.position(field)?;
        if explicit {
            open(self.writer, 0xa0)?;
            self.explicit_open = true;
        }
        self.child_done = false;
        Ok(CmsOctetWriter {
            octets: Asn1OctetWriter::new(self.writer, &[tag], [0; SEGMENT_SIZE])?,
            done: &mut self.child_done,
        })
    }

    fn child(&mut self, field: usize, required: &'static [bool]) -> io::Result<Frame<'_, T>> {
        self.position(field)?;
        self.child_done = false;
        let mut child = Frame::new(self.writer, required)?;
        child.parent_done = Some(&mut self.child_done);
        Ok(child)
    }

    fn finish(self) -> io::Result<()> {
        self.finish_into_writer().map(|_| ())
    }

    fn finish_into_writer(mut self) -> io::Result<&'a mut T> {
        self.position(self.required.len())?;
        self.writer.write_foot()?;
        if let Some(done) = self.parent_done {
            *done = true;
        }
        Ok(self.writer)
    }
}

/// 寫入 CMS 的 OCTET STRING 內容。寫完後呼叫 `finish` 結束該欄位。
///
/// ```
/// use std::io::Write;
/// use tc_asn1::io::Asn1Writer;
/// use tc_asn1::EncodingOptions;
/// use tc_asn1_cms::{content::ContentType, stream::EncapsulatedContentInfoWriter};
/// let mut cursor = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
/// let mut info = EncapsulatedContentInfoWriter::new(&mut cursor)?;
/// info.write_content_type(&ContentType::DATA.oid())?;
/// let mut content = info.content()?;
/// content.write_all(b"hello")?;
/// content.finish()?;
/// info.finish()?;
/// let encoded = cursor.finish()?;
/// # Ok::<(), std::io::Error>(())
/// ```
pub struct CmsOctetWriter<'a, T: Asn1Write> {
    octets: Asn1OctetWriter<'a, T, [u8; SEGMENT_SIZE]>,
    done: &'a mut bool,
}

impl<T: Asn1Write> CmsOctetWriter<'_, T> {
    /// 寫出最後一段並結束 OCTET STRING。
    pub fn finish(self) -> io::Result<()> {
        self.octets.finish()?;
        *self.done = true;
        Ok(())
    }
}

impl<T: Asn1Write> Write for CmsOctetWriter<'_, T> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.octets.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.octets.flush()
    }
}

/// 以 BER 寫入 CMS 外層 ContentInfo。
///
/// ```
/// use tc_asn1::{Asn1Oid, EncodingOptions};
/// use tc_asn1::io::Asn1Writer;
/// use tc_asn1_cms::stream::ContentInfoWriter;
/// let mut cursor = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
/// let mut info = ContentInfoWriter::new(&mut cursor)?;
/// let oid: Asn1Oid = "1.2.840.113549.1.7.1".parse()?;
/// info.write_content_type(&oid)?;
/// info.finish()?;
/// let encoded = cursor.finish()?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct ContentInfoWriter<'a, T: Asn1Write + ?Sized>(Frame<'a, T>);

impl<'a, T: Asn1Write + ?Sized> ContentInfoWriter<'a, T> {
    /// 開啟 ContentInfo 的 SEQUENCE。
    pub fn new(writer: &'a mut T) -> io::Result<Self> {
        Ok(Self(Frame::new(writer, &[true, false])?))
    }

    /// 寫入內容型別。
    pub fn write_content_type(&mut self, content_type: &Asn1Oid) -> io::Result<()> {
        self.0.value(0, content_type)
    }

    /// 寫入一個完整的 ASN.1 內容值。
    pub fn write_content(&mut self, content: &impl Encode) -> io::Result<()> {
        self.0.value(1, &Explicit::new(&[0xa0], content))
    }

    /// 開啟 [0]，讓呼叫端寫入一個完整的 ASN.1 內容值。
    pub fn content(&mut self) -> io::Result<&mut T> {
        self.0.position(1)?;
        open(self.0.writer, 0xa0)?;
        self.0.explicit_open = true;
        Ok(self.0.writer)
    }

    /// 結束 ContentInfo。
    pub fn finish(self) -> io::Result<()> {
        self.0.finish()
    }
}

const SIGNED_DATA_WRITER_FIELDS: &[bool] = &[true, true, true, false, false, true];
/// 依欄位順序寫入 SignedData 的 BER 串流。
///
/// ```
/// use tc_asn1::{Asn1Integer, EncodingOptions};
/// use tc_asn1::io::Asn1Writer;
/// use tc_asn1_cms::stream::SignedDataWriter;
/// let mut cursor = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
/// let mut value = SignedDataWriter::new(&mut cursor)?;
/// value.write_version(&Asn1Integer::from(0))?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct SignedDataWriter<'a, T: Asn1Write + ?Sized>(Frame<'a, T>);

impl<'a, T: Asn1Write + ?Sized> SignedDataWriter<'a, T> {
    /// 開啟 SEQUENCE。
    pub fn new(writer: &'a mut T) -> io::Result<Self> {
        Ok(Self(Frame::new(writer, SIGNED_DATA_WRITER_FIELDS)?))
    }
    /// 寫入 `version`。
    pub fn write_version(&mut self, value: &Asn1Integer) -> io::Result<()> {
        self.0.value(0, value)
    }

    /// 寫入 `digest_algorithms`。
    pub fn write_digest_algorithms(
        &mut self,
        value: &Asn1SetOf<AlgorithmIdentifier>,
    ) -> io::Result<()> {
        self.0.value(1, &DerField(value))
    }

    /// 開啟 `encap_content_info` 子結構。
    pub fn encap_content_info(&mut self) -> io::Result<EncapsulatedContentInfoWriter<'_, T>> {
        Ok(EncapsulatedContentInfoWriter(
            self.0.child(2, ENCAPSULATED_CONTENT_INFO_WRITER_FIELDS)?,
        ))
    }

    /// 寫入 `certificates` 的 SET OF。
    pub fn write_certificates(&mut self, values: &[CertificateChoices]) -> io::Result<()> {
        let set = Asn1SetOf::new(values.to_vec());
        self.0.value(3, &DerField(&Implicit::new(&[0xa0], &set)))
    }

    /// 寫入 `crls` 的 SET OF。
    pub fn write_crls(&mut self, values: &[RevocationInfoChoice]) -> io::Result<()> {
        let set = Asn1SetOf::new(values.to_vec());
        self.0.tagged(4, 0xa1, &set)
    }

    /// 寫入 `signer_infos` 的 SET OF。
    pub fn write_signer_infos(&mut self, values: &[SignerInfo]) -> io::Result<()> {
        let set = Asn1SetOf::new(values.to_vec());
        self.0.value(5, &DerField(&set))
    }

    /// 檢查必填欄位並結束 SEQUENCE。
    pub fn finish(self) -> io::Result<()> {
        self.0.finish()
    }
}

const ENVELOPED_DATA_WRITER_FIELDS: &[bool] = &[true, false, true, true, false];
/// 依欄位順序寫入 EnvelopedData 的 BER 串流。
///
/// ```
/// use tc_asn1::{Asn1Integer, EncodingOptions};
/// use tc_asn1::io::Asn1Writer;
/// use tc_asn1_cms::stream::EnvelopedDataWriter;
/// let mut cursor = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
/// let mut value = EnvelopedDataWriter::new(&mut cursor)?;
/// value.write_version(&Asn1Integer::from(0))?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct EnvelopedDataWriter<'a, T: Asn1Write + ?Sized>(Frame<'a, T>);

impl<'a, T: Asn1Write + ?Sized> EnvelopedDataWriter<'a, T> {
    /// 開啟 SEQUENCE。
    pub fn new(writer: &'a mut T) -> io::Result<Self> {
        Ok(Self(Frame::new(writer, ENVELOPED_DATA_WRITER_FIELDS)?))
    }
    /// 寫入 `version`。
    pub fn write_version(&mut self, value: &Asn1Integer) -> io::Result<()> {
        self.0.value(0, value)
    }

    /// 寫入 `originator_info`。
    pub fn write_originator_info(&mut self, value: &OriginatorInfo) -> io::Result<()> {
        self.0.tagged(1, 0xa0, value)
    }

    /// 寫入 `recipient_infos` 的 SET OF。
    pub fn write_recipient_infos(&mut self, values: &[RecipientInfo]) -> io::Result<()> {
        let set = Asn1SetOf::new(values.to_vec());
        self.0.value(2, &DerField(&set))
    }

    /// 開啟 `encrypted_content_info` 子結構。
    pub fn encrypted_content_info(&mut self) -> io::Result<EncryptedContentInfoWriter<'_, T>> {
        Ok(EncryptedContentInfoWriter(
            self.0.child(3, ENCRYPTED_CONTENT_INFO_WRITER_FIELDS)?,
        ))
    }

    /// 寫入 `unprotected_attrs`。
    pub fn write_unprotected_attrs(&mut self, value: &Asn1SetOf<Attribute>) -> io::Result<()> {
        self.0.tagged(4, 0xa1, value)
    }

    /// 檢查必填欄位並結束 SEQUENCE。
    pub fn finish(self) -> io::Result<()> {
        self.0.finish()
    }
}

const ENCRYPTED_CONTENT_INFO_WRITER_FIELDS: &[bool] = &[true, true, false];
/// 依欄位順序寫入 EncryptedContentInfo 的 BER 串流。
///
/// ```
/// use tc_asn1::{Asn1Oid, EncodingOptions};
/// use tc_asn1::io::Asn1Writer;
/// use tc_asn1_cms::stream::EncryptedContentInfoWriter;
/// let mut cursor = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
/// let mut value = EncryptedContentInfoWriter::new(&mut cursor)?;
/// value.write_content_type(&"1.2.840.113549.1.7.1".parse::<Asn1Oid>()?)?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct EncryptedContentInfoWriter<'a, T: Asn1Write + ?Sized>(Frame<'a, T>);

impl<'a, T: Asn1Write + ?Sized> EncryptedContentInfoWriter<'a, T> {
    /// 開啟 SEQUENCE。
    pub fn new(writer: &'a mut T) -> io::Result<Self> {
        Ok(Self(Frame::new(
            writer,
            ENCRYPTED_CONTENT_INFO_WRITER_FIELDS,
        )?))
    }
    /// 寫入 `content_type`。
    pub fn write_content_type(&mut self, value: &Asn1Oid) -> io::Result<()> {
        self.0.value(0, value)
    }

    /// 寫入 `content_encryption_algorithm`。
    pub fn write_content_encryption_algorithm(
        &mut self,
        value: &AlgorithmIdentifier,
    ) -> io::Result<()> {
        self.0.value(1, value)
    }

    /// 開啟 `encrypted_content` 的分段內容。
    pub fn encrypted_content(&mut self) -> io::Result<CmsOctetWriter<'_, T>>
    where
        T: Sized,
    {
        self.0.octets(2, 0xa0, false)
    }

    /// 檢查必填欄位並結束 SEQUENCE。
    pub fn finish(self) -> io::Result<()> {
        self.0.finish()
    }
}

const ENCAPSULATED_CONTENT_INFO_WRITER_FIELDS: &[bool] = &[true, false];
/// 依欄位順序寫入 EncapsulatedContentInfo 的 BER 串流。
///
/// ```
/// use tc_asn1::{Asn1Oid, EncodingOptions};
/// use tc_asn1::io::Asn1Writer;
/// use tc_asn1_cms::stream::EncapsulatedContentInfoWriter;
/// let mut cursor = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
/// let mut value = EncapsulatedContentInfoWriter::new(&mut cursor)?;
/// value.write_content_type(&"1.2.840.113549.1.7.1".parse::<Asn1Oid>()?)?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct EncapsulatedContentInfoWriter<'a, T: Asn1Write + ?Sized>(Frame<'a, T>);

impl<'a, T: Asn1Write + ?Sized> EncapsulatedContentInfoWriter<'a, T> {
    /// 開啟 SEQUENCE。
    pub fn new(writer: &'a mut T) -> io::Result<Self> {
        Ok(Self(Frame::new(
            writer,
            ENCAPSULATED_CONTENT_INFO_WRITER_FIELDS,
        )?))
    }
    /// 寫入 `content_type`。
    pub fn write_content_type(&mut self, value: &Asn1Oid) -> io::Result<()> {
        self.0.value(0, value)
    }

    /// 開啟 `content` 的分段內容。
    pub fn content(&mut self) -> io::Result<CmsOctetWriter<'_, T>>
    where
        T: Sized,
    {
        self.0.octets(1, 0x24, true)
    }

    /// 檢查必填欄位並結束 SEQUENCE。
    pub fn finish(self) -> io::Result<()> {
        self.0.finish()
    }
}

const AUTH_ENVELOPED_DATA_WRITER_FIELDS: &[bool] = &[true, false, true, true, false, true, false];
/// 依欄位順序寫入 AuthEnvelopedData 的 BER 串流。
///
/// ```
/// use tc_asn1::{Asn1Integer, EncodingOptions};
/// use tc_asn1::io::Asn1Writer;
/// use tc_asn1_cms::stream::AuthEnvelopedDataWriter;
/// let mut cursor = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
/// let mut value = AuthEnvelopedDataWriter::new(&mut cursor)?;
/// value.write_version(&Asn1Integer::from(0))?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct AuthEnvelopedDataWriter<'a, T: Asn1Write + ?Sized>(Frame<'a, T>);

impl<'a, T: Asn1Write + ?Sized> AuthEnvelopedDataWriter<'a, T> {
    /// 開啟 SEQUENCE。
    pub fn new(writer: &'a mut T) -> io::Result<Self> {
        Ok(Self(Frame::new(writer, AUTH_ENVELOPED_DATA_WRITER_FIELDS)?))
    }
    /// 寫入 `version`。
    pub fn write_version(&mut self, value: &Asn1Integer) -> io::Result<()> {
        self.0.value(0, value)
    }

    /// 寫入 `originator_info`。
    pub fn write_originator_info(&mut self, value: &OriginatorInfo) -> io::Result<()> {
        self.0.tagged(1, 0xa0, value)
    }

    /// 寫入 `recipient_infos` 的 SET OF。
    pub fn write_recipient_infos(&mut self, values: &[RecipientInfo]) -> io::Result<()> {
        let set = Asn1SetOf::new(values.to_vec());
        self.0.value(2, &set)
    }

    /// 開啟 `auth_encrypted_content_info` 子結構。
    pub fn auth_encrypted_content_info(&mut self) -> io::Result<EncryptedContentInfoWriter<'_, T>> {
        Ok(EncryptedContentInfoWriter(
            self.0.child(3, ENCRYPTED_CONTENT_INFO_WRITER_FIELDS)?,
        ))
    }

    /// 寫入 `auth_attrs`。
    pub fn write_auth_attrs(&mut self, value: &Asn1SetOf<Attribute>) -> io::Result<()> {
        self.0.value(4, &DerField(&Implicit::new(&[0xa1], value)))
    }

    /// 寫入 `mac`。
    pub fn write_mac(&mut self, value: &Asn1OctetString) -> io::Result<()> {
        self.0.value(5, value)
    }

    /// 寫入 `unauth_attrs`。
    pub fn write_unauth_attrs(&mut self, value: &Asn1SetOf<Attribute>) -> io::Result<()> {
        self.0.tagged(6, 0xa2, value)
    }

    /// 檢查必填欄位並結束 SEQUENCE。
    pub fn finish(self) -> io::Result<()> {
        self.0.finish()
    }
}

const AUTHENTICATED_DATA_WRITER_FIELDS: &[bool] =
    &[true, false, true, true, false, true, false, true, false];
/// 依欄位順序寫入 AuthenticatedData 的 BER 串流。
///
/// ```
/// use tc_asn1::{Asn1Integer, EncodingOptions};
/// use tc_asn1::io::Asn1Writer;
/// use tc_asn1_cms::stream::AuthenticatedDataWriter;
/// let mut cursor = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
/// let mut value = AuthenticatedDataWriter::new(&mut cursor)?;
/// value.write_version(&Asn1Integer::from(0))?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct AuthenticatedDataWriter<'a, T: Asn1Write + ?Sized>(Frame<'a, T>);

impl<'a, T: Asn1Write + ?Sized> AuthenticatedDataWriter<'a, T> {
    /// 開啟 SEQUENCE。
    pub fn new(writer: &'a mut T) -> io::Result<Self> {
        Ok(Self(Frame::new(writer, AUTHENTICATED_DATA_WRITER_FIELDS)?))
    }
    /// 寫入 `version`。
    pub fn write_version(&mut self, value: &Asn1Integer) -> io::Result<()> {
        self.0.value(0, value)
    }

    /// 寫入 `originator_info`。
    pub fn write_originator_info(&mut self, value: &OriginatorInfo) -> io::Result<()> {
        self.0.tagged(1, 0xa0, value)
    }

    /// 寫入 `recipient_infos` 的 SET OF。
    pub fn write_recipient_infos(&mut self, values: &[RecipientInfo]) -> io::Result<()> {
        let set = Asn1SetOf::new(values.to_vec());
        self.0.value(2, &set)
    }

    /// 寫入 `mac_algorithm`。
    pub fn write_mac_algorithm(&mut self, value: &AlgorithmIdentifier) -> io::Result<()> {
        self.0.value(3, value)
    }

    /// 寫入 `digest_algorithm`。
    pub fn write_digest_algorithm(&mut self, value: &AlgorithmIdentifier) -> io::Result<()> {
        self.0.tagged(4, 0xa1, value)
    }

    /// 開啟 `encap_content_info` 子結構。
    pub fn encap_content_info(&mut self) -> io::Result<EncapsulatedContentInfoWriter<'_, T>> {
        Ok(EncapsulatedContentInfoWriter(
            self.0.child(5, ENCAPSULATED_CONTENT_INFO_WRITER_FIELDS)?,
        ))
    }

    /// 寫入 `auth_attrs`。
    pub fn write_auth_attrs(&mut self, value: &Asn1SetOf<Attribute>) -> io::Result<()> {
        self.0.value(6, &DerField(&Implicit::new(&[0xa2], value)))
    }

    /// 寫入 `mac`。
    pub fn write_mac(&mut self, value: &Asn1OctetString) -> io::Result<()> {
        self.0.value(7, value)
    }

    /// 寫入 `unauth_attrs`。
    pub fn write_unauth_attrs(&mut self, value: &Asn1SetOf<Attribute>) -> io::Result<()> {
        self.0.tagged(8, 0xa3, value)
    }

    /// 檢查必填欄位並結束 SEQUENCE。
    pub fn finish(self) -> io::Result<()> {
        self.0.finish()
    }
}

const COMPRESSED_DATA_WRITER_FIELDS: &[bool] = &[true, true, true];
/// 依欄位順序寫入 CompressedData 的 BER 串流。
///
/// ```
/// use tc_asn1::{Asn1Integer, EncodingOptions};
/// use tc_asn1::io::Asn1Writer;
/// use tc_asn1_cms::stream::CompressedDataWriter;
/// let mut cursor = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
/// let mut value = CompressedDataWriter::new(&mut cursor)?;
/// value.write_version(&Asn1Integer::from(0))?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct CompressedDataWriter<'a, T: Asn1Write + ?Sized>(Frame<'a, T>);

impl<'a, T: Asn1Write + ?Sized> CompressedDataWriter<'a, T> {
    /// 開啟 SEQUENCE。
    pub fn new(writer: &'a mut T) -> io::Result<Self> {
        Ok(Self(Frame::new(writer, COMPRESSED_DATA_WRITER_FIELDS)?))
    }
    /// 寫入 `version`。
    pub fn write_version(&mut self, value: &Asn1Integer) -> io::Result<()> {
        self.0.value(0, value)
    }

    /// 寫入 `compression_algorithm`。
    pub fn write_compression_algorithm(&mut self, value: &AlgorithmIdentifier) -> io::Result<()> {
        self.0.value(1, value)
    }

    /// 開啟 `encap_content_info` 子結構。
    pub fn encap_content_info(&mut self) -> io::Result<EncapsulatedContentInfoWriter<'_, T>> {
        Ok(EncapsulatedContentInfoWriter(
            self.0.child(2, ENCAPSULATED_CONTENT_INFO_WRITER_FIELDS)?,
        ))
    }

    /// 檢查必填欄位並結束 SEQUENCE。
    pub fn finish(self) -> io::Result<()> {
        self.0.finish()
    }
}

const TIME_STAMPED_DATA_WRITER_FIELDS: &[bool] = &[true, false, false, false, true];
/// 依欄位順序寫入 TimeStampedData 的 BER 串流。
///
/// ```
/// use tc_asn1::{Asn1Integer, EncodingOptions};
/// use tc_asn1::io::Asn1Writer;
/// use tc_asn1_cms::stream::TimeStampedDataWriter;
/// let mut cursor = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
/// let mut value = TimeStampedDataWriter::new(&mut cursor)?;
/// value.write_version(&Asn1Integer::from(0))?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct TimeStampedDataWriter<'a, T: Asn1Write + ?Sized>(Frame<'a, T>);

impl<'a, T: Asn1Write + ?Sized> TimeStampedDataWriter<'a, T> {
    /// 開啟 SEQUENCE。
    pub fn new(writer: &'a mut T) -> io::Result<Self> {
        Ok(Self(Frame::new(writer, TIME_STAMPED_DATA_WRITER_FIELDS)?))
    }
    /// 寫入 `version`。
    pub fn write_version(&mut self, value: &Asn1Integer) -> io::Result<()> {
        self.0.value(0, value)
    }

    /// 寫入 `data_uri`。
    pub fn write_data_uri(&mut self, value: &Asn1Ia5String) -> io::Result<()> {
        self.0.value(1, value)
    }

    /// 寫入 `meta_data`。
    pub fn write_meta_data(&mut self, value: &MetaData) -> io::Result<()> {
        self.0.value(2, value)
    }

    /// 開啟 `content` 的分段內容。
    pub fn content(&mut self) -> io::Result<CmsOctetWriter<'_, T>>
    where
        T: Sized,
    {
        self.0.octets(3, 0x24, false)
    }

    /// 寫入 `temporal_evidence`。
    pub fn write_temporal_evidence(&mut self, value: &Evidence) -> io::Result<()> {
        self.0.value(4, value)
    }

    /// 檢查必填欄位並結束 SEQUENCE。
    pub fn finish(self) -> io::Result<()> {
        self.0.finish()
    }
}

// CMS 的高層 writer 在 write 呼叫之間保存同一個 ASN.1 游標。每次寫出一組
// BER 分段時才借用游標，讓分段 writer 結束後能接著寫後面的 CMS 欄位。
struct OctetCursor<'a, T: Asn1Write + ?Sized>(&'a mut T);

impl<T: Asn1Write + ?Sized> Asn1Write for OctetCursor<'_, T> {
    fn options(&self) -> &EncodingOptions {
        self.0.options()
    }
    fn write_header(&mut self, tag: &[u8]) -> io::Result<()> {
        self.0.write_header(tag)
    }
    fn write_len(&mut self, length: Asn1Length) -> io::Result<()> {
        self.0.write_len(length)
    }
    fn write_body(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.0.write_body(bytes)
    }
    fn write_foot(&mut self) -> io::Result<()> {
        self.0.write_foot()
    }
    fn write_value<V: Encode + ?Sized>(&mut self, value: &V) -> io::Result<()> {
        self.0.write_value(value)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

struct OctetBody {
    pending: [u8; SEGMENT_SIZE],
    len: usize,
}

impl OctetBody {
    fn new() -> Self {
        Self {
            pending: [0; SEGMENT_SIZE],
            len: 0,
        }
    }

    fn write(&mut self, cursor: &mut (impl Asn1Write + ?Sized), bytes: &[u8]) -> io::Result<usize> {
        let mut rest = bytes;
        while !rest.is_empty() {
            let count = rest.len().min(SEGMENT_SIZE - self.len);
            self.pending[self.len..self.len + count].copy_from_slice(&rest[..count]);
            self.len += count;
            rest = &rest[count..];
            if self.len == SEGMENT_SIZE {
                self.write_pending(cursor)?;
            }
        }
        Ok(bytes.len())
    }

    fn write_pending(&mut self, cursor: &mut (impl Asn1Write + ?Sized)) -> io::Result<()> {
        if self.len != 0 {
            let mut cursor = OctetCursor(cursor);
            let mut group = Asn1OctetWriter::new(&mut cursor, &[0x24], [0; SEGMENT_SIZE])?;
            group.write_all(&self.pending[..self.len])?;
            group.finish()?;
            self.len = 0;
        }
        Ok(())
    }

    fn finish(mut self, cursor: &mut (impl Asn1Write + ?Sized)) -> io::Result<()> {
        self.write_pending(cursor)?;
        cursor.write_foot()
    }
}

fn message_content<'a, T: Asn1Write + ?Sized>(
    cursor: &'a mut T,
    oid: &Asn1Oid,
) -> io::Result<&'a mut T> {
    let mut wrapper = ContentInfoWriter::new(cursor)?;
    wrapper.write_content_type(oid)?;
    wrapper.content()?;
    Ok(wrapper.0.writer)
}

fn finish_message(cursor: &mut (impl Asn1Write + ?Sized)) -> io::Result<()> {
    cursor.write_foot()?;
    cursor.write_foot()?;
    cursor.flush()
}

/// 借用游標並依序寫出一份帶 ContentInfo 外層的 SignedData。
///
/// ```
/// use std::io::Write;
/// use tc_asn1::io::Asn1Writer;
/// use tc_asn1::{Asn1SetOf, EncodingOptions};
/// use tc_asn1_cms::{content::ContentType, stream::SignedDataMessageWriter};
/// let mut cursor = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
/// let mut message = SignedDataMessageWriter::new(
///     &mut cursor, &1.into(), &Asn1SetOf::new(Vec::new()), &ContentType::DATA.oid(), false,
/// )?;
/// message.write_all(b"detached content")?;
/// message.finish(&[], &[])?;
/// let encoded = cursor.finish()?;
/// # Ok::<(), std::io::Error>(())
/// ```
pub struct SignedDataMessageWriter<'a, T: Asn1Write + ?Sized> {
    signed: SignedDataWriter<'a, T>,
    content: Option<OctetBody>,
}

impl<'a, T: Asn1Write + ?Sized> SignedDataMessageWriter<'a, T> {
    /// 寫出前置欄位並準備接收內容。detached 模式略過內容封裝。
    pub fn new(
        writer: &'a mut T,
        version: &Asn1Integer,
        algorithms: &Asn1SetOf<AlgorithmIdentifier>,
        content_type: &Asn1Oid,
        encapsulate: bool,
    ) -> io::Result<Self> {
        let cursor = message_content(writer, &ContentType::SIGNED_DATA.oid())?;
        let mut signed = SignedDataWriter::new(cursor)?;
        signed.write_version(version)?;
        signed.write_digest_algorithms(algorithms)?;
        signed.0.position(2)?;
        let mut encap = EncapsulatedContentInfoWriter::new(signed.0.writer)?;
        encap.write_content_type(content_type)?;
        let content = if encapsulate {
            open(encap.0.writer, 0xa0)?;
            open(encap.0.writer, 0x24)?;
            Some(OctetBody::new())
        } else {
            encap.finish()?;
            None
        };
        Ok(Self { signed, content })
    }

    /// 結束內容並寫出憑證、簽署者和外層結尾。
    pub fn finish(
        mut self,
        certificates: &[CertificateChoices],
        signers: &[SignerInfo],
    ) -> io::Result<()> {
        if let Some(content) = self.content.take() {
            content.finish(self.signed.0.writer)?;
            self.signed.0.writer.write_foot()?;
            self.signed.0.writer.write_foot()?;
        }
        if !certificates.is_empty() {
            self.signed.write_certificates(certificates)?;
        }
        self.signed.write_signer_infos(signers)?;
        let cursor = self.signed.0.finish_into_writer()?;
        finish_message(cursor)
    }
}

impl<T: Asn1Write + ?Sized> Write for SignedDataMessageWriter<'_, T> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match &mut self.content {
            Some(content) => content.write(self.signed.0.writer, bytes),
            None => Ok(bytes.len()),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.signed.0.writer.flush()
    }
}

/// 借用游標並依序寫出一份帶 ContentInfo 外層的 EnvelopedData。
///
/// ```no_run
/// use std::io::Write;
/// use tc_asn1::io::Asn1Writer;
/// use tc_asn1::EncodingOptions;
/// use tc_asn1_cms::{content::EnvelopedData, stream::EnvelopedDataMessageWriter};
/// # fn write_message(fixture: &EnvelopedData, ciphertext: &[u8]) -> std::io::Result<Vec<u8>> {
/// let mut cursor = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
/// let info = fixture.encrypted_content_info();
/// let mut message = EnvelopedDataMessageWriter::new(
///     &mut cursor, &fixture.version(), fixture.recipient_infos(),
///     info.content_type(), info.content_encryption_algorithm(),
/// )?;
/// message.write_all(ciphertext)?;
/// message.finish()?;
/// let encoded = cursor.finish()?;
/// # Ok(encoded)
/// # }
/// ```
pub struct EnvelopedDataMessageWriter<'a, T: Asn1Write + ?Sized> {
    enveloped: EnvelopedDataWriter<'a, T>,
    content: OctetBody,
}

impl<'a, T: Asn1Write + ?Sized> EnvelopedDataMessageWriter<'a, T> {
    /// 寫出收件人和內容演算法，準備接收密文。
    pub fn new(
        writer: &'a mut T,
        version: &Asn1Integer,
        recipients: &[RecipientInfo],
        content_type: &Asn1Oid,
        algorithm: &AlgorithmIdentifier,
    ) -> io::Result<Self> {
        let cursor = message_content(writer, &ContentType::ENVELOPED_DATA.oid())?;
        let mut enveloped = EnvelopedDataWriter::new(cursor)?;
        enveloped.write_version(version)?;
        enveloped.write_recipient_infos(recipients)?;
        enveloped.0.position(3)?;
        let mut info = EncryptedContentInfoWriter::new(enveloped.0.writer)?;
        info.write_content_type(content_type)?;
        info.write_content_encryption_algorithm(algorithm)?;
        open(info.0.writer, 0xa0)?;
        Ok(Self {
            enveloped,
            content: OctetBody::new(),
        })
    }

    /// 結束密文與外層結構。
    pub fn finish(self) -> io::Result<()> {
        self.content.finish(self.enveloped.0.writer)?;
        self.enveloped.0.writer.write_foot()?;
        let cursor = self.enveloped.0.finish_into_writer()?;
        finish_message(cursor)
    }
}

impl<T: Asn1Write + ?Sized> Write for EnvelopedDataMessageWriter<'_, T> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.content.write(self.enveloped.0.writer, bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.enveloped.0.writer.flush()
    }
}
