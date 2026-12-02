use std::io::{self, BufReader, Read, Write};

use tc_algo::Params;
use tc_algo::cipher::{Cipher, CipherDirection};
use tc_asn1::io::Asn1Reader;
use tc_asn1_cms::content::ContentType;
use tc_asn1_cms::io::{Asn1PeekReader, ContentInfoReader};

use crate::CmsError;
use crate::default_cms_operator::DefaultCmsOperator;
use crate::enveloped::RecipientInformation;
use crate::enveloped::default_enveloped_data_provider::content_params;
use crate::stream::options;

// BC 的 CmsEnvelopedDataParser 加 GetContentStream：收件人在密文之前，先讀進來，交給 select 挑出
// 第一個符合的，以 key 取回內容金鑰，接著密文邊讀邊解密寫到 output。內容不整份放進記憶體；padding
// 錯誤在最後才知道，那時之前的明文已經寫出，CBC 也不驗證密文，所以 output 要等成功才能信任
pub(crate) fn decrypt(
    oper: &DefaultCmsOperator,
    input: &mut dyn Read,
    select: &dyn Fn(&RecipientInformation) -> bool,
    key: &dyn Params,
    output: &mut dyn Write,
) -> Result<(), CmsError> {
    let mut cursor = Asn1PeekReader::new(Asn1Reader::new(BufReader::new(input), options()));
    let mut wrapper = ContentInfoReader::new(&mut cursor);
    wrapper.begin().map_err(CmsError::Io)?;
    if ContentType::ENVELOPED_DATA != wrapper.content_type().map_err(CmsError::Io)?
        || !wrapper.has_content().map_err(CmsError::Io)?
    {
        return Err(CmsError::UnexpectedContentType);
    }
    let enveloped = wrapper.content_enveloped_data().map_err(CmsError::Io)?;
    enveloped.begin().map_err(CmsError::Io)?;
    enveloped.read_version().map_err(CmsError::Io)?;
    enveloped.read_originator_info().map_err(CmsError::Io)?;
    let mut recipient = None;
    while let Some(info) = enveloped.next_recipient_info().map_err(CmsError::Io)? {
        if recipient.is_none() {
            let info = RecipientInformation::new(info);
            if select(&info) {
                recipient = Some(info);
            }
        }
    }
    let recipient = recipient.ok_or(CmsError::WrongRecipientKey)?;
    let content_key = oper.content_key(&recipient, key)?;

    let info = enveloped.encrypted_content_info().map_err(CmsError::Io)?;
    info.begin().map_err(CmsError::Io)?;
    info.content_type().map_err(CmsError::Io)?;
    let algorithm = info
        .read_content_encryption_algorithm()
        .map_err(CmsError::Io)?;
    let mut cipher = oper.algo.cipher().get_by_oid(algorithm.algorithm())?;
    cipher.init(
        CipherDirection::Decrypt,
        content_params(&algorithm, &content_key)?.as_ref(),
    )?;
    if !info.has_content().map_err(octet_error)? {
        return Err(CmsError::MissingContent);
    }
    {
        let mut sink = DecryptingSink {
            cipher: &mut cipher,
            output: &mut *output,
        };
        let octets = info.content_octet().map_err(octet_error)?;
        io::copy(octets, &mut sink).map_err(octet_error)?;
        octets.end().map_err(octet_error)?;
    }
    info.end().map_err(CmsError::Io)?;
    enveloped.read_unprotected_attrs().map_err(CmsError::Io)?;
    enveloped.end().map_err(CmsError::Io)?;
    wrapper.end().map_err(CmsError::Io)?;
    let last = cipher.finalize()?;
    output.write_all(&last).map_err(CmsError::Io)?;
    output.flush().map_err(CmsError::Io)
}

struct DecryptingSink<'a> {
    cipher: &'a mut Box<dyn Cipher>,
    output: &'a mut dyn Write,
}

impl Write for DecryptingSink<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let decrypted = self.cipher.update(buf).map_err(io::Error::other)?;
        self.output.write_all(&decrypted)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }
}

// 維持錯誤型別，讓子 OCTET STRING 的錯誤標籤沿用既有的 ASN.1 錯誤。
fn octet_error(error: io::Error) -> CmsError {
    if error
        .get_ref()
        .and_then(|source| source.downcast_ref::<tc_asn1::Asn1Error>())
        == Some(&tc_asn1::Asn1Error::UnexpectedTag)
    {
        tc_asn1::Asn1Error::UnexpectedTag.into()
    } else {
        CmsError::Io(error)
    }
}
