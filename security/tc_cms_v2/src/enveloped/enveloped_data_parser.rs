use std::io::{self, BufReader, Read, Write};

use tc_algo_v2::Params;
use tc_algo_v2::cipher::{Cipher, CipherDirection};
use tc_asn1_cms_v2::content::ContentType;
use tc_asn1_cms_v2::io::EnvelopedDataReader;
use tc_asn1_v2::{Asn1Reader, DecodingContext};

use crate::CmsError;
use crate::default_cms_operator::DefaultCmsOperator;
use crate::enveloped::RecipientInformation;
use crate::enveloped::default_enveloped_data_provider::content_params;
use crate::stream::{finish_content, options, read_content, stream_error};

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
    let options = options();
    let mut context = DecodingContext::new(options.clone());
    let mut cursor = Asn1Reader::new(BufReader::new(input), options);
    read_content(
        &mut cursor,
        &mut context,
        &ContentType::ENVELOPED_DATA.oid(),
    )?;
    let mut enveloped = EnvelopedDataReader::new(&mut cursor, &context);
    enveloped.init().map_err(stream_error)?;
    enveloped.read_version(&mut context).map_err(stream_error)?;
    enveloped
        .read_originator_info(&mut context)
        .map_err(stream_error)?;
    let recipient = enveloped
        .read_recipient_infos(&mut context)
        .map_err(stream_error)?
        .into_members()
        .into_iter()
        .map(RecipientInformation::new)
        .find(|recipient| select(recipient))
        .ok_or(CmsError::WrongRecipientKey)?;
    let content_key = oper.content_key(&recipient, key)?;

    let info = enveloped.encrypted_content_info().map_err(stream_error)?;
    info.read_content_type(&mut context).map_err(stream_error)?;
    let algorithm = info
        .read_content_encryption_algorithm(&mut context)
        .map_err(stream_error)?;
    let mut cipher = oper.algo.cipher().get_by_oid(algorithm.algorithm())?;
    cipher.init(
        CipherDirection::Decrypt,
        content_params(&algorithm, &content_key)?.as_ref(),
    )?;
    let octets = info
        .encrypted_content()
        .map_err(stream_error)?
        .ok_or(CmsError::MissingContent)?;
    {
        let mut sink = DecryptingSink {
            cipher: &mut cipher,
            output: &mut *output,
        };
        io::copy(octets, &mut sink).map_err(stream_error)?;
    }
    enveloped
        .read_unprotected_attrs(&mut context)
        .map_err(stream_error)?;
    finish_content(enveloped.finish().map_err(stream_error)?)?;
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
