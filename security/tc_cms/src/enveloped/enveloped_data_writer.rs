use std::io::{self, Write};

use tc_algo::cipher::{Cipher, CipherDirection};
use tc_algo::params::cipher::KeyWithIvOwned;
use tc_asn1::{Asn1Integer, Asn1Object, Asn1OctetString, Asn1Oid};
use tc_asn1_cms::content::ContentType;
use tc_asn1_cms::content::{EncryptedContentInfo, EnvelopedData};
use tc_asn1_cms::io::{Asn1OctetWriter, ContentInfoWriter};
use tc_asn1_cms::recipient::RecipientInfo;
use tc_asn1_x509::alg::AlgorithmIdentifier;
use tc_zeroize::Zeroizing;

use crate::algorithms::content_key_length;
use crate::default_cms_operator::DefaultCmsOperator;
use crate::enveloped::{CmsEnvelopedDataGenerator, random};
use crate::{CmsError, CmsStreamOutput};

// BC 的 CmsEnvelopedDataStreamGenerator.Open 給的串流：收件人在 open 時就寫出，寫進來的內容邊
// 加密邊以 BER 不定長度分段寫出，finish 時寫出最後的區塊並收尾。沒有呼叫 finish 就丟掉，輸出是
// 不完整的
pub struct EnvelopedDataWriter<'a> {
    output: ContentInfoWriter<'a, dyn CmsStreamOutput + 'a>,
    cipher: Box<dyn Cipher>,
}

impl<'a> EnvelopedDataWriter<'a> {
    pub(crate) fn open(
        oper: &DefaultCmsOperator,
        generator: &CmsEnvelopedDataGenerator,
        output: &'a mut dyn CmsStreamOutput,
        encryption: &Asn1Oid,
    ) -> Result<Self, CmsError> {
        let key = Zeroizing::new(random(content_key_length(encryption)?));
        let mut cipher = oper.algo.cipher().get_by_oid(encryption)?;
        let iv = random(cipher.block_size());
        cipher.init(
            CipherDirection::Encrypt,
            &KeyWithIvOwned::new(key.to_vec(), iv.clone()),
        )?;

        let mut recipients = Vec::new();
        for recipient in &generator.recipients {
            recipients.push(recipient.generate(oper.algo.as_ref(), oper.x509.as_ref(), &key)?);
        }
        let algorithm = AlgorithmIdentifier::with_parameters(
            encryption.clone(),
            Asn1Object::OctetString(Asn1OctetString::new(&iv)),
        );
        // 版本依收件人而定，以一份沒有內容的 EnvelopedData 算出
        let version: Asn1Integer = EnvelopedData::new(
            recipients.clone(),
            EncryptedContentInfo::new(generator.content_type.clone(), algorithm.clone()),
        )
        .version();

        let mut output = ContentInfoWriter::new(output);
        open_content(
            &mut output,
            &version,
            &recipients,
            &generator.content_type,
            &algorithm,
        )
        .map_err(CmsError::Io)?;
        Ok(Self { output, cipher })
    }

    /// 加密最後一個區塊並結束 CMS 訊息。
    pub fn finish(mut self) -> Result<(), CmsError> {
        let last = self.cipher.finalize()?;
        self.close(&last).map_err(CmsError::Io)
    }

    fn octets(&mut self) -> io::Result<&mut Asn1OctetWriter<'a, dyn CmsStreamOutput + 'a>> {
        self.output
            .content_enveloped_data()?
            .encrypted_content_info()?
            .content_octet()
    }

    fn close(&mut self, last: &[u8]) -> io::Result<()> {
        let octets = self.octets()?;
        octets.write_all(last)?;
        octets.end()?;
        let enveloped = self.output.content_enveloped_data()?;
        enveloped.encrypted_content_info()?.end()?;
        enveloped.end()?;
        self.output.end()
    }
}

impl Write for EnvelopedDataWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let encrypted = self.cipher.update(buf).map_err(io::Error::other)?;
        self.octets()?.write_all(&encrypted)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.octets()?.flush()
    }
}

// 收件人與演算法寫在密文之前，最後開啟 encryptedContent 等內容寫入
fn open_content(
    output: &mut ContentInfoWriter<'_, dyn CmsStreamOutput + '_>,
    version: &Asn1Integer,
    recipients: &[RecipientInfo],
    content_type: &Asn1Oid,
    algorithm: &AlgorithmIdentifier,
) -> io::Result<()> {
    output.begin()?;
    output.write_content_type(&ContentType::ENVELOPED_DATA.oid())?;
    let enveloped = output.content_enveloped_data()?;
    enveloped.begin()?;
    enveloped.write_version(version)?;
    for recipient in recipients {
        enveloped.write_recipient_info(recipient)?;
    }
    let info = enveloped.encrypted_content_info()?;
    info.begin()?;
    info.write_content_type(content_type)?;
    info.write_content_encryption_algorithm(algorithm)?;
    info.content_octet()?;
    Ok(())
}
