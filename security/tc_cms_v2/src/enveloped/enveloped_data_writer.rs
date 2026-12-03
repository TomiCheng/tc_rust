use std::io::{self, Write};

use tc_algo_v2::cipher::{Cipher, CipherDirection};
use tc_algo_v2::params::cipher::KeyWithIvOwned;
use tc_asn1_cms_v2::content::ContentType;
use tc_asn1_cms_v2::content::{EncryptedContentInfo, EnvelopedData};
use tc_asn1_cms_v2::io::EnvelopedDataWriter as Asn1EnvelopedDataWriter;
use tc_asn1_v2::io::Asn1OctetWriter;
use tc_asn1_v2::{Asn1Integer, Asn1Object, Asn1OctetString, Asn1Oid, Asn1SetOf, EncodingOptions};

use crate::stream::{begin_content, end_content, stream_error};

type EnvelopedDataWriterState<'a, 'out> =
    Asn1EnvelopedDataWriter<'static, &'out mut dyn Write, &'a mut CmsStreamOutput<'out>>;
use tc_asn1_cms_v2::recipient::RecipientInfo;
use tc_asn1_x509_v2::alg::AlgorithmIdentifier;
use tc_zeroize::Zeroizing;

use crate::algorithms::content_key_length;
use crate::default_cms_operator::DefaultCmsOperator;
use crate::enveloped::{CmsEnvelopedDataGenerator, random};
use crate::{CmsError, CmsStreamOutput};

// BC 的 CmsEnvelopedDataStreamGenerator.Open 給的串流：收件人在 open 時就寫出，寫進來的內容邊
// 加密邊以 BER 不定長度分段寫出，finish 時寫出最後的區塊並收尾。沒有呼叫 finish 就丟掉，輸出是
// 不完整的
pub struct EnvelopedDataWriter<'a, 'out> {
    output: EnvelopedDataWriterState<'a, 'out>,
    cipher: Box<dyn Cipher>,
}

impl<'a, 'out> EnvelopedDataWriter<'a, 'out> {
    pub(crate) fn open(
        oper: &DefaultCmsOperator,
        generator: &CmsEnvelopedDataGenerator,
        output: &'a mut CmsStreamOutput<'out>,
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

        begin_content(output, &ContentType::ENVELOPED_DATA.oid()).map_err(stream_error)?;
        let mut output = Asn1EnvelopedDataWriter::new(output, &EncodingOptions::BER);
        open_content(
            &mut output,
            &version,
            &recipients,
            &generator.content_type,
            &algorithm,
        )
        .map_err(stream_error)?;
        Ok(Self { output, cipher })
    }

    /// 加密最後一個區塊並結束 CMS 訊息。
    pub fn finish(mut self) -> Result<(), CmsError> {
        let last = self.cipher.finalize()?;
        self.octets()?.write_all(&last)?;
        end_content(self.output.finish().map_err(stream_error)?).map_err(stream_error)
    }

    fn octets(
        &mut self,
    ) -> io::Result<&mut Asn1OctetWriter<&'out mut dyn Write, &'a mut CmsStreamOutput<'out>>> {
        self.output.encrypted_content_info()?.encrypted_content()
    }
}

impl Write for EnvelopedDataWriter<'_, '_> {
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
    output: &mut EnvelopedDataWriterState<'_, '_>,
    version: &Asn1Integer,
    recipients: &[RecipientInfo],
    content_type: &Asn1Oid,
    algorithm: &AlgorithmIdentifier,
) -> io::Result<()> {
    output.init()?;
    output.write_version(version)?;
    output.write_recipient_infos(&Asn1SetOf::new(recipients.to_vec()))?;
    let info = output.encrypted_content_info()?;
    info.write_content_type(content_type)?;
    info.write_content_encryption_algorithm(algorithm)?;
    info.encrypted_content()?;
    Ok(())
}
