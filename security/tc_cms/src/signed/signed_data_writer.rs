use std::io::{self, Write};

use tc_algo::Algo;
use tc_algo::digest::Digest;
use tc_asn1::{Asn1Integer, Asn1Oid};
use tc_asn1_cms::content::{CertificateChoices, ContentType};
use tc_asn1_cms::signed::{SignerIdentifier, SignerInfo};
use tc_asn1_x509::alg::AlgorithmIdentifier;
use tc_x509::operator::{BlockResult, StreamCalculator};

use crate::signed::CmsSignedDataGenerator;
use crate::signed::default_signed_data_provider::{finish_signer_info, sign_digest};
use crate::{CmsError, CmsStreamOutput};
use tc_asn1_cms::io::{ContentInfoWriter, EncapsulatedContentInfoWriter};

type Calculator = Box<dyn StreamCalculator<Box<dyn BlockResult>>>;

// BC 的 CmsSignedDataStreamGenerator.Open 給的串流：寫進來的內容邊算摘要，封裝時以 BER 不定長度
// 分段寫出，finish 時寫出簽署者並收尾。沒有呼叫 finish 就丟掉，輸出是不完整的
pub struct SignedDataWriter<'a> {
    output: ContentInfoWriter<'a, dyn CmsStreamOutput + 'a>,
    encapsulate: bool,
    generator: &'a CmsSignedDataGenerator,
    digests: Vec<(Asn1Oid, Box<dyn Digest>)>,
    // 不帶 signed attributes 的簽署者直接簽內容，依簽署者的順序
    direct: Vec<Option<Calculator>>,
}

impl<'a> SignedDataWriter<'a> {
    pub(crate) fn open(
        algo: &dyn Algo,
        generator: &'a CmsSignedDataGenerator,
        output: &'a mut dyn CmsStreamOutput,
        encapsulate: bool,
    ) -> Result<Self, CmsError> {
        let mut digests: Vec<(Asn1Oid, Box<dyn Digest>)> = Vec::new();
        let mut direct = Vec::new();
        for signer in &generator.signers {
            let oid = signer.digest_algorithm.algorithm();
            if !digests.iter().any(|(known, _)| known == oid) {
                digests.push((oid.clone(), algo.digest().get_by_oid(oid)?));
            }
            direct.push(if signer.signed_attributes {
                None
            } else {
                Some(signer.factory.create_calculator()?)
            });
        }

        let algorithms: Vec<_> = generator
            .signers
            .iter()
            .map(|signer| signer.digest_algorithm.clone())
            .fold(Vec::new(), |mut unique, algorithm| {
                if !unique.contains(&algorithm) {
                    unique.push(algorithm);
                }
                unique
            });
        let mut output = ContentInfoWriter::new(output);
        open_content(
            &mut output,
            &Asn1Integer::from(version(generator)),
            &algorithms,
            &generator.content_type,
            encapsulate,
        )
        .map_err(CmsError::Io)?;

        Ok(Self {
            output,
            encapsulate,
            generator,
            digests,
            direct,
        })
    }

    /// 寫出憑證、簽署者並結束 CMS 訊息。
    pub fn finish(mut self) -> Result<(), CmsError> {
        let certificates: Vec<_> = self
            .generator
            .certificates
            .iter()
            .map(|certificate| CertificateChoices::Certificate(certificate.certificate().clone()))
            .collect();
        let mut computed = Vec::new();
        for (oid, digest) in &mut self.digests {
            computed.push((oid.clone(), digest.finalize()?));
        }
        let mut signer_infos = Vec::new();
        for (signer, direct) in self.generator.signers.iter().zip(self.direct.iter_mut()) {
            let info = match direct.take() {
                Some(calculator) => {
                    finish_signer_info(signer, None, calculator.result().collect()?)?
                }
                None => {
                    let digest = computed
                        .iter()
                        .find(|(oid, _)| oid == signer.digest_algorithm.algorithm())
                        .map(|(_, digest)| digest.as_slice())
                        .unwrap_or_default();
                    sign_digest(signer, Some(&self.generator.content_type), digest)?
                }
            };
            signer_infos.push(info);
        }
        self.close(&certificates, &signer_infos)
            .map_err(CmsError::Io)
    }

    fn encap(
        &mut self,
    ) -> io::Result<&mut EncapsulatedContentInfoWriter<'a, dyn CmsStreamOutput + 'a>> {
        self.output.content_signed_data()?.encap_content_info()
    }

    fn close(
        &mut self,
        certificates: &[CertificateChoices],
        signer_infos: &[SignerInfo],
    ) -> io::Result<()> {
        let encapsulate = self.encapsulate;
        let encap = self.encap()?;
        if encapsulate {
            encap.content_octet()?.end()?;
        }
        encap.end()?;
        let signed = self.output.content_signed_data()?;
        for certificate in certificates {
            signed.write_certificate(certificate)?;
        }
        for signer_info in signer_infos {
            signed.write_signer_info(signer_info)?;
        }
        signed.end()?;
        self.output.end()
    }
}

impl Write for SignedDataWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        for (_, digest) in &mut self.digests {
            digest.try_update(buf).map_err(io::Error::other)?;
        }
        for calculator in self.direct.iter_mut().flatten() {
            calculator.write_all(buf)?;
        }
        if self.encapsulate {
            self.encap()?.content_octet()?.write_all(buf)?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.encapsulate {
            self.encap()?.content_octet()?.flush()?;
        }
        Ok(())
    }
}

// RFC 5652 §5.1：有以 subjectKeyIdentifier 識別的簽署者，或內容不是 id-data 時是 3，否則是 1
fn version(generator: &CmsSignedDataGenerator) -> u64 {
    let key_identifier = generator
        .signers
        .iter()
        .any(|signer| matches!(signer.sid, SignerIdentifier::SubjectKeyIdentifier(_)));
    if key_identifier || ContentType::DATA != generator.content_type {
        3
    } else {
        1
    }
}

// 摘要演算法與內容型別寫在內容之前；封裝時開啟 eContent 等內容寫入
fn open_content(
    output: &mut ContentInfoWriter<'_, dyn CmsStreamOutput + '_>,
    version: &Asn1Integer,
    algorithms: &[AlgorithmIdentifier],
    content_type: &Asn1Oid,
    encapsulate: bool,
) -> io::Result<()> {
    output.begin()?;
    output.write_content_type(&ContentType::SIGNED_DATA.oid())?;
    let signed = output.content_signed_data()?;
    signed.begin()?;
    signed.write_version(version)?;
    signed.write_digest_algorithms(algorithms)?;
    let encap = signed.encap_content_info()?;
    encap.begin()?;
    encap.write_content_type(content_type)?;
    if encapsulate {
        encap.content_octet()?;
    }
    Ok(())
}
