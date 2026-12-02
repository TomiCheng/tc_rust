use std::io::{self, BufReader, Read, Write};

use tc_algo::Algo;
use tc_algo::digest::Digest;
use tc_asn1::Asn1Oid;
use tc_asn1::io::Asn1Reader;
use tc_asn1_cms::content::{ContentInfo, ContentType, SignedData};
use tc_asn1_cms::io::{Asn1PeekReader, ContentInfoReader};

use crate::CmsError;
use crate::signed::CmsSignedData;
use crate::stream::options;

// BC 的 CmsSignedDataParser：內容邊讀邊寫到 content 並算摘要，其餘的小欄位讀進記憶體。給出的
// CmsSignedData 沒有內容，帶著算好的摘要，verify 由摘要驗證；不帶 signed attributes 的簽署者
// 要整份內容，驗證時是 MissingContent。detached 時內容從 detached 讀
pub(crate) fn parse(
    algo: &dyn Algo,
    input: &mut dyn Read,
    content: &mut dyn Write,
    detached: Option<&mut dyn Read>,
) -> Result<CmsSignedData, CmsError> {
    let mut cursor = Asn1PeekReader::new(Asn1Reader::new(BufReader::new(input), options()));

    let mut wrapper = ContentInfoReader::new(&mut cursor);
    wrapper.begin().map_err(CmsError::Io)?;
    if ContentType::SIGNED_DATA != wrapper.content_type().map_err(CmsError::Io)?
        || !wrapper.has_content().map_err(CmsError::Io)?
    {
        return Err(CmsError::UnexpectedContentType);
    }
    let signed = wrapper.content_signed_data().map_err(CmsError::Io)?;
    signed.begin().map_err(CmsError::Io)?;
    let version = signed.read_version().map_err(CmsError::Io)?;
    let algorithms = signed.read_digest_algorithms().map_err(CmsError::Io)?;
    let mut digests = Vec::new();
    for algorithm in &algorithms {
        let oid = algorithm.algorithm();
        if !digests
            .iter()
            .any(|(known, _): &(Asn1Oid, Box<dyn Digest>)| known == oid)
        {
            digests.push((oid.clone(), algo.digest().get_by_oid(oid)?));
        }
    }

    let encapsulated = {
        let encapsulated = signed.encap_content_info().map_err(CmsError::Io)?;
        encapsulated.begin().map_err(CmsError::Io)?;
        let oid = encapsulated.content_type().map_err(CmsError::Io)?;
        let mut sink = DigestingSink {
            digests: &mut digests,
            content,
        };
        if encapsulated.has_content().map_err(CmsError::Io)? {
            let octets = encapsulated.content_octet().map_err(CmsError::Io)?;
            io::copy(octets, &mut sink).map_err(CmsError::Io)?;
            octets.end().map_err(CmsError::Io)?;
        }
        if let Some(detached) = detached {
            io::copy(detached, &mut sink).map_err(CmsError::Io)?;
        }
        encapsulated.end().map_err(CmsError::Io)?;
        ContentInfo::new(oid)
    };

    let mut certificates = Vec::new();
    while let Some(certificate) = signed.next_certificate().map_err(CmsError::Io)? {
        certificates.push(certificate);
    }
    let mut crls = Vec::new();
    while let Some(crl) = signed.next_crl().map_err(CmsError::Io)? {
        crls.push(crl);
    }
    let mut signers = Vec::new();
    while let Some(signer) = signed.next_signer_info().map_err(CmsError::Io)? {
        signers.push(signer);
    }
    signed.end().map_err(CmsError::Io)?;
    wrapper.end().map_err(CmsError::Io)?;

    let mut signed_data = SignedData::new(algorithms, encapsulated, signers).with_version(version);
    if !certificates.is_empty() {
        signed_data = signed_data.with_certificates(certificates);
    }
    if !crls.is_empty() {
        signed_data = signed_data.with_crls(crls);
    }

    let mut computed = Vec::new();
    for (oid, mut digest) in digests {
        computed.push((oid, digest.finalize()?));
    }
    Ok(CmsSignedData::with_digests(signed_data, computed))
}

struct DigestingSink<'a> {
    digests: &'a mut Vec<(Asn1Oid, Box<dyn Digest>)>,
    content: &'a mut dyn Write,
}

impl Write for DigestingSink<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        for (_, digest) in self.digests.iter_mut() {
            digest.try_update(buf).map_err(io::Error::other)?;
        }
        self.content.write_all(buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.content.flush()
    }
}
