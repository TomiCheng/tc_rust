use std::io::{self, BufReader, Read, Write};

use tc_algo_v2::Algo;
use tc_algo_v2::digest::Digest;
use tc_asn1_cms_v2::content::{ContentInfo, ContentType, SignedData};
use tc_asn1_cms_v2::io::SignedDataReader;
use tc_asn1_v2::Asn1Oid;
use tc_asn1_v2::{Asn1Reader, DecodingContext};

use crate::CmsError;
use crate::signed::CmsSignedData;
use crate::stream::{finish_content, options, read_content, stream_error};

// BC 的 CmsSignedDataParser：內容邊讀邊寫到 content 並算摘要，其餘的小欄位讀進記憶體。給出的
// CmsSignedData 沒有內容，帶著算好的摘要，verify 由摘要驗證；不帶 signed attributes 的簽署者
// 要整份內容，驗證時是 MissingContent。detached 時內容從 detached 讀
pub(crate) fn parse(
    algo: &dyn Algo,
    input: &mut dyn Read,
    content: &mut dyn Write,
    detached: Option<&mut dyn Read>,
) -> Result<CmsSignedData, CmsError> {
    let options = options();
    let mut context = DecodingContext::new(options.clone());
    let mut cursor = Asn1Reader::new(BufReader::new(input), options);
    read_content(&mut cursor, &mut context, &ContentType::SIGNED_DATA.oid())?;
    let mut signed = SignedDataReader::new(&mut cursor, &context);
    signed.init().map_err(stream_error)?;
    let version = signed.read_version(&mut context).map_err(stream_error)?;
    let algorithms = signed
        .read_digest_algorithms(&mut context)
        .map_err(stream_error)?
        .into_members();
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
        let encapsulated = signed.encap_content_info().map_err(stream_error)?;
        let oid = encapsulated
            .read_content_type(&mut context)
            .map_err(stream_error)?;
        let mut sink = DigestingSink {
            digests: &mut digests,
            content,
        };
        if let Some(octets) = encapsulated.content().map_err(stream_error)? {
            io::copy(octets, &mut sink).map_err(CmsError::Io)?;
        }
        if let Some(detached) = detached {
            io::copy(detached, &mut sink).map_err(CmsError::Io)?;
        }
        ContentInfo::new(oid)
    };

    let certificates = signed
        .read_certificates(&mut context)
        .map_err(stream_error)?;
    let crls = signed.read_crls(&mut context).map_err(stream_error)?;
    let signers = signed
        .read_signer_infos(&mut context)
        .map_err(stream_error)?
        .into_members();
    finish_content(signed.finish().map_err(stream_error)?)?;

    let mut signed_data = SignedData::new(algorithms, encapsulated, signers).with_version(version);
    if let Some(certificates) = certificates.filter(|set| !set.members().is_empty()) {
        signed_data = signed_data.with_certificates(certificates.into_members());
    }
    if let Some(crls) = crls.filter(|set| !set.members().is_empty()) {
        signed_data = signed_data.with_crls(crls.into_members());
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
