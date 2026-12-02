//! 串流讀取 RFC 5652 §5.1 `SignedData`，方法依下列欄位順序呼叫。
//!
//! ```text
//! SignedData ::= SEQUENCE {                         -- begin
//!     version CMSVersion,                           -- read_version
//!     digestAlgorithms DigestAlgorithmIdentifiers,  -- read_digest_algorithms
//!     encapContentInfo EncapsulatedContentInfo,     -- encap_content_info
//!     certificates [0] IMPLICIT CertificateSet OPTIONAL,
//!                                                   -- next_certificate，逐筆
//!     crls [1] IMPLICIT RevocationInfoChoices OPTIONAL,
//!                                                   -- next_crl，逐筆
//!     signerInfos SignerInfos }                     -- next_signer_info，逐筆
//!                                                   -- end
//! DigestAlgorithmIdentifiers ::= SET OF DigestAlgorithmIdentifier
//! SignerInfos ::= SET OF SignerInfo
//! ```

use std::io;
use std::vec::Vec;

use tc_asn1::{Asn1Error, Asn1Integer, Asn1SetOf, Decode};
use tc_asn1_x509::alg::AlgorithmIdentifier;

use super::{Asn1PeekRead, EncapsulatedContentInfoReader};
use crate::content::{CertificateChoices, RevocationInfoChoice};
use crate::signed::SignerInfo;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Start,
    Begun,
    Version,
    DigestAlgorithms,
    EncapContentInfo,
    Certificates,
    CertificatesEnded,
    Crls,
    CrlsEnded,
    SignerInfos,
    SignerInfosEnded,
    Ended,
}

// 三個 SET 的 tag、讀到一半與讀完的狀態，依 schema 順序
const SETS: [(u8, Step, Step); 3] = [
    (0xA0, Step::Certificates, Step::CertificatesEnded),
    (0xA1, Step::Crls, Step::CrlsEnded),
    (0x31, Step::SignerInfos, Step::SignerInfosEnded),
];

/// ```
/// use std::io::Read;
///
/// use tc_asn1::DecodingOptions;
/// use tc_asn1::io::Asn1Reader;
/// use tc_asn1_cms::io::{Asn1PeekReader, ContentInfoReader};
/// # use std::io::Write;
/// # use tc_asn1::io::Asn1Writer;
/// # use tc_asn1::{Asn1Integer, EncodingOptions};
/// # use tc_asn1_cms::content::ContentType;
/// # use tc_asn1_cms::io::ContentInfoWriter;
/// # use tc_asn1_x509::alg::AlgorithmIdentifier;
/// # let mut cursor = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
/// # let mut info = ContentInfoWriter::new(&mut cursor);
/// # info.begin()?;
/// # info.write_content_type(&ContentType::SIGNED_DATA.oid())?;
/// # let mut signed = info.content_signed_data()?;
/// # signed.begin()?;
/// # signed.write_version(&Asn1Integer::from(1))?;
/// # signed.write_digest_algorithms(&[AlgorithmIdentifier::new("2.16.840.1.101.3.4.2.1".parse()?)])?;
/// # let mut encap = signed.encap_content_info()?;
/// # encap.begin()?;
/// # encap.write_content_type(&ContentType::DATA.oid())?;
/// # let mut content = encap.content_octet()?;
/// # content.write_all(b"hello")?;
/// # content.finish()?;
/// # encap.end()?;
/// # signed.end()?;
/// # info.end()?;
/// # let input = cursor.finish()?;
///
/// // input：一個 ContentInfo 包著的 SignedData
/// let mut cursor = Asn1PeekReader::new(Asn1Reader::new(&input[..], DecodingOptions::default()));
///
/// let mut info = ContentInfoReader::new(&mut cursor);
/// info.begin()?;
/// info.content_type()?;
/// if info.has_content()? {
///     let mut signed = info.content_signed_data()?;
///     signed.begin()?;
///     let version = signed.read_version()?;
///     let digest_algorithms = signed.read_digest_algorithms()?;
///
///     let mut encap = signed.encap_content_info()?;
///     encap.begin()?;
///     encap.content_type()?;
///     if encap.has_content()? {
///         let mut data = Vec::new();
///         encap.content_octet()?.read_to_end(&mut data)?;
///         println!("{}", String::from_utf8_lossy(&data));
///     }
///     encap.end()?;
///
///     while let Some(certificate) = signed.next_certificate()? {
///         // 收集憑證
///     }
///     while let Some(signer_info) = signed.next_signer_info()? {
///         // 用憑證驗證每個簽章者
///     }
///     signed.end()?;
/// }
/// info.end()?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct SignedDataReader<'a, T: Asn1PeekRead> {
    reader: &'a mut T,
    step: Step,
}

impl<'a, T: Asn1PeekRead> SignedDataReader<'a, T> {
    pub fn new(reader: &'a mut T) -> Self {
        Self {
            reader,
            step: Step::Start,
        }
    }

    pub fn begin(&mut self) -> io::Result<()> {
        self.expect(Step::Start, Step::Start, "begin once, first")?;
        let tag = self
            .reader
            .read_header()?
            .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
        if tag.as_bytes() != [0x30] {
            return Err(invalid(Asn1Error::UnexpectedTag));
        }
        self.reader.read_len()?;
        self.step = Step::Begun;
        Ok(())
    }

    pub fn read_version(&mut self) -> io::Result<Asn1Integer> {
        self.expect(Step::Begun, Step::Begun, "read_version right after begin")?;
        let version = self
            .reader
            .read_value::<Asn1Integer>()?
            .ok_or_else(|| invalid(Asn1Error::MalformedValue))?;
        self.step = Step::Version;
        Ok(version)
    }

    pub fn read_digest_algorithms(&mut self) -> io::Result<Vec<AlgorithmIdentifier>> {
        self.expect(
            Step::Version,
            Step::Version,
            "read_digest_algorithms right after read_version",
        )?;
        let algorithms = self
            .reader
            .read_value::<Asn1SetOf<AlgorithmIdentifier>>()?
            .ok_or_else(|| invalid(Asn1Error::MalformedValue))?;
        self.step = Step::DigestAlgorithms;
        Ok(algorithms.into_members())
    }

    pub fn encap_content_info(&mut self) -> io::Result<EncapsulatedContentInfoReader<'_, T>> {
        self.expect(
            Step::DigestAlgorithms,
            Step::DigestAlgorithms,
            "encap_content_info right after read_digest_algorithms",
        )?;
        self.step = Step::EncapContentInfo;
        Ok(EncapsulatedContentInfoReader::new(&mut *self.reader))
    }

    pub fn next_certificate(&mut self) -> io::Result<Option<CertificateChoices>> {
        self.next_in(0, "next_certificate after encap_content_info")
    }

    pub fn next_crl(&mut self) -> io::Result<Option<RevocationInfoChoice>> {
        self.next_in(
            1,
            "next_crl after encap_content_info, before next_signer_info",
        )
    }

    pub fn next_signer_info(&mut self) -> io::Result<Option<SignerInfo>> {
        self.next_in(2, "next_signer_info after encap_content_info")
    }

    fn next_in<V: Decode>(&mut self, index: usize, message: &'static str) -> io::Result<Option<V>> {
        let (tag, inside, ended) = SETS[index];
        self.expect(Step::EncapContentInfo, ended, message)?;
        if self.step == ended {
            return Ok(None);
        }
        if self.step != inside {
            self.leave_set()?;
            loop {
                let peeked = self.reader.peek_header()?.map(|t| t.as_bytes().to_vec());
                match peeked {
                    Some(found) if found == [tag] => {
                        self.reader.read_header()?;
                        self.reader.read_len()?;
                        self.step = inside;
                        break;
                    }
                    Some(found) if SETS[..index].iter().any(|set| found == [set.0]) => {
                        self.reader.read_header()?;
                    }
                    _ if index < 2 => {
                        self.step = ended;
                        return Ok(None);
                    }
                    _ => return Err(invalid(Asn1Error::MalformedValue)),
                }
            }
        }
        let value = self.reader.read_value::<V>()?;
        if value.is_none() {
            self.step = ended;
        }
        Ok(value)
    }

    // 停在某個 SET 裡面時，讀掉它剩下的成員並離開
    fn leave_set(&mut self) -> io::Result<()> {
        if let Some(set) = SETS.iter().find(|set| set.1 == self.step) {
            while self.reader.read_header()?.is_some() {}
            self.step = set.2;
        }
        Ok(())
    }

    pub fn end(&mut self) -> io::Result<()> {
        self.expect(Step::Begun, Step::SignerInfosEnded, "end after begin, once")?;
        self.leave_set()?;
        while self.reader.read_header()?.is_some() {}
        self.step = Step::Ended;
        Ok(())
    }

    fn expect(&self, from: Step, to: Step, message: &'static str) -> io::Result<()> {
        if self.step < from || self.step > to {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, message));
        }
        Ok(())
    }
}

fn invalid(error: Asn1Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}
