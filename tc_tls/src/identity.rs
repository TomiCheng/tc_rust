use tc_asn1::{Decode, DecodingOptions, Encode, EncodingOptions};
use tc_asn1_x509::cert::SubjectPublicKeyInfo;
use tc_x509::cert::X509Certificate;

use crate::protocol::{AlertDescription, CertificateType};
use crate::{CertificateVerifier, TlsError};

// 一方出示的身分：X.509 憑證鏈，或只有公鑰（RFC 7250）。兩者皆無就是沒有出示
#[derive(Clone, Default)]
pub(crate) struct Identity {
    chain: Vec<X509Certificate>,
    raw_public_key: Option<SubjectPublicKeyInfo>,
}

impl Identity {
    pub(crate) fn from_chain(chain: Vec<X509Certificate>) -> Self {
        Self {
            chain,
            raw_public_key: None,
        }
    }

    pub(crate) fn from_raw_public_key(public_key: SubjectPublicKeyInfo) -> Self {
        Self {
            chain: Vec::new(),
            raw_public_key: Some(public_key),
        }
    }

    // 線上的 SubjectPublicKeyInfo
    pub(crate) fn decode_raw_public_key(der: &[u8]) -> Result<Self, TlsError> {
        let malformed = "malformed raw public key";
        let (len, key) = SubjectPublicKeyInfo::decode_der(der, &DecodingOptions::default())
            .map_err(|error| {
                TlsError::fatal_with_source(AlertDescription::BAD_CERTIFICATE, malformed, error)
            })?;
        if len < der.len() {
            return Err(TlsError::fatal(
                AlertDescription::BAD_CERTIFICATE,
                malformed,
            ));
        }
        Ok(Self::from_raw_public_key(key))
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.public_key().is_none()
    }

    pub(crate) fn chain(&self) -> &[X509Certificate] {
        &self.chain
    }

    pub(crate) fn raw_public_key(&self) -> Option<&SubjectPublicKeyInfo> {
        self.raw_public_key.as_ref()
    }

    pub(crate) fn certificate_type(&self) -> CertificateType {
        match self.raw_public_key {
            Some(_) => CertificateType::RAW_PUBLIC_KEY,
            None => CertificateType::X509,
        }
    }

    // 驗證握手簽章的公鑰；沒有出示身分就沒有
    pub(crate) fn public_key(&self) -> Option<&SubjectPublicKeyInfo> {
        let certificate = self.chain.first();
        self.raw_public_key()
            .or(certificate.map(X509Certificate::subject_public_key_info))
    }

    // 自己那張憑證或公鑰的 DER
    pub(crate) fn encode(&self) -> std::io::Result<Option<Vec<u8>>> {
        match (&self.raw_public_key, self.chain.first()) {
            (Some(key), _) => key.encode_to_vec(&EncodingOptions::DER).map(Some),
            (None, Some(certificate)) => certificate.encode().map(Some),
            (None, None) => Ok(None),
        }
    }

    fn check_type(&self, verifier: &dyn CertificateVerifier) -> Result<(), TlsError> {
        if verifier
            .certificate_types()
            .contains(&self.certificate_type())
        {
            return Ok(());
        }
        Err(TlsError::fatal(
            AlertDescription::UNSUPPORTED_CERTIFICATE,
            "the peer's certificate type is not accepted",
        ))
    }

    pub(crate) fn verify_server(
        &self,
        verifier: &dyn CertificateVerifier,
        server_name: &str,
        ocsp_response: Option<&[u8]>,
    ) -> Result<(), TlsError> {
        self.check_type(verifier)?;
        match &self.raw_public_key {
            Some(key) => verifier.verify_server_public_key(key, server_name),
            None => verifier.verify_server_certificate(&self.chain, server_name, ocsp_response),
        }
    }

    pub(crate) fn verify_client(&self, verifier: &dyn CertificateVerifier) -> Result<(), TlsError> {
        self.check_type(verifier)?;
        match &self.raw_public_key {
            Some(key) => verifier.verify_client_public_key(key),
            None => verifier.verify_client_certificate(&self.chain),
        }
    }
}
