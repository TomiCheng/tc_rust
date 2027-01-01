use super::extensions::Extensions;
use super::server::Offer;
use crate::codec::Reader;
use crate::protocol::{AlertDescription, CertificateType, ClientHelloExtension, ExtensionType};
use crate::{CertificateVerifier, ClientHello, TlsError};

const NO_COMMON_TYPE: TlsError = TlsError::fatal(
    AlertDescription::UNSUPPORTED_CERTIFICATE,
    "no common certificate type",
);

// 兩個方向各以哪一種憑證證明身分（RFC 7250）；伺服器沒有回答的是 X.509
pub(super) struct CertificateTypes {
    pub(super) client: CertificateType,
    pub(super) server: CertificateType,
}

impl CertificateTypes {
    // 用戶端解讀伺服器的回答，它選的必須是提過的
    pub(super) fn read(extensions: &Extensions, hello: &ClientHello) -> Result<Self, TlsError> {
        let offer = Offer::new(hello);
        Ok(Self {
            client: read(
                extensions.get(ExtensionType::CLIENT_CERTIFICATE_TYPE),
                offer.client_certificate_types(),
            )?,
            server: read(
                extensions.get(ExtensionType::SERVER_CERTIFICATE_TYPE),
                offer.server_certificate_types(),
            )?,
        })
    }
}

fn read(answer: Option<&[u8]>, offered: &[CertificateType]) -> Result<CertificateType, TlsError> {
    let Some(data) = answer else {
        return Ok(CertificateType::X509);
    };
    let mut reader = Reader::new(data);
    let selected = CertificateType::from_u8(reader.u8()?);
    reader.finish()?;
    if offered.contains(&selected) {
        Ok(selected)
    } else {
        Err(TlsError::illegal(
            "the server chose a certificate type that was not offered",
        ))
    }
}

impl<'a> Offer<'a> {
    // 沒有提就是只有 X.509
    fn client_certificate_types(self) -> &'a [CertificateType] {
        self.find(|extension| match extension {
            ClientHelloExtension::ClientCertificateTypes(types) => Some(types.as_slice()),
            _ => None,
        })
        .unwrap_or(&[CertificateType::X509])
    }

    pub(super) fn server_certificate_types(self) -> &'a [CertificateType] {
        self.find(|extension| match extension {
            ClientHelloExtension::ServerCertificateTypes(types) => Some(types.as_slice()),
            _ => None,
        })
        .unwrap_or(&[CertificateType::X509])
    }

    // 要求用戶端出示的種類，依驗證器的偏好。沒有共同的就不要求；一定要有憑證時則失敗
    pub(super) fn select_client_certificate_type(
        self,
        verifier: &dyn CertificateVerifier,
        required: bool,
    ) -> Result<Option<CertificateType>, TlsError> {
        let offered = self.client_certificate_types();
        let accepted = verifier.certificate_types().iter().copied();
        let selected = accepted.into_iter().find(|kind| offered.contains(kind));
        if required && selected.is_none() {
            return Err(NO_COMMON_TYPE);
        }
        Ok(selected)
    }

    // 回答兩個方向選定的種類。用戶端沒有提的不能回答，不會用到的也不回答
    pub(super) fn answer_certificate_types(
        self,
        client: Option<CertificateType>,
        server: Option<CertificateType>,
        extensions: &mut Extensions,
    ) {
        for (extension_type, selected) in [
            (ExtensionType::CLIENT_CERTIFICATE_TYPE, client),
            (ExtensionType::SERVER_CERTIFICATE_TYPE, server),
        ] {
            if let Some(selected) = selected.filter(|_| self.has(extension_type)) {
                extensions.push(extension_type, vec![selected.as_u8()]);
            }
        }
    }
}
