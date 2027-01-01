use std::io::Write;
use std::sync::Arc;

use super::certificates::{
    check_finished, queue_client_authentication_13, read_certificate_verify_13,
};
use super::handshake_layer::{HandshakeLayer, Message};
use super::messages::{CertificateRequest13, Certificates13};
use crate::crypto::{SignedBy, TlsHash, finished_verify_data};
use crate::identity::Identity;
use crate::protocol::{CertificateType, HandshakeType};
use crate::{CertificateVerifier, TlsCredentials, TlsError, TlsSettings};

// 握手後的用戶端驗證（RFC 8446 第 4.6.2 節）。兩邊的 transcript 都是主握手到用戶端的 Finished 為止，
// 每次驗證各自從這裡接續；Finished 的金鑰來自用戶端目前的應用流量秘密
pub(crate) enum PostHandshake {
    Client(ClientAuthentication),
    Server(ServerAuthentication),
}

// 用戶端回應要求需要的東西
pub(crate) struct ClientAuthentication {
    pub(super) settings: TlsSettings,
    pub(super) credentials: Option<TlsCredentials>,
    pub(super) transcript: Vec<u8>,
}

impl ClientAuthentication {
    // 三則訊息要連在一起送，中間不可以有別的
    pub(crate) fn respond<S: Write>(
        &self,
        layer: &mut HandshakeLayer<S>,
        hash: TlsHash,
        write_secret: &[u8],
        message: &Message,
    ) -> Result<(), TlsError> {
        let request = CertificateRequest13::decode(message.body())?;
        let settings = &self.settings;
        layer.restore_transcript(&self.transcript);
        layer.record_message(message);
        queue_client_authentication_13(layer, settings, hash, self.credentials.as_ref(), &request)?;
        let transcript_hash = layer.transcript_hash(settings.crypto(), hash)?;
        let verify_data =
            finished_verify_data(settings.crypto(), hash, write_secret, &transcript_hash)?;
        layer.queue_message(HandshakeType::FINISHED, &verify_data)?;
        layer.clear_transcript();
        layer.flush()
    }
}

// 伺服器等著用戶端的哪一則訊息
enum Stage {
    Idle,
    Certificate { context: Vec<u8> },
    CertificateVerify { identity: Identity },
    Finished { identity: Identity },
}

// 伺服器提出要求並檢查回應。回應到齊之前，layer 的 transcript 屬於它
pub(crate) struct ServerAuthentication {
    settings: TlsSettings,
    verifier: Arc<dyn CertificateVerifier>,
    certificate_type: CertificateType,
    transcript: Vec<u8>,
    stage: Stage,
}

impl ServerAuthentication {
    pub(super) fn new(
        settings: TlsSettings,
        verifier: Arc<dyn CertificateVerifier>,
        certificate_type: CertificateType,
        transcript: Vec<u8>,
    ) -> Self {
        Self {
            settings,
            verifier,
            certificate_type,
            transcript,
            stage: Stage::Idle,
        }
    }

    pub(crate) fn is_pending(&self) -> bool {
        !matches!(self.stage, Stage::Idle)
    }

    // 用戶端的回應開始了還沒結束，這時不可以有別的訊息或資料插進來
    pub(crate) fn is_partial(&self) -> bool {
        matches!(
            self.stage,
            Stage::CertificateVerify { .. } | Stage::Finished { .. }
        )
    }

    // context 讓用戶端的回應只對得上這一次要求，所以每次都不同
    pub(crate) fn request<S: Write>(
        &mut self,
        layer: &mut HandshakeLayer<S>,
    ) -> Result<(), TlsError> {
        if self.is_pending() {
            // 上次可能因為逾時還沒送完
            return layer.flush();
        }
        let context = self.settings.crypto().random()?.to_vec();
        let body = CertificateRequest13::encode(&context, self.settings.signature_schemes())?;
        layer.restore_transcript(&self.transcript);
        layer.queue_message(HandshakeType::CERTIFICATE_REQUEST, &body)?;
        self.stage = Stage::Certificate { context };
        layer.flush()
    }

    // 收到回應裡的一則訊息；到齊時回傳用戶端的身分，用戶端拒絕出示就是空的
    pub(crate) fn receive<S>(
        &mut self,
        layer: &mut HandshakeLayer<S>,
        hash: TlsHash,
        read_secret: &[u8],
        message: &Message,
    ) -> Result<Option<Identity>, TlsError> {
        let settings = &self.settings;
        let stage = std::mem::replace(&mut self.stage, Stage::Idle);
        match (stage, message.kind()) {
            (Stage::Certificate { context }, HandshakeType::CERTIFICATE) => {
                let certificates =
                    Certificates13::decode(message.body(), self.certificate_type, false, settings)?;
                if certificates.context != context {
                    return Err(TlsError::illegal(
                        "the client answered another certificate request",
                    ));
                }
                let identity = certificates.identity;
                layer.record_message(message);
                self.stage = if identity.is_empty() {
                    Stage::Finished { identity }
                } else {
                    identity.verify_client(&*self.verifier)?;
                    Stage::CertificateVerify { identity }
                };
                Ok(None)
            }
            (Stage::CertificateVerify { identity }, HandshakeType::CERTIFICATE_VERIFY) => {
                let public_key = identity
                    .public_key()
                    .ok_or(TlsError::internal("no key to verify with"))?;
                read_certificate_verify_13(
                    layer,
                    settings,
                    hash,
                    SignedBy::Client,
                    public_key,
                    message,
                )?;
                self.stage = Stage::Finished { identity };
                Ok(None)
            }
            (Stage::Finished { identity }, HandshakeType::FINISHED) => {
                let transcript_hash = layer.transcript_hash(settings.crypto(), hash)?;
                let expected =
                    finished_verify_data(settings.crypto(), hash, read_secret, &transcript_hash)?;
                check_finished(message, &expected)?;
                layer.clear_transcript();
                Ok(Some(identity))
            }
            _ => Err(TlsError::unexpected(
                "handshake message after the handshake",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use tc_x509::cert::X509Certificate;

    use super::*;
    use crate::codec::put_vec24;
    use crate::protocol::AlertDescription;

    struct Trusting;

    impl CertificateVerifier for Trusting {
        fn verify_server_certificate(
            &self,
            _: &[X509Certificate],
            _: &str,
            _: Option<&[u8]>,
        ) -> Result<(), TlsError> {
            Ok(())
        }

        fn verify_client_certificate(&self, _: &[X509Certificate]) -> Result<(), TlsError> {
            Ok(())
        }
    }

    fn message(kind: HandshakeType, body: &[u8]) -> Message {
        let mut raw = vec![kind.as_u8()];
        put_vec24(&mut raw, body).unwrap();
        Message::new(raw, 4)
    }

    // 空的憑證鏈，對應到指定的要求
    fn declining(context: &[u8]) -> Message {
        let mut body = vec![context.len() as u8];
        body.extend(context);
        body.extend([0, 0, 0]);
        message(HandshakeType::CERTIFICATE, &body)
    }

    // 送出要求之後的伺服器，與要求的 context
    fn requested() -> (
        ServerAuthentication,
        HandshakeLayer<Cursor<Vec<u8>>>,
        Vec<u8>,
    ) {
        let mut layer = HandshakeLayer::new(Cursor::new(Vec::new()), false);
        let mut server = ServerAuthentication::new(
            TlsSettings::default(),
            Arc::new(Trusting),
            CertificateType::X509,
            vec![1, 2, 3],
        );
        server.request(&mut layer).unwrap();
        let Stage::Certificate { context } = &server.stage else {
            panic!("the server does not wait for a certificate");
        };
        let context = context.clone();
        (server, layer, context)
    }

    fn refusal(
        server: &mut ServerAuthentication,
        layer: &mut HandshakeLayer<Cursor<Vec<u8>>>,
        message: &Message,
    ) -> AlertDescription {
        match server.receive(layer, TlsHash::Sha256, &[0; 32], message) {
            Err(TlsError::FatalAlert { description, .. }) => description,
            _ => panic!("the message was accepted"),
        }
    }

    #[test]
    fn an_answer_must_name_the_request_it_belongs_to() {
        let (mut server, mut layer, context) = requested();
        let (_, _, other) = requested();
        assert_ne!(context, other);
        assert_eq!(
            refusal(&mut server, &mut layer, &declining(&other)),
            AlertDescription::ILLEGAL_PARAMETER
        );
    }

    #[test]
    fn an_answer_without_a_request_or_out_of_order_is_unexpected() {
        let (mut server, mut layer, context) = requested();
        server.stage = Stage::Idle;
        let unexpected = AlertDescription::UNEXPECTED_MESSAGE;
        assert_eq!(
            refusal(&mut server, &mut layer, &declining(&context)),
            unexpected
        );
        for kind in [
            HandshakeType::CERTIFICATE_VERIFY,
            HandshakeType::CERTIFICATE,
            HandshakeType::KEY_UPDATE,
        ] {
            let (mut server, mut layer, context) = requested();
            assert!(server.is_pending() && !server.is_partial());
            server
                .receive(&mut layer, TlsHash::Sha256, &[0; 32], &declining(&context))
                .unwrap();
            // 空的憑證鏈之後只能是 Finished
            assert!(server.is_partial());
            assert_eq!(
                refusal(&mut server, &mut layer, &message(kind, &[])),
                unexpected
            );
        }
    }

    #[test]
    fn a_declining_answer_still_needs_a_valid_finished() {
        let (mut server, mut layer, context) = requested();
        let mut answer =
            |body: &Message| server.receive(&mut layer, TlsHash::Sha256, &[0; 32], body);
        assert!(answer(&declining(&context)).unwrap().is_none());
        let finished = message(HandshakeType::FINISHED, &[0; 32]);
        assert!(matches!(
            answer(&finished),
            Err(TlsError::FatalAlert { description, .. })
                if description == AlertDescription::DECRYPT_ERROR
        ));
    }
}
