use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use tc_asn1::{Asn1GeneralizedTime, Asn1Integer, Asn1Oid, Asn1SequenceOf, Encode, EncodingOptions};
use tc_asn1_ocsp::{
    CertStatus, OcspResponse, OcspResponseStatus, ResponderId, ResponseData, RevokedInfo,
    SingleResponse,
};
use tc_asn1_x509::ext::{Extension, KeyPurposeId};
use tc_ocsp::{certificate_id, sign_response};
use tc_pkix::TrustAnchor;
use tc_tls::protocol::AlertDescription;
use tc_tls::{
    CertificateVerifier, PkixCertificateVerifier, ProtocolVersion, TlsClientParams,
    TlsClientSessions, TlsCredentials, TlsError, TlsServerParams, TlsServerSessions,
};
use tc_x509::cert::X509Certificate;

use crate::support::{
    CA, Ca, HOST, Key, client_params, connected, exchange, handshake, only, received_alert,
    sent_alert,
};

type A = AlertDescription;
const P256: Key = Key::Ec("secp256r1");
const VERSIONS: [ProtocolVersion; 2] = [ProtocolVersion::TLS_1_3, ProtocolVersion::TLS_1_2];
const HOUR: TimeDelta = TimeDelta::hours(1);

fn time(at: DateTime<Utc>) -> Asn1GeneralizedTime {
    at.try_into().unwrap()
}

// responder 是 None 就由 CA 自己簽
struct Response<'a> {
    status: CertStatus,
    updated: DateTime<Utc>,
    expires: Option<DateTime<Utc>>,
    responder: Option<&'a X509Certificate>,
    responder_key: Arc<dyn tc_algo::Params>,
}

impl Response<'_> {
    fn new(status: CertStatus) -> Self {
        let now = Utc::now();
        Self {
            status,
            updated: now - HOUR,
            expires: Some(now + HOUR),
            responder: None,
            responder_key: CA.key.clone(),
        }
    }

    fn sign(self, certificate: &X509Certificate) -> Vec<u8> {
        // OpenSSL 等 responder 預設用 SHA-1 辨識憑證
        let sha1: Asn1Oid = "1.3.14.3.2.26".parse().unwrap();
        let digests = CA.crypto.algo().digest();
        let id = certificate_id(certificate, &CA.certificate, &sha1, digests).unwrap();
        let mut entry = SingleResponse::new(id, self.status, time(self.updated));
        if let Some(expires) = self.expires {
            entry = entry.with_next_update(time(expires));
        }
        let responder = self.responder.unwrap_or(&CA.certificate);
        let data = ResponseData::new(
            ResponderId::ByName(responder.subject().clone()),
            time(self.updated),
            vec![entry],
        );
        let factory = CA
            .crypto
            .x509()
            .signature_factory("SHA-256withECDSA", self.responder_key)
            .unwrap();
        let attached = self
            .responder
            .map(|responder| responder.certificate().clone());
        der(&sign_response(data, &*factory, attached.into_iter().collect()).unwrap())
    }
}

fn der(response: &OcspResponse) -> Vec<u8> {
    response.encode_to_vec(&EncodingOptions::DER).unwrap()
}

fn good(credentials: &TlsCredentials) -> Vec<u8> {
    Response::new(CertStatus::Good).sign(&credentials.chain()[0])
}

fn revoked(credentials: &TlsCredentials) -> Vec<u8> {
    let status = CertStatus::Revoked(RevokedInfo::new(time(Utc::now() - HOUR)));
    Response::new(status).sign(&credentials.chain()[0])
}

fn stapling(credentials: &TlsCredentials, response: Vec<u8>) -> TlsServerParams {
    TlsServerParams::new(vec![credentials.clone().with_ocsp_response(response)])
}

fn requiring() -> TlsClientParams {
    let verifier = CA.pkix_verifier().with_required_ocsp_response();
    TlsClientParams::new(HOST, Arc::new(verifier))
}

fn must_staple(feature: u8) -> TlsCredentials {
    let features = Asn1SequenceOf::new(vec![Asn1Integer::from(feature)]);
    let identifier: Asn1Oid = "1.3.6.1.5.5.7.1.24".parse().unwrap();
    let extension = Extension::with_value(identifier, false, &features).unwrap();
    CA.issue_with(
        P256,
        HOST,
        KeyPurposeId::SERVER_AUTH.into(),
        Some(extension),
    )
}

// 記下收到的 OCSP 回應
struct Recorder {
    requests: bool,
    seen: Mutex<Vec<Option<Vec<u8>>>>,
}

impl CertificateVerifier for Recorder {
    fn requests_ocsp_response(&self) -> bool {
        self.requests
    }

    fn verify_server_certificate(
        &self,
        _: &[X509Certificate],
        _: &str,
        ocsp_response: Option<&[u8]>,
    ) -> Result<(), TlsError> {
        let response = ocsp_response.map(<[u8]>::to_vec);
        self.seen.lock().unwrap().push(response);
        Ok(())
    }

    fn verify_client_certificate(&self, _: &[X509Certificate]) -> Result<(), TlsError> {
        Ok(())
    }
}

#[test]
fn a_response_is_stapled_exactly_when_the_client_asks_and_the_server_has_one() {
    let credentials = CA.server(P256);
    for version in VERSIONS {
        for (requests, stapled) in [(true, true), (true, false), (false, true)] {
            let response = b"any bytes".to_vec();
            let verifier = Arc::new(Recorder {
                requests,
                seen: Mutex::new(Vec::new()),
            });
            let client = TlsClientParams::new(HOST, verifier.clone()).with_settings(only(version));
            let server = if stapled {
                stapling(&credentials, response.clone())
            } else {
                TlsServerParams::new(vec![credentials.clone()])
            };
            let (mut client, mut server) = connected(&client, &server);
            exchange(&mut client, &mut server);
            assert_eq!(
                *verifier.seen.lock().unwrap(),
                [(requests && stapled).then_some(response)]
            );
        }
    }
}

#[test]
fn a_good_response_from_the_issuer_or_its_delegate_is_accepted() {
    let credentials = CA.server(P256);
    let certificate = &credentials.chain()[0];
    let (delegate, key) = CA.issue_with_key("responder", KeyPurposeId::OCSP_SIGNING.into());
    let delegated = Response {
        // 產生的時候，responder 的憑證要已經生效
        updated: Utc::now() + TimeDelta::seconds(30),
        responder: Some(&delegate),
        responder_key: key,
        ..Response::new(CertStatus::Good)
    };
    let open_ended = Response {
        expires: None,
        ..Response::new(CertStatus::Good)
    };
    // responder 的時鐘比用戶端快一點
    let ahead = Response {
        updated: Utc::now() + TimeDelta::minutes(2),
        ..Response::new(CertStatus::Good)
    };
    for response in [
        good(&credentials),
        delegated.sign(certificate),
        open_ended.sign(certificate),
        ahead.sign(certificate),
    ] {
        for version in VERSIONS {
            let server = stapling(&credentials, response.clone()).with_settings(only(version));
            let (mut client, mut server) = connected(&requiring(), &server);
            exchange(&mut client, &mut server);
        }
    }
}

#[test]
fn a_revoked_certificate_or_an_unsound_response_ends_the_handshake() {
    let credentials = CA.server(P256);
    let certificate = &credentials.chain()[0];
    let now = Utc::now();
    let expired = Response {
        updated: now - HOUR * 3,
        expires: Some(now - HOUR),
        ..Response::new(CertStatus::Good)
    };
    let stale = Response {
        updated: now - TimeDelta::days(11),
        expires: None,
        ..Response::new(CertStatus::Good)
    };
    let future = Response {
        updated: now + HOUR,
        expires: None,
        ..Response::new(CertStatus::Good)
    };
    let forged = Response {
        responder_key: Ca::new().key,
        ..Response::new(CertStatus::Good)
    };
    // 一般的伺服器憑證不能替 CA 說話，即使同一個 CA 簽發
    let (outsider, outsider_key) = CA.issue_with_key("outsider", KeyPurposeId::SERVER_AUTH.into());
    let unauthorized = Response {
        // 產生的時候，responder 的憑證要已經生效
        updated: Utc::now() + TimeDelta::seconds(30),
        responder: Some(&outsider),
        responder_key: outsider_key,
        ..Response::new(CertStatus::Good)
    };
    let bad = A::BAD_CERTIFICATE_STATUS_RESPONSE;
    for (response, alert) in [
        (revoked(&credentials), A::CERTIFICATE_REVOKED),
        (Response::new(CertStatus::Unknown).sign(certificate), bad),
        (expired.sign(certificate), bad),
        (stale.sign(certificate), bad),
        (future.sign(certificate), bad),
        (forged.sign(certificate), bad),
        (unauthorized.sign(certificate), bad),
        // 別張憑證的回應
        (good(&CA.server(P256)), bad),
        (der(&OcspResponse::new(OcspResponseStatus::TryLater)), bad),
        (b"garbage".to_vec(), bad),
    ] {
        for version in VERSIONS {
            let server = stapling(&credentials, response.clone()).with_settings(only(version));
            let (client, server) = handshake(&client_params(), &server);
            assert_eq!(sent_alert(client), alert);
            assert_eq!(received_alert(server), alert);
        }
    }
}

#[test]
fn a_missing_response_matters_only_when_the_client_or_the_certificate_demands_it() {
    let plain = CA.server(P256);
    // 要求的是別的 TLS 擴充，不是 status_request
    let other_feature = must_staple(17);
    let demanding = must_staple(5);
    for version in VERSIONS {
        let settings = only(version);
        let server = |credentials: &TlsCredentials| {
            TlsServerParams::new(vec![credentials.clone()]).with_settings(settings.clone())
        };
        for credentials in [&plain, &other_feature] {
            connected(&client_params(), &server(credentials));
        }
        for (client, credentials) in [(requiring(), &plain), (client_params(), &demanding)] {
            let (client, server) = handshake(&client, &server(credentials));
            let alert = A::BAD_CERTIFICATE_STATUS_RESPONSE;
            assert_eq!(sent_alert(client), alert);
            assert_eq!(received_alert(server), alert);
        }
        let stapled = stapling(&demanding, good(&demanding)).with_settings(settings.clone());
        connected(&client_params(), &stapled);
    }
}

#[test]
fn an_anchor_known_only_by_its_key_validates_responses_when_the_chain_shows_the_issuer() {
    let anchor = TrustAnchor::from_public_key(
        CA.certificate.subject().clone(),
        CA.certificate.subject_public_key_info().clone(),
    );
    let verifier = PkixCertificateVerifier::new(CA.crypto.clone(), vec![anchor]);
    let verifier = Arc::new(verifier.with_required_ocsp_response());
    let credentials = CA.server(P256);
    let leaf = &credentials.chain()[0];
    let response = good(&credentials);
    let full = [leaf.clone(), CA.certificate.clone()];
    assert!(
        verifier
            .verify_server_certificate(&full, HOST, Some(&response))
            .is_ok()
    );
    // 看不到簽發者的憑證就無從驗證，不能當作有效
    assert_eq!(
        sent_alert(verifier.verify_server_certificate(&full[..1], HOST, Some(&response))),
        A::BAD_CERTIFICATE_STATUS_RESPONSE
    );
}

#[test]
fn resumption_rechecks_the_response_that_was_stapled_originally() {
    let credentials = CA.server(P256);
    for version in VERSIONS {
        let sessions = || Arc::new(TlsServerSessions::new(8, Duration::from_secs(3600)));
        let client = requiring()
            .with_settings(only(version))
            .with_sessions(Arc::new(TlsClientSessions::new(8)));
        let server = stapling(&credentials, good(&credentials)).with_sessions(sessions());
        for round in 0..3 {
            let (mut client, mut server) = connected(&client, &server);
            assert_eq!(client.is_resumed(), round > 0);
            exchange(&mut client, &mut server);
        }

        // 回應過期之後不恢復，重新握手才會拿到新的
        let now = Utc::now();
        let brief = Response {
            expires: Some(now + TimeDelta::seconds(3)),
            ..Response::new(CertStatus::Good)
        };
        let server =
            stapling(&credentials, brief.sign(&credentials.chain()[0])).with_sessions(sessions());
        let client = client.with_sessions(Arc::new(TlsClientSessions::new(8)));
        let (mut first, mut accepted) = connected(&client, &server);
        exchange(&mut first, &mut accepted);
        std::thread::sleep(Duration::from_secs(4));
        let (second, _) = handshake(&client, &server);
        assert_eq!(sent_alert(second), A::BAD_CERTIFICATE_STATUS_RESPONSE);
    }
}
