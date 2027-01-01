use std::io::Read;

use super::certificates::check_finished;
use super::handshake_layer::{Event, HandshakeLayer};
use super::post_handshake::{PostHandshake, ServerAuthentication};
use super::server13::{queue_ticket, read_client_authentication};
use super::session::Session;
use crate::crypto::{KeySchedule, RecordCipher, Secret, finished_verify_data, traffic_cipher};
use crate::protocol::{AlertDescription, CertificateType, HandshakeType};
use crate::{TlsError, TlsServerParams};

// 收得下的早期資料還剩多少，與它結束之後要換上的握手金鑰
pub(super) struct EarlyData {
    pub(super) remaining: usize,
    pub(super) handshake_cipher: RecordCipher,
}

// TLS 1.3 的伺服器送完自己的 Finished 之後，還沒收到用戶端的 Finished。
// Session 這時已經可以寫，但用戶端的身分只有來自 ticket 的部分
pub(crate) struct Unfinished {
    pub(super) early_data: Option<EarlyData>,
    pub(super) schedule: KeySchedule,
    pub(super) client_secret: Secret,
    // 已經要求用戶端以哪一種憑證證明身分
    pub(super) requested_type: Option<CertificateType>,
    // 協商出來的種類，握手後的要求也用它
    pub(super) client_type: Option<CertificateType>,
    // 這次恢復用掉的 ticket
    pub(super) used_ticket: Option<Vec<u8>>,
    pub(super) takes_tickets: bool,
    pub(super) allows_post_handshake: bool,
}

impl Unfinished {
    // 下一段早期資料；用戶端說完了，或沒有接受早期資料，都是 None
    pub(crate) async fn read_early_data<S: Read>(
        &mut self,
        layer: &mut HandshakeLayer<S>,
    ) -> Result<Option<Secret>, TlsError> {
        while let Some(early) = &mut self.early_data {
            match layer.next_event(true).await? {
                Event::ApplicationData(data) => {
                    early.remaining = early
                        .remaining
                        .checked_sub(data.len())
                        .ok_or(TlsError::unexpected("too much early data"))?;
                    if !data.is_empty() {
                        return Ok(Some(data));
                    }
                }
                Event::Message(message) if message.kind() == HandshakeType::END_OF_EARLY_DATA => {
                    if !message.body().is_empty() {
                        return Err(TlsError::decode("EndOfEarlyData is not empty"));
                    }
                    layer.record_message(&message);
                    if let Some(early) = self.early_data.take() {
                        layer.set_read_cipher(early.handshake_cipher)?;
                    }
                }
                Event::CloseNotify => {
                    return Err(TlsError::FatalAlertReceived(AlertDescription::CLOSE_NOTIFY));
                }
                Event::Message(_) | Event::ChangeCipherSpec => {
                    return Err(TlsError::unexpected("expected early data"));
                }
            }
        }
        Ok(None)
    }

    // 早期資料讀完之後，收下用戶端的其餘訊息
    pub(crate) async fn finish<S: Read + std::io::Write>(
        self,
        layer: &mut HandshakeLayer<S>,
        params: &TlsServerParams,
        session: &mut Session,
    ) -> Result<(), TlsError> {
        let settings = params.settings();
        let crypto = settings.crypto();
        let suite = session.suite;
        let hash = suite.hash;
        if let Some(kind) = self.requested_type {
            session.peer.identity = read_client_authentication(layer, params, hash, kind).await?;
        }
        let message = layer.expect_message(HandshakeType::FINISHED, true).await?;
        let transcript_hash = layer.transcript_hash(crypto, hash)?;
        let expected = finished_verify_data(crypto, hash, &self.client_secret, &transcript_hash)?;
        check_finished(&message, &expected)?;
        layer.record_message(&message);
        let traffic = session
            .traffic
            .as_ref()
            .ok_or(TlsError::internal("no traffic secrets"))?;
        layer.set_read_cipher(traffic_cipher(crypto, suite, &traffic.read)?)?;
        layer.records_mut().set_ignore_change_cipher_spec(false);
        if let Some(sessions) = params.sessions() {
            // 用過的 ticket 不會再來，早點讓出位置
            if let Some(id) = &self.used_ticket {
                sessions.take(id);
            }
            if self.takes_tickets {
                let transcript_hash = layer.transcript_hash(crypto, hash)?;
                let secret = self.schedule.derive(b"res master", &transcript_hash)?;
                queue_ticket(layer, params, &secret, session)?;
            }
        }
        let transcript = layer.take_transcript();
        session.post_handshake = params
            .post_handshake_verifier()
            .filter(|_| self.allows_post_handshake)
            .zip(self.client_type)
            .filter(|(verifier, kind)| verifier.certificate_types().contains(kind))
            .map(|(verifier, kind)| {
                PostHandshake::Server(ServerAuthentication::new(
                    settings.clone(),
                    verifier.clone(),
                    kind,
                    transcript,
                ))
            });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    use crate::protocol::AlertDescription;
    use crate::sessions::{ClientSessionKey, StoredSession};
    use crate::{
        PreSharedKey, TlsClientParams, TlsClientSessions, TlsError, TlsServerParams,
        TlsServerSessions, TlsStream,
    };

    // 改過用戶端記下的 ticket 之後，伺服器對早期資料的反應；接受時回傳收到的內容
    fn accept_after(
        change: impl FnOnce(&mut StoredSession),
        data: &[u8],
    ) -> Result<Option<Vec<u8>>, TlsError> {
        let key = PreSharedKey::new("device", [0x5A; 32]);
        let sessions = Arc::new(TlsClientSessions::new(1));
        let client = TlsClientParams::with_pre_shared_keys_only("localhost", vec![key.clone()])
            .with_sessions(sessions.clone());
        let server = TlsServerParams::new(Vec::new())
            .with_pre_shared_keys(Arc::new(vec![key]))
            .with_sessions(Arc::new(TlsServerSessions::new(
                1,
                Duration::from_secs(3600),
            )))
            .with_early_data(100);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let connect = |data: &[u8]| {
            let transport = TcpStream::connect(address).unwrap();
            let mut stream = TlsStream::connect_with_early_data(transport, &client, data)?;
            stream.read_to_end(&mut Vec::new()).map(|_| ())?;
            Ok::<_, TlsError>(())
        };
        let accept = || TlsStream::accept(listener.accept().unwrap().0, &server);

        thread::scope(|scope| {
            let first = scope.spawn(|| connect(b""));
            accept().unwrap().close().unwrap();
            first.join().unwrap().unwrap();

            let key = ClientSessionKey {
                server_name: "localhost".to_owned(),
                client_identity: None,
                dtls: false,
            };
            let mut session = Arc::into_inner(sessions.take_tls13(&key).unwrap()).unwrap();
            change(&mut session);
            sessions.put_tls13(&key, session);

            scope.spawn(|| connect(data));
            let mut stream = accept()?;
            assert!(stream.is_resumed());
            let accepted = stream.is_early_data_accepted();
            let mut received = vec![0; if accepted { data.len() } else { 0 }];
            stream.read_exact(&mut received).unwrap();
            stream.close().unwrap();
            Ok(accepted.then_some(received))
        })
    }

    #[test]
    fn early_data_is_accepted_only_while_the_claimed_ticket_age_is_plausible() {
        let shifted = |milliseconds: i32| {
            move |session: &mut StoredSession| {
                session.age_add = session.age_add.wrapping_add_signed(milliseconds);
            }
        };
        for (error, accepted) in [
            (0, true),
            (8_000, true),
            (-8_000, true),
            (15_000, false),
            (-15_000, false),
            (i32::MIN, false),
        ] {
            let result = accept_after(shifted(error), b"early").unwrap();
            assert_eq!(result.is_some(), accepted, "{error}");
        }
    }

    #[test]
    fn a_client_that_exceeds_the_limit_is_cut_off() {
        let greedy = |session: &mut StoredSession| session.max_early_data = 1000;
        assert_eq!(accept_after(greedy, &[7; 100]).unwrap(), Some(vec![7; 100]));
        assert!(matches!(
            accept_after(greedy, &[7; 101]),
            Err(TlsError::FatalAlert {
                description: AlertDescription::UNEXPECTED_MESSAGE,
                ..
            })
        ));
    }
}
