use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

use tc_asn1_x509::cert::SubjectPublicKeyInfo;
use tc_x509::cert::X509Certificate;
use tc_zeroize::Zeroizing;

use super::TlsEarlyStream;
use crate::crypto::{Secret, TlsCrypto, next_traffic_secret, resumption_psk, traffic_cipher};
use crate::handshake::{
    self, Event, HandshakeLayer, Message, NewSessionTicket, PostHandshake, Session,
};
use crate::protocol::{AlertDescription, HandshakeType, NamedGroup, ProtocolName};
use crate::sessions::StoredSession;
use crate::{
    ChannelBinding, CipherSuite, ProtocolVersion, TlsClientParams, TlsError, TlsServerParams,
};

const MAX_PLAINTEXT: usize = 1 << 14;
// AES-GCM 一把金鑰建議的上限約是 2^24.5 筆（RFC 8446 第 5.5 節），提早換
const RECORDS_PER_KEY: u64 = 1 << 24;
// 兩段應用資料之間最多幾則握手後的訊息。每一則都要推導金鑰或回應，卻不給呼叫者任何東西
const MAX_MESSAGES_WITHOUT_DATA: u32 = 64;
// 七天，單位是秒
const MAX_TICKET_LIFETIME: u32 = 7 * 24 * 60 * 60;

/// 架在任意雙向傳輸上的 TLS 連線，握手完成後才存在。
///
/// 讀寫都是阻塞式的。底層傳輸設了逾時的話，讀到一半逾時可以再讀，不會掉資料；握手中逾時則整條連線
/// 作廢。不能阻塞的環境用 [`TlsHandshake`](crate::TlsHandshake) 握手，得到架在
/// [`TlsBuffer`](crate::TlsBuffer) 上的連線。
///
/// 丟棄時**不會**送出 `close_notify`；結束前要自己呼叫 [`close`](Self::close)，否則對方分不出是正常
/// 結束還是被截斷。
pub struct TlsStream<S> {
    pub(super) layer: HandshakeLayer<S>,
    crypto: TlsCrypto,
    pub(super) session: Session,
    // 解開了還沒被讀走的應用資料
    pending: Secret,
    consumed: usize,
    // 上次收到應用資料以來的握手後訊息
    messages: u32,
    // 對方要求我們也換金鑰，下次寫入前處理
    key_update_requested: bool,
    read_closed: bool,
    write_closed: bool,
    failed: bool,
}

impl<S: Read + Write> TlsStream<S> {
    /// 以用戶端的身分握手。
    ///
    /// 失敗時會盡力把警示送給對方，並丟棄傳輸。以常數時間處理秘密；整體時間隨公開的協商內容而變。
    pub fn connect(transport: S, params: &TlsClientParams) -> Result<Self, TlsError> {
        Self::connect_with_early_data(transport, params, &[])
    }

    /// 同 [`connect`](Self::connect)，並盡量讓 `early_data` 跟著第一則訊息送出，省一次往返
    /// （0-RTT，RFC 8446 第 2.3 節）。
    ///
    /// 要恢復一個 TLS 1.3 的 session、它的 ticket 允許，而且整份放得下，才會送。**成功之後必須看
    /// [`is_early_data_accepted`](Self::is_early_data_accepted)**：`false` 表示沒送或伺服器沒收，要自己再寫
    /// 一次；`true` 就不能再寫。
    ///
    /// 早期資料沒有前向保密，也可能被處理不只一次，例如連線中斷、換一條連線重送之後，所以只該放重複執行
    /// 也無妨的要求。連線失敗時，伺服器可能已經處理過它。以常數時間處理秘密；整體時間隨公開的協商內容
    /// 而變。
    pub fn connect_with_early_data(
        transport: S,
        params: &TlsClientParams,
        early_data: &[u8],
    ) -> Result<Self, TlsError> {
        let layer = HandshakeLayer::new(transport, true);
        handshake::run(Self::start_client(layer, params, early_data))
    }

    /// 以伺服器的身分握手。
    ///
    /// 用戶端送了早期資料，伺服器也接受時，它就是之後讀到的第一批資料；這時握手已經完成，和一般的資料
    /// 一樣可信。失敗時會盡力把警示送給對方，並丟棄傳輸。以常數時間處理秘密；整體時間隨公開的協商內容
    /// 而變。
    pub fn accept(transport: S, params: &TlsServerParams) -> Result<Self, TlsError> {
        Self::accept_early(transport, params)?.finish()
    }

    /// 以伺服器的身分握手，但送出自己的訊息之後就先回來，讓呼叫者提早處理早期資料。
    ///
    /// 沒有早期資料也會成功，只是讀不到東西；接著呼叫 [`TlsEarlyStream::finish`] 即可。提早處理的風險見
    /// [`TlsEarlyStream`]。失敗時會盡力把警示送給對方，並丟棄傳輸。以常數時間處理秘密；整體時間隨公開的
    /// 協商內容而變。
    pub fn accept_early(
        transport: S,
        params: &TlsServerParams,
    ) -> Result<TlsEarlyStream<'_, S>, TlsError> {
        let layer = HandshakeLayer::new(transport, false);
        handshake::run(Self::start_server(layer, params))
    }

    pub(super) async fn start_client(
        mut layer: HandshakeLayer<S>,
        params: &TlsClientParams,
        early_data: &[u8],
    ) -> Result<Self, TlsError> {
        let result = handshake::connect(&mut layer, params, early_data).await;
        Self::finish(layer, params.settings().crypto(), result)
    }

    pub(super) async fn start_server(
        mut layer: HandshakeLayer<S>,
        params: &TlsServerParams,
    ) -> Result<TlsEarlyStream<'_, S>, TlsError> {
        let (result, unfinished) = match handshake::accept(&mut layer, params).await {
            Ok((session, unfinished)) => (Ok(session), unfinished),
            Err(error) => (Err(error), None),
        };
        let stream = Self::finish(layer, params.settings().crypto(), result)?;
        Ok(TlsEarlyStream::new(stream, unfinished, params))
    }

    fn finish(
        mut layer: HandshakeLayer<S>,
        crypto: &TlsCrypto,
        result: Result<Session, TlsError>,
    ) -> Result<Self, TlsError> {
        match result {
            Ok(session) => Ok(Self {
                layer,
                crypto: crypto.clone(),
                session,
                pending: Secret::new(Vec::new()),
                consumed: 0,
                messages: 0,
                key_update_requested: false,
                read_closed: false,
                write_closed: false,
                failed: false,
            }),
            Err(error) => {
                layer.send_fatal(&error);
                Err(error)
            }
        }
    }

    fn is_tls13(&self) -> bool {
        self.session.version == ProtocolVersion::TLS_1_3
    }

    // 讀到下一段應用資料；false 表示對方已經正常結束
    fn fill(&mut self) -> Result<bool, TlsError> {
        loop {
            match handshake::run(
                self.layer
                    .next_event(self.session.version == ProtocolVersion::TLS_1_3),
            )? {
                Event::ApplicationData(_) if self.is_authentication_partial() => {
                    return Err(TlsError::unexpected(
                        "application data inside the client's authentication",
                    ));
                }
                Event::ApplicationData(data) if data.is_empty() => {}
                Event::ApplicationData(data) => {
                    self.messages = 0;
                    self.put_pending(data);
                    return Ok(true);
                }
                Event::Message(message) => {
                    self.messages += 1;
                    if self.messages > MAX_MESSAGES_WITHOUT_DATA {
                        return Err(TlsError::unexpected("too many messages without data"));
                    }
                    self.post_handshake(&message)?;
                }
                Event::ChangeCipherSpec => {
                    return Err(TlsError::unexpected(
                        "change_cipher_spec after the handshake",
                    ));
                }
                Event::CloseNotify => {
                    self.read_closed = true;
                    // TLS 1.2 要立刻回應並停止寫入；TLS 1.3 可以繼續寫（RFC 8446 第 6.1 節）
                    if !self.is_tls13() && !self.write_closed {
                        self.write_closed = true;
                        let _ = self.layer.send_warning(AlertDescription::CLOSE_NOTIFY);
                    }
                    return Ok(false);
                }
            }
        }
    }

    fn is_authentication_partial(&self) -> bool {
        matches!(&self.session.post_handshake, Some(PostHandshake::Server(server)) if server.is_partial())
    }

    fn post_handshake(&mut self, message: &Message) -> Result<(), TlsError> {
        let is_client = self.session.is_client;
        if !self.is_tls13() {
            let renegotiation = if is_client {
                HandshakeType::HELLO_REQUEST
            } else {
                HandshakeType::CLIENT_HELLO
            };
            if message.kind() != renegotiation {
                return Err(TlsError::unexpected(
                    "handshake message after the handshake",
                ));
            }
            // 不重新協商，但連線可以繼續（RFC 5246 第 7.2.2 節）
            if self.write_closed {
                return Ok(());
            }
            return self.layer.send_warning(AlertDescription::NO_RENEGOTIATION);
        }
        if self.is_authentication_partial() {
            return self.authenticate(message);
        }
        match message.kind() {
            HandshakeType::CERTIFICATE_REQUEST if is_client => self.authenticate(message),
            HandshakeType::CERTIFICATE if !is_client => self.authenticate(message),
            HandshakeType::KEY_UPDATE => {
                let requested = match message.body() {
                    [0] => false,
                    [1] => true,
                    [_] => return Err(TlsError::illegal("invalid KeyUpdate")),
                    _ => return Err(TlsError::decode("malformed KeyUpdate")),
                };
                let suite = self.session.suite;
                if let Some(traffic) = &mut self.session.traffic {
                    traffic.read = next_traffic_secret(&self.crypto, suite.hash, &traffic.read)?;
                    let cipher = traffic_cipher(&self.crypto, suite, &traffic.read)?;
                    self.layer.set_read_cipher(cipher)?;
                }
                self.key_update_requested |= requested;
                Ok(())
            }
            HandshakeType::NEW_SESSION_TICKET if is_client => {
                self.receive_ticket(&NewSessionTicket::decode(message.body())?)
            }
            _ => Err(TlsError::unexpected(
                "handshake message after the handshake",
            )),
        }
    }

    // 用戶端回應憑證要求，或伺服器收下回應
    fn authenticate(&mut self, message: &Message) -> Result<(), TlsError> {
        let session = &mut self.session;
        let hash = session.suite.hash;
        match (&mut session.post_handshake, &session.traffic) {
            // 已經送出 close_notify 就不能再回應
            (Some(PostHandshake::Client(_)), _) if self.write_closed => Ok(()),
            (Some(PostHandshake::Client(client)), Some(traffic)) => {
                client.respond(&mut self.layer, hash, &traffic.write, message)
            }
            (Some(PostHandshake::Server(server)), Some(traffic)) => {
                let answer = server.receive(&mut self.layer, hash, &traffic.read, message)?;
                if let Some(identity) = answer {
                    session.peer.identity = identity;
                }
                Ok(())
            }
            _ => Err(TlsError::unexpected(
                "handshake message after the handshake",
            )),
        }
    }

    // 沒有設定快取就丟棄；期限超過七天的以七天計（RFC 8446 第 4.6.1 節）
    fn receive_ticket(&mut self, ticket: &NewSessionTicket) -> Result<(), TlsError> {
        let session = &self.session;
        let Some(receiver) = &session.tickets else {
            return Ok(());
        };
        let secret = resumption_psk(
            &self.crypto,
            session.suite.hash,
            &receiver.resumption_master_secret,
            &ticket.nonce,
        )?;
        let stored = StoredSession {
            version: session.version,
            suite: session.suite,
            secret,
            id: ticket.ticket.clone(),
            is_ticket: true,
            age_add: ticket.age_add,
            max_early_data: ticket.max_early_data,
            protocol: session.protocol.clone(),
            server_name: None,
            peer_identity: session.peer.identity.clone(),
            own_certificate: None,
            ocsp_response: session.peer.ocsp_response.clone(),
            psk_identity: session.peer.psk_identity.clone(),
            created: Instant::now(),
            lifetime: Duration::from_secs(ticket.lifetime.min(MAX_TICKET_LIFETIME).into()),
        };
        receiver.sessions.put_tls13(&receiver.key, stored);
        Ok(())
    }

    fn queue_key_update(&mut self, request: bool) -> Result<(), TlsError> {
        let suite = self.session.suite;
        if let Some(traffic) = &mut self.session.traffic {
            self.layer
                .queue_post_handshake(HandshakeType::KEY_UPDATE, &[u8::from(request)])?;
            traffic.write = next_traffic_secret(&self.crypto, suite.hash, &traffic.write)?;
            let cipher = traffic_cipher(&self.crypto, suite, &traffic.write)?;
            self.layer.records_mut().set_write_cipher(cipher);
            self.key_update_requested = false;
        }
        Ok(())
    }

    fn check_writable(&self) -> io::Result<()> {
        self.check_failed()?;
        if self.write_closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "the TLS connection is closed for writing",
            ));
        }
        Ok(())
    }

    pub(super) fn check_failed(&self) -> io::Result<()> {
        if self.failed {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "the TLS connection has failed",
            ));
        }
        Ok(())
    }

    // 逾時之類的傳輸錯誤可以重試；其餘的錯誤讓連線作廢，並通知對方
    pub(super) fn fail(&mut self, error: TlsError) -> TlsError {
        let retry = matches!(&error, TlsError::Io(error) if matches!(
            error.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
        ));
        if !retry {
            self.failed = true;
            // 傳輸中斷不代表 session 有問題，致命的警示才是
            if let (Some(cached), false) = (&self.session.cached, matches!(error, TlsError::Io(_)))
            {
                cached.forget();
            }
            if !self.write_closed {
                self.layer.send_fatal(&error);
            }
        }
        error
    }

    /// 換掉自己寫入的金鑰，並要求對方也換（RFC 8446 第 4.6.3 節）。
    ///
    /// 寫滿 2²⁴ 筆記錄時會自動換，通常不必呼叫。TLS 1.2 沒有這個機制，回傳 `Unsupported`。常數時間。
    pub fn update_keys(&mut self) -> Result<(), TlsError> {
        self.check_writable()?;
        if !self.is_tls13() {
            return Err(TlsError::Io(io::Error::new(
                io::ErrorKind::Unsupported,
                "TLS 1.2 has no key update",
            )));
        }
        self.queue_key_update(true)
            .and_then(|()| self.layer.flush())
            .map_err(|error| self.fail(error))
    }

    /// 伺服器在握手之後要求用戶端憑證（RFC 8446 第 4.6.2 節），例如等到對方要用受保護的資源時。
    ///
    /// 只送出要求，不等回應。回應在之後讀取應用資料時處理，沒有資料可讀時，讀取會一直等下去，所以通常
    /// 接著要讓用戶端送點東西。[`is_client_certificate_pending`](Self::is_client_certificate_pending)
    /// 變回 `false` 時，[`peer_certificates`](Self::peer_certificates) 就是這次的結果，取代原本的：
    /// 用戶端拒絕出示就是空的，要不要繼續由呼叫者決定。憑證驗證不過則讀取失敗，連線作廢。
    ///
    /// 已經在等回應時，重複呼叫沒有作用。需要 TLS 1.3、
    /// [`with_post_handshake_client_certificate`](TlsServerParams::with_post_handshake_client_certificate)，
    /// 以及用戶端表示過願意；少了任何一項都回傳 `Unsupported`，連線不受影響。常數時間。
    pub fn request_client_certificate(&mut self) -> Result<(), TlsError> {
        self.check_writable()?;
        let Some(PostHandshake::Server(server)) = &mut self.session.post_handshake else {
            return Err(TlsError::Io(io::Error::new(
                io::ErrorKind::Unsupported,
                "post-handshake client authentication was not negotiated",
            )));
        };
        server
            .request(&mut self.layer)
            .map_err(|error| self.fail(error))
    }

    /// 送出 `close_notify`，之後不能再寫，但還能讀到對方結束為止。重複呼叫沒有作用。常數時間。
    pub fn close(&mut self) -> Result<(), TlsError> {
        self.check_failed()?;
        if self.write_closed {
            return self.layer.flush();
        }
        self.write_closed = true;
        self.layer
            .send_warning(AlertDescription::CLOSE_NOTIFY)
            .map_err(|error| self.fail(error))
    }
}

impl<S> TlsStream<S> {
    pub(super) fn has_pending(&self) -> bool {
        self.consumed < self.pending.len()
    }

    pub(super) fn put_pending(&mut self, data: Secret) {
        self.pending = data;
        self.consumed = 0;
    }

    pub(super) fn take_pending(&mut self) -> Secret {
        let rest = Secret::new(self.pending[self.consumed..].to_vec());
        self.put_pending(Secret::new(Vec::new()));
        rest
    }

    // 盡量讀出已經解開的資料
    pub(super) fn read_pending(&mut self, buf: &mut [u8]) -> usize {
        let available = &self.pending[self.consumed..];
        let len = available.len().min(buf.len());
        buf[..len].copy_from_slice(&available[..len]);
        self.consumed += len;
        if !self.has_pending() {
            // 換掉時舊的內容會被清除
            self.put_pending(Secret::new(Vec::new()));
        }
        len
    }

    /// 協商出來的版本。常數時間。
    pub fn protocol_version(&self) -> ProtocolVersion {
        self.session.version
    }

    /// 協商出來的 cipher suite。常數時間。
    pub fn cipher_suite(&self) -> CipherSuite {
        self.session.suite.suite
    }

    /// 金鑰交換用的群組；恢復 TLS 1.2 的 session 時沒有交換金鑰，是 `None`。常數時間。
    pub fn named_group(&self) -> Option<NamedGroup> {
        self.session.group
    }

    /// 以 ALPN 協商出來的應用協定。常數時間。
    pub fn application_protocol(&self) -> Option<&ProtocolName> {
        self.session.protocol.as_ref()
    }

    /// 伺服器收到的 SNI；用戶端這一側永遠是 `None`。常數時間。
    pub fn server_name(&self) -> Option<&str> {
        self.session.server_name.as_deref()
    }

    /// 對方的憑證鏈，已經通過驗證；對方沒有出示憑證，或只給原始公鑰時是空的。
    ///
    /// 恢復的連線沿用當初的憑證鏈，恢復時重新驗證過；握手之後才出示的不會留到恢復的連線。常數時間。
    pub fn peer_certificates(&self) -> &[X509Certificate] {
        self.session.peer.identity.chain()
    }

    /// 對方用來證明身分的原始公鑰（RFC 7250），已經通過驗證；以憑證或預先共享金鑰驗證時是 `None`。常數時間。
    pub fn peer_raw_public_key(&self) -> Option<&SubjectPublicKeyInfo> {
        self.session.peer.identity.raw_public_key()
    }

    /// 伺服器是否還在等用戶端回應握手後的憑證要求。常數時間。
    pub fn is_client_certificate_pending(&self) -> bool {
        matches!(&self.session.post_handshake, Some(PostHandshake::Server(server)) if server.is_pending())
    }

    /// 雙方用來互相驗證的預先共享金鑰的名稱；以憑證驗證時是 `None`。
    ///
    /// 恢復的連線沿用當初的名稱。常數時間。
    pub fn psk_identity(&self) -> Option<&[u8]> {
        self.session.peer.psk_identity.as_deref()
    }

    /// 用戶端以 SRP 登入的帳號；不是以 SRP 驗證時是 `None`。常數時間。
    #[cfg(feature = "legacy")]
    pub fn srp_identity(&self) -> Option<&[u8]> {
        self.session.peer.srp_identity.as_deref()
    }

    /// 伺服器是否接受了早期資料；用戶端看到 `false` 時要自己再寫一次。常數時間。
    pub fn is_early_data_accepted(&self) -> bool {
        self.session.early_data_accepted
    }

    /// 這條連線是否恢復自先前的 session。常數時間。
    pub fn is_resumed(&self) -> bool {
        self.session.peer.resumed
    }

    /// 匯出綁定這條連線的金鑰材料（RFC 5705 與 RFC 8446 第 7.5 節）。
    ///
    /// TLS 1.2 沒有協商 extended master secret 時拒絕，因為那樣匯出的值可能不專屬於這條連線。常數時間。
    pub fn export_keying_material(
        &self,
        label: &str,
        context: Option<&[u8]>,
        len: usize,
    ) -> Result<Zeroizing<Vec<u8>>, TlsError> {
        let hash = self.session.hash();
        self.session
            .exporter
            .export(&self.crypto, hash, label, context, len)
    }

    /// 把上層的驗證綁定到這條連線的值；這條連線沒有這一種時是 `None`，原因見 [`ChannelBinding`]。
    ///
    /// 沒有協商 extended master secret 的連線只有 [`ChannelBinding::TlsServerEndPoint`]，因為其餘兩種不足以
    /// 區分兩條連線。秘密以常數時間處理；整體時間隨公開的憑證而變。
    pub fn channel_binding(&self, binding: ChannelBinding) -> Result<Option<Vec<u8>>, TlsError> {
        self.session.channel_binding(&self.crypto, binding)
    }

    /// 底層的傳輸，可以用來設逾時。常數時間。
    pub fn get_ref(&self) -> &S {
        self.layer.records().transport()
    }

    /// 底層的傳輸。直接讀寫它會破壞 TLS 連線。常數時間。
    pub fn get_mut(&mut self) -> &mut S {
        self.layer.records_mut().transport_mut()
    }

    /// 取回底層的傳輸，不送 `close_notify`。常數時間。
    pub fn into_inner(self) -> S {
        self.layer.into_transport()
    }
}

impl<S: Read + Write> Read for TlsStream<S> {
    /// 讀取應用資料。對方以 `close_notify` 正常結束時回傳 0；連線直接中斷是 `UnexpectedEof`，
    /// 因為資料可能被截斷了。
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if !self.has_pending() {
            if self.read_closed {
                return Ok(0);
            }
            self.check_failed()?;
            match self.fill() {
                Ok(true) => {}
                Ok(false) => return Ok(0),
                Err(error) => return Err(self.fail(error).into()),
            }
        }
        Ok(self.read_pending(buf))
    }
}

impl<S: Read + Write> Write for TlsStream<S> {
    /// 加密並送出最多 2¹⁴ 位元組，成為一筆記錄。
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.check_writable()?;
        if buf.is_empty() {
            return Ok(0);
        }
        // 上次沒送完的先送完，才收新的資料
        let result = self.layer.flush();
        result.map_err(|error| self.fail(error))?;
        let len = buf.len().min(MAX_PLAINTEXT);
        let expired = self.is_tls13() && self.layer.records().written_records() >= RECORDS_PER_KEY;
        let mut result = Ok(());
        if self.key_update_requested || expired {
            result = self.queue_key_update(false);
        }
        result
            .and_then(|()| self.layer.queue_application_data(&buf[..len]))
            .map_err(|error| self.fail(error))?;
        // 資料已經收下並加密；逾時的話留著，下次寫入或 flush 時再送
        match self.layer.flush().map_err(|error| self.fail(error)) {
            Err(error) if self.failed => Err(error.into()),
            _ => Ok(len),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.check_failed()?;
        let result = self.layer.flush();
        Ok(result.map_err(|error| self.fail(error))?)
    }
}
