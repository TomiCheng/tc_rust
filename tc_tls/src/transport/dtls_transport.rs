use std::io;
use std::time::{Duration, Instant};

use tc_asn1_x509::cert::SubjectPublicKeyInfo;
use tc_x509::cert::X509Certificate;
use tc_zeroize::Zeroizing;

use super::DtlsRequest;
use crate::crypto::{Secret, TlsCrypto};
use crate::dtls_records::Epoch;
use crate::handshake::{self, DtlsEvent, DtlsLayer, Session};
use crate::protocol::{AlertDescription, NamedGroup, ProtocolName, SrtpProtectionProfile};
use crate::{
    ChannelBinding, CipherSuite, DatagramTransport, ProtocolVersion, TlsClientParams, TlsError,
    TlsServerParams,
};

/// 架在資料包傳輸上的 DTLS 1.2 連線（RFC 6347），握手完成後才存在；對應 Bouncy Castle 的
/// `DtlsTransport`。
///
/// 握手的訊息會重送，應用資料不會：和底下的傳輸一樣可能遺失、亂序，但不會重複，也不會被竄改。解不開或重播
/// 的資料包安靜丟掉，不影響連線。
///
/// 對方可能沒收到握手的最後一則訊息，要靠 [`receive`](Self::receive) 重送，所以握手之後即使只打算送資料，
/// 也要持續呼叫它。丟棄時**不會**送出 `close_notify`；結束前要自己呼叫 [`close`](Self::close)。它也可能
/// 遺失，因此沒收到對方的 `close_notify` 不代表連線還活著，應用程式要有自己的逾時。
pub struct DtlsTransport<T> {
    layer: DtlsLayer<T>,
    crypto: TlsCrypto,
    session: Session,
    // 上次給的緩衝區放不下的資料
    pending: Option<Secret>,
    read_closed: bool,
    write_closed: bool,
    failed: bool,
}

impl<T: DatagramTransport> DtlsTransport<T> {
    /// 以用戶端的身分握手。
    ///
    /// 期限見 [`with_dtls_handshake_timeout`](crate::TlsSettings::with_dtls_handshake_timeout)。失敗時會
    /// 盡力把警示送給對方，並丟棄傳輸。以常數時間處理秘密；整體時間隨公開的協商內容而變。
    pub fn connect(transport: T, params: &TlsClientParams) -> Result<Self, TlsError> {
        let mut layer = DtlsLayer::new(transport, params.settings(), true);
        let result = handshake::run(handshake::connect_dtls(&mut layer, params));
        Self::finish(layer, params.settings().crypto(), result)
    }

    /// 以伺服器的身分握手，由第一則 ClientHello 開始。
    ///
    /// **不檢查用戶端的位址是不是偽造的**，只適合已經確認過對象的傳輸；對外開放的伺服器要用
    /// [`DtlsVerifier`](crate::DtlsVerifier) 與 [`accept_verified`](Self::accept_verified)。其餘同
    /// [`connect`](Self::connect)。以常數時間處理秘密；整體時間隨公開的協商內容而變。
    pub fn accept(transport: T, params: &TlsServerParams) -> Result<Self, TlsError> {
        let layer = DtlsLayer::new(transport, params.settings(), false);
        Self::accept_layer(layer, params)
    }

    /// 以伺服器的身分，由通過 [`DtlsVerifier`](crate::DtlsVerifier) 的 ClientHello 接續握手。
    ///
    /// `transport` 只能收送那一個用戶端的資料包。以常數時間處理秘密；整體時間隨公開的協商內容而變。
    pub fn accept_verified(
        transport: T,
        params: &TlsServerParams,
        request: DtlsRequest,
    ) -> Result<Self, TlsError> {
        let layer = DtlsLayer::with_request(transport, params.settings(), request);
        Self::accept_layer(layer, params)
    }

    fn accept_layer(mut layer: DtlsLayer<T>, params: &TlsServerParams) -> Result<Self, TlsError> {
        let result = handshake::run(handshake::accept_dtls(&mut layer, params));
        Self::finish(layer, params.settings().crypto(), result)
    }

    fn finish(
        mut layer: DtlsLayer<T>,
        crypto: &TlsCrypto,
        result: Result<Session, TlsError>,
    ) -> Result<Self, TlsError> {
        match result {
            Ok(session) => {
                layer.finish();
                Ok(Self {
                    layer,
                    crypto: crypto.clone(),
                    session,
                    pending: None,
                    read_closed: false,
                    write_closed: false,
                    failed: false,
                })
            }
            Err(error) => {
                layer.send_fatal(&error);
                Err(error)
            }
        }
    }

    // 傳輸的錯誤可能只是一時的，例如 UDP 收到對方連接埠不通的通知；其餘的錯誤讓連線作廢
    fn fail(&mut self, error: TlsError) -> TlsError {
        if !matches!(error, TlsError::Io(_)) {
            self.failed = true;
            if let Some(cached) = &self.session.cached {
                cached.forget();
            }
            if !self.write_closed {
                self.layer.send_fatal(&error);
            }
        }
        error
    }

    fn check_failed(&self) -> io::Result<()> {
        if self.failed {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "the DTLS connection has failed",
            ));
        }
        Ok(())
    }

    // 下一份應用資料；false 表示對方已經正常結束
    fn fill(&mut self, until: Option<Instant>) -> Result<bool, TlsError> {
        loop {
            match self.layer.next_event(self.session.is_client, until)? {
                Some(DtlsEvent::ApplicationData(data)) => {
                    self.pending = Some(data);
                    return Ok(true);
                }
                Some(DtlsEvent::CloseNotify) => {
                    self.read_closed = true;
                    // 要立刻回應並停止寫入（RFC 5246 第 7.2.1 節）
                    if !self.write_closed {
                        self.write_closed = true;
                        let _ = self.layer.send_warning(AlertDescription::CLOSE_NOTIFY);
                    }
                    return Ok(false);
                }
                // 不重新協商，但連線可以繼續
                Some(DtlsEvent::Renegotiation) => {
                    if !self.write_closed {
                        self.layer
                            .send_warning(AlertDescription::NO_RENEGOTIATION)?;
                    }
                }
                None => {
                    return Err(TlsError::Io(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "no DTLS datagram arrived in time",
                    )));
                }
            }
        }
    }

    /// 收一份應用資料，寫進 `buffer` 並回傳長度，長度可以是零。對方以 `close_notify` 正常結束時是 `None`。
    ///
    /// `timeout` 是 `None` 時一直等下去，是零時只看有沒有現成的；時間到了是 `TimedOut`，可以再試。`buffer`
    /// 太短時是 `InvalidInput`，那份資料留著，換夠長的再收。其他傳輸的錯誤原樣回傳，連線仍然可用。常數時間。
    pub fn receive(
        &mut self,
        buffer: &mut [u8],
        timeout: Option<Duration>,
    ) -> io::Result<Option<usize>> {
        if self.pending.is_none() {
            if self.read_closed {
                return Ok(None);
            }
            self.check_failed()?;
            let until = timeout.and_then(|timeout| Instant::now().checked_add(timeout));
            match self.fill(until) {
                Ok(true) => {}
                Ok(false) => return Ok(None),
                Err(error) => return Err(self.fail(error).into()),
            }
        }
        let Some(data) = self.pending.take() else {
            return Ok(None);
        };
        let Some(target) = buffer.get_mut(..data.len()) else {
            self.pending = Some(data);
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the buffer is shorter than the DTLS datagram",
            ));
        };
        target.copy_from_slice(&data);
        Ok(Some(data.len()))
    }

    /// 加密並送出一份應用資料，自成一個資料包；太長是 `InvalidInput`。常數時間。
    pub fn send(&mut self, data: &[u8]) -> io::Result<()> {
        self.check_failed()?;
        if self.write_closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "the DTLS connection is closed for writing",
            ));
        }
        if data.len() > self.max_send_len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the data does not fit in one datagram",
            ));
        }
        let result = self.layer.send_application_data(data);
        Ok(result.map_err(|error| self.fail(error))?)
    }

    /// 一次最多能送多長的應用資料，由傳輸的 [`max_datagram_len`](DatagramTransport::max_datagram_len)
    /// 扣掉 DTLS 自己用的。常數時間。
    pub fn max_send_len(&self) -> usize {
        self.layer.records().max_content_len(Epoch::Protected)
    }

    /// 送出 `close_notify`，之後不能再寫，但還能收到對方結束為止。重複呼叫沒有作用。常數時間。
    pub fn close(&mut self) -> Result<(), TlsError> {
        self.check_failed()?;
        if self.write_closed {
            return Ok(());
        }
        self.write_closed = true;
        self.layer.send_warning(AlertDescription::CLOSE_NOTIFY)
    }
}

impl<T> DtlsTransport<T> {
    /// 協商出來的版本；沒有開 `legacy` feature 就一定是 DTLS 1.2。常數時間。
    pub fn protocol_version(&self) -> ProtocolVersion {
        self.session.version
    }

    /// 協商出來的 cipher suite。常數時間。
    pub fn cipher_suite(&self) -> CipherSuite {
        self.session.suite.suite
    }

    /// 金鑰交換用的群組；恢復 session 時沒有交換金鑰，是 `None`。常數時間。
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
    /// 恢復的連線沿用當初的憑證鏈，恢復時重新驗證過。常數時間。
    pub fn peer_certificates(&self) -> &[X509Certificate] {
        self.session.peer.identity.chain()
    }

    /// 對方用來證明身分的原始公鑰（RFC 7250），已經通過驗證；以憑證或預先共享金鑰驗證時是 `None`。常數時間。
    pub fn peer_raw_public_key(&self) -> Option<&SubjectPublicKeyInfo> {
        self.session.peer.identity.raw_public_key()
    }

    /// 雙方用來互相驗證的預先共享金鑰的名稱；以憑證驗證時是 `None`。常數時間。
    pub fn psk_identity(&self) -> Option<&[u8]> {
        self.session.peer.psk_identity.as_deref()
    }

    /// 用戶端以 SRP 登入的帳號；不是以 SRP 驗證時是 `None`。常數時間。
    #[cfg(feature = "legacy")]
    pub fn srp_identity(&self) -> Option<&[u8]> {
        self.session.peer.srp_identity.as_deref()
    }

    /// 這條連線是否恢復自先前的 session。常數時間。
    pub fn is_resumed(&self) -> bool {
        self.session.peer.resumed
    }

    /// 協商出來的 SRTP 保護方式（RFC 5764）；沒有協商，或沒有共同的就是 `None`。常數時間。
    ///
    /// 主金鑰由 [`export_keying_material`](Self::export_keying_material) 匯出，標籤是 `EXTRACTOR-dtls_srtp`，
    /// 沒有 context，長度是金鑰與 salt 的兩倍；內容依序是用戶端的金鑰、伺服器的金鑰、用戶端的 salt、伺服器的
    /// salt，各自用來加密那一方送出的媒體。SRTP 的封包由應用程式與 DTLS 的分開：RFC 7983 以第一個位元組
    /// 區分，20 到 63 是 DTLS。
    pub fn srtp_protection_profile(&self) -> Option<SrtpProtectionProfile> {
        self.session.srtp_profile
    }

    /// 對方加密的記錄帶著的編號（RFC 9146）；沒有協商，或自己給的長度是零，就是 `None`。常數時間。
    ///
    /// 資料包的第一個位元組是 25 時，由第 12 個位元組起就是這個編號，所以服務很多用戶端的傳輸可以用它找出
    /// 連線，即使來源位址換了。位址可以偽造：[`receive`](Self::receive) 收下那個資料包，也就是驗證過之後，
    /// 才把之後的資料送到新的位址。
    pub fn connection_id(&self) -> Option<&[u8]> {
        self.layer.records().local_connection_id()
    }

    /// 匯出綁定這條連線的金鑰材料（RFC 5705）。
    ///
    /// 沒有協商 extended master secret 時拒絕，因為那樣匯出的值可能不專屬於這條連線。常數時間。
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

    /// 底層的傳輸。常數時間。
    pub fn get_ref(&self) -> &T {
        self.layer.records().transport()
    }

    /// 底層的傳輸。直接收走它的資料包，連線就收不到。常數時間。
    pub fn get_mut(&mut self) -> &mut T {
        self.layer.records_mut().transport_mut()
    }

    /// 取回底層的傳輸，不送 `close_notify`。常數時間。
    pub fn into_inner(self) -> T {
        self.layer.into_transport()
    }
}
