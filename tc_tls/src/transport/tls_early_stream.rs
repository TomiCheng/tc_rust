use std::io::{self, Read, Write};

use tc_asn1_x509::cert::SubjectPublicKeyInfo;
use tc_x509::cert::X509Certificate;

use super::TlsStream;
use crate::crypto::Secret;
use crate::handshake::{self, Unfinished};
use crate::protocol::ProtocolName;
use crate::{TlsError, TlsServerParams};

/// 伺服器還沒收到用戶端 Finished 的連線，可以先處理早期資料（0-RTT，RFC 8446 第 2.3 節）。
///
/// 由 [`TlsStream::accept_early`] 得到。`Read` 讀出早期資料，回傳 0 表示用戶端說完了；`Write` 立刻送出
/// 回應，用戶端因此少等一次往返。最後一定要呼叫 [`finish`](Self::finish) 完成握手，才會得到一般的
/// [`TlsStream`]。
///
/// **早期資料的保護比較弱**，只該用來處理重複執行也無妨的要求：
///
/// - 沒有前向保密：ticket 的秘密洩漏就解得開。
/// - 這時還不知道對方現在是否在線上，只知道有人送來一份持有 ticket 的人寫的資料。同一張 ticket 的
///   早期資料最多接受一次，所以錄下來重送不會再被接受；但攻擊者可以攔下真正的連線，讓用戶端的應用程式
///   換一條連線重送同樣的要求，那是這一層擋不住的。
///
/// 沒有讀完的早期資料會留到 [`finish`](Self::finish) 之後，成為一般資料的開頭；那時用戶端已經證明自己
/// 在線上，所以不想處理早期資料的伺服器直接用 [`TlsStream::accept`] 就好。
pub struct TlsEarlyStream<'p, S> {
    stream: TlsStream<S>,
    // 只有 TLS 1.3 才有這個階段
    unfinished: Option<Unfinished>,
    params: &'p TlsServerParams,
}

impl<'p, S: Read + Write> TlsEarlyStream<'p, S> {
    pub(super) fn new(
        stream: TlsStream<S>,
        unfinished: Option<Unfinished>,
        params: &'p TlsServerParams,
    ) -> Self {
        Self {
            stream,
            unfinished,
            params,
        }
    }

    // 早期資料的下一段放進 stream；false 表示沒有了
    async fn fill(&mut self) -> Result<bool, TlsError> {
        let Some(unfinished) = &mut self.unfinished else {
            return Ok(false);
        };
        let data = unfinished.read_early_data(&mut self.stream.layer).await?;
        let more = data.is_some();
        if let Some(data) = data {
            self.stream.put_pending(data);
        }
        Ok(more)
    }

    /// 等用戶端完成握手，得到一般的連線。
    ///
    /// 還沒讀走的早期資料會先收進記憶體，最多是
    /// [`with_early_data`](TlsServerParams::with_early_data) 給的大小。失敗時會盡力把警示送給對方，
    /// 並丟棄傳輸。以常數時間處理秘密；整體時間隨公開的協商內容而變。
    pub fn finish(self) -> Result<TlsStream<S>, TlsError> {
        self.stream.check_failed()?;
        handshake::run(self.complete())
    }

    pub(super) async fn complete(mut self) -> Result<TlsStream<S>, TlsError> {
        match self.read_rest().await {
            Ok(()) => Ok(self.stream),
            Err(error) => {
                self.stream.layer.send_fatal(&error);
                Err(error)
            }
        }
    }

    async fn read_rest(&mut self) -> Result<(), TlsError> {
        let mut chunks = vec![self.stream.take_pending()];
        while self.fill().await? {
            chunks.push(self.stream.take_pending());
        }
        // 一次配足，搬移時才不會留下明文的複本
        let mut rest = Secret::new(Vec::with_capacity(chunks.iter().map(|c| c.len()).sum()));
        chunks
            .iter()
            .for_each(|chunk| rest.extend_from_slice(chunk));
        self.stream.put_pending(rest);
        match self.unfinished.take() {
            Some(unfinished) => {
                let stream = &mut self.stream;
                unfinished
                    .finish(&mut stream.layer, self.params, &mut stream.session)
                    .await
            }
            None => Ok(()),
        }
    }
}

impl<S> TlsEarlyStream<'_, S> {
    /// 是否接受了用戶端的早期資料；沒有的話，讀取一定回傳 0，也還不能寫。常數時間。
    pub fn is_early_data_accepted(&self) -> bool {
        self.stream.is_early_data_accepted()
    }

    /// 以 ALPN 協商出來的應用協定。常數時間。
    pub fn application_protocol(&self) -> Option<&ProtocolName> {
        self.stream.application_protocol()
    }

    /// 用戶端給的 SNI。常數時間。
    pub fn server_name(&self) -> Option<&str> {
        self.stream.server_name()
    }

    /// 早期資料所屬的 session 當初的用戶端憑證鏈，恢復時重新驗證過。常數時間。
    ///
    /// 沒有接受早期資料時是空的：這次握手的憑證要等 [`finish`](Self::finish) 之後才知道。
    pub fn peer_certificates(&self) -> &[X509Certificate] {
        if self.is_early_data_accepted() {
            self.stream.peer_certificates()
        } else {
            &[]
        }
    }

    /// 早期資料所屬的 session 當初的用戶端原始公鑰，恢復時重新驗證過；沒有接受早期資料時是 `None`。常數時間。
    pub fn peer_raw_public_key(&self) -> Option<&SubjectPublicKeyInfo> {
        self.stream
            .peer_raw_public_key()
            .filter(|_| self.is_early_data_accepted())
    }

    /// 早期資料所屬的 session 當初用的預先共享金鑰的名稱；沒有接受早期資料時是 `None`。常數時間。
    pub fn psk_identity(&self) -> Option<&[u8]> {
        self.stream
            .psk_identity()
            .filter(|_| self.is_early_data_accepted())
    }

    /// 底層的傳輸，可以用來設逾時。常數時間。
    pub fn get_ref(&self) -> &S {
        self.stream.get_ref()
    }
}

impl<S: Read + Write> Read for TlsEarlyStream<'_, S> {
    /// 讀取早期資料。用戶端說完了，或沒有接受早期資料時回傳 0。
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.stream.check_failed()?;
        if !self.stream.has_pending() {
            match handshake::run(self.fill()) {
                Ok(true) => {}
                Ok(false) => return Ok(0),
                Err(error) => return Err(self.stream.fail(error).into()),
            }
        }
        Ok(self.stream.read_pending(buf))
    }
}

impl<S: Read + Write> Write for TlsEarlyStream<'_, S> {
    /// 在握手完成之前就送出應用資料。沒有接受早期資料時回傳 `Unsupported`：那時還不知道對方是誰。
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if !self.is_early_data_accepted() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "early data was not accepted, finish the handshake first",
            ));
        }
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}
