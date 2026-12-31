use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::Arc;

use super::TlsEarlyStream;
use crate::{TlsError, TlsServerParams, TlsStream};

/// 接受 TLS 連線的 TCP 監聽器。
pub struct TlsListener {
    listener: TcpListener,
    params: Arc<TlsServerParams>,
}

impl TlsListener {
    /// 綁定位址並開始監聽。變動時間，只能用於公開值：不處理任何秘密。
    pub fn bind(address: impl ToSocketAddrs, params: TlsServerParams) -> io::Result<Self> {
        TcpListener::bind(address).map(|listener| Self::new(listener, params))
    }

    /// 使用已經在監聽的 TCP 監聽器。常數時間。
    pub fn new(listener: TcpListener, params: TlsServerParams) -> Self {
        Self {
            listener,
            params: Arc::new(params),
        }
    }

    /// 等一條 TCP 連線並完成握手。
    ///
    /// 握手期間會擋住下一條連線，也沒有逾時，遇到不說話的用戶端就停在這裡。對外的服務應該由
    /// [`get_ref`](Self::get_ref) 取得 TCP 監聽器自己 `accept`、設逾時，再於各自的執行緒呼叫
    /// [`TlsStream::accept`]。以常數時間處理秘密；整體時間隨公開的協商內容而變。
    pub fn accept(&self) -> Result<(TlsStream<TcpStream>, SocketAddr), TlsError> {
        let (transport, address) = self.listener.accept()?;
        Ok((TlsStream::accept(transport, &self.params)?, address))
    }

    /// 同 [`accept`](Self::accept)，但先回來處理早期資料，見 [`TlsStream::accept_early`]。
    /// 以常數時間處理秘密；整體時間隨公開的協商內容而變。
    pub fn accept_early(&self) -> Result<(TlsEarlyStream<'_, TcpStream>, SocketAddr), TlsError> {
        let (transport, address) = self.listener.accept()?;
        Ok((TlsStream::accept_early(transport, &self.params)?, address))
    }

    /// 底層的 TCP 監聽器。常數時間。
    pub fn get_ref(&self) -> &TcpListener {
        &self.listener
    }

    /// 握手的參數。常數時間。
    pub fn params(&self) -> &Arc<TlsServerParams> {
        &self.params
    }
}
