use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use crate::handshake::HandshakeLayer;
use crate::{TlsBuffer, TlsClientParams, TlsError, TlsServerParams, TlsStream};

type Progress = Pin<Box<dyn Future<Output = Result<TlsStream<TlsBuffer>, TlsError>> + Send>>;

/// 在記憶體裡進行到一半的握手，不做 I/O 也不會等待，給事件迴圈或非同步執行環境使用。
///
/// 每一輪先呼叫 [`advance`](Self::advance)，把 [`buffer`](Self::buffer) 的輸出送往網路；還沒完成就等網路
/// 來了資料，放進 `buffer` 再來一輪。完成之後得到的 [`TlsStream`] 以它的
/// [`get_mut`](TlsStream::get_mut) 收送同樣的緩衝區，讀取時資料不夠是 `WouldBlock`，放進更多再讀。
///
/// ```
/// use std::io::{self, Read, Write};
/// use tc_tls::{PreSharedKey, TlsBuffer, TlsClientParams, TlsHandshake, TlsServerParams};
/// # use std::sync::Arc;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let key = PreSharedKey::new("device", [0x5A; 32]);
/// let client = TlsClientParams::with_pre_shared_keys_only("server.example", vec![key.clone()]);
/// let server = TlsServerParams::new(Vec::new()).with_pre_shared_keys(Arc::new(vec![key]));
/// let mut client = TlsHandshake::connect(&client);
/// let mut server = TlsHandshake::accept(&server);
///
/// // 這裡直接把一邊的輸出交給另一邊，實際上中間是網路
/// let transfer = |from: &mut TlsBuffer, to: &mut TlsBuffer| to.push_input(&from.take_output());
/// let (mut client_stream, mut server_stream) = (None, None);
/// while client_stream.is_none() || server_stream.is_none() {
///     if client_stream.is_none() {
///         client_stream = client.advance()?;
///     }
///     transfer(client.buffer(), server.buffer());
///     if server_stream.is_none() {
///         server_stream = server.advance()?;
///     }
///     transfer(server.buffer(), client.buffer());
/// }
/// let (mut client, mut server) = (client_stream.unwrap(), server_stream.unwrap());
///
/// let mut received = [0; 16];
/// let error = server.read(&mut received).unwrap_err();
/// assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
/// client.write_all(b"hello")?;
/// transfer(client.get_mut(), server.get_mut());
/// assert_eq!(server.read(&mut received)?, 5);
/// # Ok(())
/// # }
/// ```
pub struct TlsHandshake {
    buffer: TlsBuffer,
    // 完成或失敗之後就沒有了
    progress: Option<Progress>,
}

impl TlsHandshake {
    /// 以用戶端的身分開始握手。設定有問題時，第一次 [`advance`](Self::advance) 才會回報。常數時間。
    pub fn connect(params: &TlsClientParams) -> Self {
        Self::connect_with_early_data(params, &[])
    }

    /// 同 [`connect`](Self::connect)，並盡量讓 `early_data` 跟著第一則訊息送出；**先看
    /// [`TlsStream::connect_with_early_data`] 的注意事項**。常數時間。
    pub fn connect_with_early_data(params: &TlsClientParams, early_data: &[u8]) -> Self {
        let (params, early_data) = (params.clone(), early_data.to_vec());
        Self::start(true, |layer| {
            Box::pin(async move { TlsStream::start_client(layer, &params, &early_data).await })
        })
    }

    /// 以伺服器的身分開始握手。
    ///
    /// 接受的早期資料成為連線上一般資料的開頭；要提早處理只能用阻塞式的 [`TlsStream::accept_early`]。
    /// 常數時間。
    pub fn accept(params: &TlsServerParams) -> Self {
        let params = params.clone();
        Self::start(false, |layer| {
            Box::pin(async move {
                let early = TlsStream::start_server(layer, &params).await?;
                early.complete().await
            })
        })
    }

    fn start(
        is_client: bool,
        progress: impl FnOnce(HandshakeLayer<TlsBuffer>) -> Progress,
    ) -> Self {
        let buffer = TlsBuffer::new();
        let mut layer = HandshakeLayer::new(buffer.share(), is_client);
        layer.records_mut().set_yields(true);
        Self {
            progress: Some(progress(layer)),
            buffer,
        }
    }

    /// 和網路交換位元組的緩衝區。常數時間。
    pub fn buffer(&mut self) -> &mut TlsBuffer {
        &mut self.buffer
    }

    /// 盡量往前做，直到完成或需要更多輸入；後者是 `None`。
    ///
    /// 不論結果如何，之後都要把緩衝區的輸出送出去：失敗時裡面是給對方的警示。完成或失敗之後不能再呼叫。
    /// 以常數時間處理秘密；整體時間隨公開的協商內容而變。
    pub fn advance(&mut self) -> Result<Option<TlsStream<TlsBuffer>>, TlsError> {
        let Some(progress) = &mut self.progress else {
            return Err(TlsError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the handshake has already ended",
            )));
        };
        // 由呼叫者決定何時再試，不需要喚醒
        match progress
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Pending => Ok(None),
            Poll::Ready(result) => {
                self.progress = None;
                let mut stream = result?;
                // 之後資料不夠時，讓讀取的呼叫者看到 WouldBlock
                stream.layer.records_mut().set_yields(false);
                Ok(Some(stream))
            }
        }
    }
}
