use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

#[derive(Default)]
struct State {
    input: Vec<u8>,
    // input 開頭已經讀走的部分
    consumed: usize,
    input_closed: bool,
    output: Vec<u8>,
}

/// 記憶體裡的傳輸：收到的位元組由呼叫者放進來，要送的由呼叫者拿走，自己不做任何 I/O。
///
/// 讓 [`TlsStream`](crate::TlsStream) 用在非阻塞的環境；對應 Bouncy Castle 不帶串流的 `TlsProtocol`
/// 那組 `OfferInput` 與 `ReadOutput`。由 [`TlsHandshake`](crate::TlsHandshake) 建立。
///
/// 讀取時沒有資料是 `WouldBlock`。寫入永遠成功，所以送不出去時要自己停止寫入，不然會一直累積。
pub struct TlsBuffer(Arc<Mutex<State>>);

impl TlsBuffer {
    pub(super) fn new() -> Self {
        Self(Arc::default())
    }

    // 指向同一塊緩衝區：握手中的連線拿著一份，呼叫者從另一份存取
    pub(super) fn share(&self) -> Self {
        Self(self.0.clone())
    }

    // 裡面沒有會被中斷而不一致的步驟，所以別處的 panic 不影響它
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// 放進由網路收到的位元組，長短與切割都不拘。常數時間。
    pub fn push_input(&mut self, bytes: &[u8]) {
        let mut state = self.state();
        let consumed = std::mem::take(&mut state.consumed);
        state.input.drain(..consumed);
        state.input.extend_from_slice(bytes);
    }

    /// 網路連線已經結束，不會再有輸入。對方沒有先以 `close_notify` 結束的話，讀取會是
    /// `UnexpectedEof`。常數時間。
    pub fn close_input(&mut self) {
        self.state().input_closed = true;
    }

    /// 是否有要送往網路的位元組。握手、讀取、寫入與關閉都可能產生，失敗時也會有警示要送。常數時間。
    pub fn has_output(&self) -> bool {
        !self.state().output.is_empty()
    }

    /// 拿走要送往網路的位元組，要依序全部送出。常數時間。
    pub fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.state().output)
    }
}

impl Read for TlsBuffer {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut state = self.state();
        let available = &state.input[state.consumed..];
        if available.is_empty() && !state.input_closed && !buf.is_empty() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let len = available.len().min(buf.len());
        buf[..len].copy_from_slice(&available[..len]);
        state.consumed += len;
        Ok(len)
    }
}

impl Write for TlsBuffer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.state().output.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
