use std::io;
use std::net::UdpSocket;
use std::time::Duration;

/// DTLS 底下收送資料包的傳輸，已經固定了對象；對應 Bouncy Castle 的 `DatagramTransport`。
///
/// 資料包可以遺失、重複或亂序，但不可以合併或拆開。連線過的 [`UdpSocket`] 已經實作。
pub trait DatagramTransport {
    /// 收一個資料包，寫進 `buffer` 並回傳長度；過了 `timeout` 還沒有就回傳 `None`。
    ///
    /// `timeout` 是 `None` 時一直等下去，是零時不等待。`buffer` 有 65535 位元組，放不下的部分可以丟掉。
    fn receive(
        &mut self,
        buffer: &mut [u8],
        timeout: Option<Duration>,
    ) -> io::Result<Option<usize>>;

    /// 送出一個資料包。
    fn send(&mut self, datagram: &[u8]) -> io::Result<()>;

    /// 送出的資料包最長可以多長，不含 UDP 與 IP 的標頭。
    ///
    /// 預設是 1200，在一般的網路上都不必分片（與 QUIC 的下限相同）。知道路徑能容納更長的，就包一層
    /// 並換掉它。
    fn max_datagram_len(&self) -> usize {
        1200
    }
}

impl DatagramTransport for UdpSocket {
    // 逾時設在 socket 上，會蓋掉原本的
    fn receive(
        &mut self,
        buffer: &mut [u8],
        timeout: Option<Duration>,
    ) -> io::Result<Option<usize>> {
        // 不可以設成零，太短的值又會被某些系統當成零
        self.set_read_timeout(timeout.map(|timeout| timeout.max(Duration::from_millis(1))))?;
        loop {
            match self.recv(buffer) {
                Ok(len) => return Ok(Some(len)),
                Err(error) => match error.kind() {
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => return Ok(None),
                    io::ErrorKind::Interrupted => {}
                    _ => return Err(error),
                },
            }
        }
    }

    fn send(&mut self, datagram: &[u8]) -> io::Result<()> {
        UdpSocket::send(self, datagram).map(|_| ())
    }
}
