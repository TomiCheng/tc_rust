use std::collections::VecDeque;
use std::io;
use std::ops::Range;
use std::time::Instant;

use crate::crypto::{RecordCipher, Secret};
use crate::protocol::ContentType;
use crate::{DatagramTransport, ProtocolVersion, TlsError};

mod replay_window;

use replay_window::ReplayWindow;

const MAX_PLAINTEXT: usize = 1 << 14;
const MAX_EXPANSION: usize = 2048;
pub(crate) const HEADER_LEN: usize = 13;
const MAX_DATAGRAM: usize = 65535;
const MAX_SEQUENCE: u64 = 1 << 48;
// 還沒有金鑰就先到的加密記錄，最多替對方留幾筆
const MAX_EARLY: usize = 8;

const VERSION: ProtocolVersion = ProtocolVersion::DTLS_1_2;

// 不重新協商，所以只有兩個 epoch：0 是明文，1 是握手換上的金鑰
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Epoch {
    Plain,
    Protected,
}

// 線上的一筆記錄，還沒解開
pub(crate) struct RawRecord {
    pub(crate) content_type: ContentType,
    version: ProtocolVersion,
    epoch: u16,
    pub(crate) sequence: u64,
    pub(crate) body: Vec<u8>,
}

impl RawRecord {
    // 取出資料包開頭的一筆；剩下的不成一筆時是 None
    pub(crate) fn split_from(datagram: &[u8]) -> Option<(Self, &[u8])> {
        let (header, rest) = datagram.split_first_chunk::<HEADER_LEN>()?;
        let [content_type, major, minor, e0, e1, s @ .., l0, l1] = *header;
        let (body, rest) = rest.split_at_checked(usize::from(u16::from_be_bytes([l0, l1])))?;
        let sequence = s
            .iter()
            .fold(0, |value, &byte| value << 8 | u64::from(byte));
        let record = Self {
            content_type: ContentType::from_u8(content_type),
            version: ProtocolVersion::from_be_bytes([major, minor]),
            epoch: u16::from_be_bytes([e0, e1]),
            sequence,
            body: body.to_vec(),
        };
        Some((record, rest))
    }

    // 明文的記錄；版本只看是不是 DTLS，因為協商之前還沒有定案
    pub(crate) fn is_plain(&self) -> bool {
        self.epoch == 0 && self.version.is_dtls() && (1..=MAX_PLAINTEXT).contains(&self.body.len())
    }
}

pub(crate) fn put_header(
    out: &mut Vec<u8>,
    content_type: ContentType,
    version: ProtocolVersion,
    // 前 16 位元是 epoch
    sequence: u64,
    len: usize,
) {
    out.push(content_type.as_u8());
    out.extend(version.to_be_bytes());
    out.extend(sequence.to_be_bytes());
    out.extend((len as u16).to_be_bytes());
}

pub(crate) struct DtlsRecord {
    pub(crate) content_type: ContentType,
    pub(crate) epoch: Epoch,
    pub(crate) payload: Secret,
}

// DTLS 的記錄層（RFC 6347 第 4.1 節），對應 Bouncy Castle 的 DtlsRecordLayer。
//
// 解不開、重播或格式不對的記錄一律安靜丟掉：任何人都能送來偽造的資料包，不能讓它中斷連線
pub(crate) struct DtlsRecords<T> {
    transport: T,
    // 最近收到的資料包，與其中還沒處理的範圍
    incoming: Vec<u8>,
    unread: Range<usize>,
    early: VecDeque<RawRecord>,
    // 組到一半的資料包
    outgoing: Vec<u8>,
    read_cipher: Option<RecordCipher>,
    window: ReplayWindow,
    write_cipher: Option<RecordCipher>,
    // 兩個 epoch 各自的下一個序號
    sequences: [u64; 2],
    // 用戶端還不知道伺服器支援什麼，第一則 ClientHello 的記錄填 DTLS 1.0，和 Bouncy Castle 相同
    initial: bool,
}

impl<T> DtlsRecords<T> {
    pub(crate) fn new(transport: T, is_client: bool) -> Self {
        Self {
            transport,
            incoming: vec![0; MAX_DATAGRAM],
            unread: 0..0,
            early: VecDeque::new(),
            outgoing: Vec::new(),
            read_cipher: None,
            window: ReplayWindow::default(),
            write_cipher: None,
            sequences: [0; 2],
            initial: is_client,
        }
    }

    // 回應以 cookie 驗證過的 ClientHello 時，序號由它的接下去（RFC 6347 第 4.2.1 節）
    pub(crate) fn set_plain_sequence(&mut self, sequence: u64) {
        self.sequences[0] = sequence;
    }

    pub(crate) fn transport(&self) -> &T {
        &self.transport
    }

    pub(crate) fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    pub(crate) fn into_transport(self) -> T {
        self.transport
    }

    pub(crate) fn set_read_cipher(&mut self, cipher: RecordCipher) {
        self.read_cipher = Some(cipher);
    }

    pub(crate) fn set_write_cipher(&mut self, cipher: RecordCipher) {
        self.write_cipher = Some(cipher);
    }

    // 目前該用哪個 epoch 讀新的訊息
    pub(crate) fn read_epoch(&self) -> Epoch {
        match self.read_cipher {
            None => Epoch::Plain,
            Some(_) => Epoch::Protected,
        }
    }

    pub(crate) fn write_epoch(&self) -> Epoch {
        match self.write_cipher {
            None => Epoch::Plain,
            Some(_) => Epoch::Protected,
        }
    }

    fn overhead(&self, epoch: Epoch) -> usize {
        let cipher = match epoch {
            Epoch::Plain => 0,
            Epoch::Protected => self.write_cipher.as_ref().map_or(0, RecordCipher::overhead),
        };
        HEADER_LEN + cipher
    }

    fn next_raw(&mut self) -> Option<RawRecord> {
        if self.read_cipher.is_some()
            && let Some(record) = self.early.pop_front()
        {
            return Some(record);
        }
        // 剩下的不成一筆記錄就整個丟掉
        let split = RawRecord::split_from(&self.incoming[self.unread.clone()]);
        let rest = split.as_ref().map_or(0, |(_, rest)| rest.len());
        self.unread.start = self.unread.end - rest;
        split.map(|(record, _)| record)
    }

    // None 是該丟掉的記錄
    fn open(&mut self, record: RawRecord) -> Option<DtlsRecord> {
        let content_type = record.content_type;
        if record.is_plain() {
            // 有了金鑰之後，明文只用來發現對方在重送之前的握手訊息
            return (self.read_cipher.is_none() || content_type == ContentType::HANDSHAKE).then(
                || DtlsRecord {
                    content_type,
                    epoch: Epoch::Plain,
                    payload: Secret::new(record.body),
                },
            );
        }
        if record.epoch != 1
            || record.version != VERSION
            || record.body.len() > MAX_PLAINTEXT + MAX_EXPANSION
        {
            return None;
        }
        let Some(cipher) = &self.read_cipher else {
            // 資料包亂序：Finished 比它之前的訊息先到
            if self.early.len() < MAX_EARLY {
                self.early.push_back(record);
            }
            return None;
        };
        if self.window.is_replay(record.sequence) {
            return None;
        }
        let sequence = MAX_SEQUENCE | record.sequence;
        let payload = cipher
            .open_12(VERSION, sequence, content_type, &record.body)
            .ok()?;
        self.window.accept(record.sequence);
        Some(DtlsRecord {
            content_type,
            epoch: Epoch::Protected,
            payload,
        })
    }
}

impl<T: DatagramTransport> DtlsRecords<T> {
    // None 是到了 until 還沒有收到；已經過了的話，仍然看一眼有沒有現成的
    pub(crate) fn receive(
        &mut self,
        until: Option<Instant>,
    ) -> Result<Option<DtlsRecord>, TlsError> {
        let mut polled = false;
        loop {
            while let Some(record) = self.next_raw() {
                if let Some(record) = self.open(record) {
                    return Ok(Some(record));
                }
            }
            let timeout = until.map(|until| until.saturating_duration_since(Instant::now()));
            // 一直收到垃圾也不能等過頭
            if polled && timeout.is_some_and(|timeout| timeout.is_zero()) {
                return Ok(None);
            }
            polled = true;
            match self.transport.receive(&mut self.incoming, timeout)? {
                Some(len) => self.unread = 0..len.min(MAX_DATAGRAM),
                None => return Ok(None),
            }
        }
    }

    // 一筆記錄在空的資料包裡最多能帶多少內容
    pub(crate) fn max_content_len(&self, epoch: Epoch) -> usize {
        self.transport
            .max_datagram_len()
            .min(MAX_DATAGRAM)
            .saturating_sub(self.overhead(epoch))
            .min(MAX_PLAINTEXT)
    }

    // 組到一半的資料包還放得下多少內容
    pub(crate) fn room(&self, epoch: Epoch) -> usize {
        self.transport
            .max_datagram_len()
            .min(MAX_DATAGRAM)
            .saturating_sub(self.outgoing.len() + self.overhead(epoch))
            .min(MAX_PLAINTEXT)
    }

    // 把一筆記錄放進組到一半的資料包；長度由呼叫處以 room 先看過
    pub(crate) fn queue(
        &mut self,
        epoch: Epoch,
        content_type: ContentType,
        content: &[u8],
    ) -> Result<(), TlsError> {
        let next = &mut self.sequences[epoch as usize];
        let sequence = *next;
        if sequence >= MAX_SEQUENCE {
            return Err(TlsError::internal("record sequence number exhausted"));
        }
        *next += 1;
        let len = content.len() + self.overhead(epoch) - HEADER_LEN;
        match (epoch, &self.write_cipher) {
            (Epoch::Plain, _) => {
                let version = if self.initial {
                    ProtocolVersion::DTLS_1_0
                } else {
                    VERSION
                };
                put_header(&mut self.outgoing, content_type, version, sequence, len);
                self.outgoing.extend_from_slice(content);
                Ok(())
            }
            (Epoch::Protected, Some(cipher)) => {
                let sequence = MAX_SEQUENCE | sequence;
                put_header(&mut self.outgoing, content_type, VERSION, sequence, len);
                cipher.seal_12(VERSION, sequence, content_type, content, &mut self.outgoing)
            }
            (Epoch::Protected, None) => Err(TlsError::internal("no key to write with")),
        }
    }

    // 送出組好的資料包
    pub(crate) fn flush(&mut self) -> io::Result<()> {
        if self.outgoing.is_empty() {
            return Ok(());
        }
        let result = self.transport.send(&self.outgoing);
        self.outgoing.clear();
        self.initial = false;
        result
    }
}
