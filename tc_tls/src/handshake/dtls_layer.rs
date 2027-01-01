use std::collections::BTreeMap;
use std::io;
use std::time::{Duration, Instant};

use super::channel::Channel;
use super::handshake_layer::{FATAL, MAX_MESSAGE_LEN, Message, WARNING};
use crate::crypto::{RecordCipher, Secret};
use crate::dtls_records::{DtlsRecords, Epoch};
use crate::protocol::{AlertDescription, ContentType, HandshakeType};
use crate::transport::DtlsRequest;
use crate::{DatagramTransport, ProtocolVersion, TlsError, TlsSettings};

mod reassembler;

use reassembler::Reassembler;

pub(crate) const MESSAGE_HEADER_LEN: usize = 12;
// 最多先收下幾則還輪不到的訊息
const MAX_AHEAD: u16 = 16;
const MAX_RESEND_TIMEOUT: Duration = Duration::from_secs(60);

// 握手訊息的片段開頭的 12 位元組（RFC 6347 第 4.2.2 節），片段的長度除外
pub(crate) struct FragmentHeader {
    pub(crate) kind: u8,
    // 整則訊息的長度
    pub(crate) length: usize,
    pub(crate) sequence: u16,
    pub(crate) offset: usize,
}

impl FragmentHeader {
    // 取出開頭的一個片段；格式不對就是 None
    pub(crate) fn split_from(content: &[u8]) -> Option<(Self, &[u8], &[u8])> {
        fn u24([a, b, c]: [u8; 3]) -> usize {
            u32::from_be_bytes([0, a, b, c]) as usize
        }
        let (header, rest) = content.split_first_chunk::<MESSAGE_HEADER_LEN>()?;
        let [kind, l0, l1, l2, s0, s1, o0, o1, o2, f0, f1, f2] = *header;
        let (fragment, rest) = rest.split_at_checked(u24([f0, f1, f2]))?;
        let header = Self {
            kind,
            length: u24([l0, l1, l2]),
            sequence: u16::from_be_bytes([s0, s1]),
            offset: u24([o0, o1, o2]),
        };
        (header.offset + fragment.len() <= header.length).then_some((header, fragment, rest))
    }

    pub(crate) fn put(&self, out: &mut Vec<u8>, fragment: &[u8]) {
        let u24 = |value: usize| {
            let [_, a, b, c] = (value as u32).to_be_bytes();
            [a, b, c]
        };
        out.push(self.kind);
        out.extend(u24(self.length));
        out.extend(self.sequence.to_be_bytes());
        out.extend(u24(self.offset));
        out.extend(u24(fragment.len()));
        out.extend_from_slice(fragment);
    }
}

// 沒有分段的樣子，transcript 記的就是它（RFC 6347 第 4.2.6 節）
fn whole_message(kind: u8, sequence: u16, body: &[u8]) -> Vec<u8> {
    let mut raw = Vec::with_capacity(MESSAGE_HEADER_LEN + body.len());
    let header = FragmentHeader {
        kind,
        length: body.len(),
        sequence,
        offset: 0,
    };
    header.put(&mut raw, body);
    raw
}

// 一趟訊息裡的一項，重送時要用原本的 epoch
enum Outgoing {
    Message(Epoch, Vec<u8>),
    ChangeCipherSpec,
}

// 握手完成之後收到的東西
pub(crate) enum DtlsEvent {
    ApplicationData(Secret),
    CloseNotify,
    // 對方想重新協商
    Renegotiation,
}

// 在不可靠的傳輸上可靠地交換握手訊息（RFC 6347 第 4.2 節），對應 Bouncy Castle 的
// DtlsReliableHandshake。
//
// 兩邊輪流送出一趟（flight）訊息，收到對方下一趟就等於對方收到了這一趟；等太久，或看到對方重送上一趟，
// 就把自己這一趟整個重送
pub(crate) struct DtlsLayer<T> {
    records: DtlsRecords<T>,
    transcript: Vec<u8>,
    next_send: u16,
    next_receive: u16,
    // 收到一部分的，與還輪不到的訊息
    incoming: BTreeMap<u16, Reassembler>,
    flight: Vec<Outgoing>,
    // 這一趟的前幾項已經送出過
    sent: usize,
    // 送出這一趟之後，收到過新的訊息：接著要送的是新的一趟
    answered: bool,
    // 對方上一趟的最後一則；再看到它就是對方在重送
    last_received: Option<u16>,
    initial_timeout: Duration,
    timeout: Duration,
    sent_at: Instant,
    deadline: Option<Instant>,
}

impl<T> DtlsLayer<T> {
    pub(crate) fn new(transport: T, settings: &TlsSettings, is_client: bool) -> Self {
        let now = Instant::now();
        let timeout = settings.dtls_resend_timeout();
        Self {
            records: DtlsRecords::new(transport, is_client),
            transcript: Vec::new(),
            next_send: 0,
            next_receive: 0,
            incoming: BTreeMap::new(),
            flight: Vec::new(),
            sent: 0,
            answered: false,
            last_received: None,
            initial_timeout: timeout,
            timeout,
            sent_at: now,
            deadline: settings
                .dtls_handshake_timeout()
                .and_then(|timeout| now.checked_add(timeout)),
        }
    }

    // 由已經驗證過 cookie 的 ClientHello 接續；HelloVerifyRequest 用掉了伺服器的第 0 則
    pub(crate) fn with_request(transport: T, settings: &TlsSettings, request: DtlsRequest) -> Self {
        let mut layer = Self::new(transport, settings, false);
        let (record_sequence, message_sequence, body) = request.into_parts();
        layer.records.set_plain_sequence(record_sequence);
        layer.next_send = 1;
        layer.next_receive = message_sequence;
        let header = FragmentHeader {
            kind: HandshakeType::CLIENT_HELLO.as_u8(),
            length: body.len(),
            sequence: message_sequence,
            offset: 0,
        };
        layer.add_fragment(&header, &body);
        layer
    }

    pub(crate) fn records(&self) -> &DtlsRecords<T> {
        &self.records
    }

    pub(crate) fn records_mut(&mut self) -> &mut DtlsRecords<T> {
        &mut self.records
    }

    pub(crate) fn into_transport(self) -> T {
        self.records.into_transport()
    }

    // 握手結束。最後一趟是自己送的就留著，因為對方可能沒收到；對方送的則表示自己那一趟已經到了
    pub(crate) fn finish(&mut self) {
        self.incoming.clear();
        if self.answered {
            self.flight.clear();
        }
    }

    fn begin_flight(&mut self) {
        if self.answered {
            self.answered = false;
            self.flight.clear();
            self.sent = 0;
            self.last_received = self.next_receive.checked_sub(1);
        }
    }

    fn add_fragment(&mut self, header: &FragmentHeader, fragment: &[u8]) {
        if header.length > MAX_MESSAGE_LEN {
            return;
        }
        self.incoming
            .entry(header.sequence)
            .or_insert_with(|| Reassembler::new(header))
            .add(header, fragment);
    }

    fn take_message(&mut self) -> Option<Message> {
        let entry = self.incoming.first_entry()?;
        if *entry.key() != self.next_receive || !entry.get().is_complete() {
            return None;
        }
        let (sequence, message) = entry.remove_entry();
        let (kind, body) = message.into_parts();
        self.next_receive += 1;
        self.answered = true;
        let raw = whole_message(kind, sequence, &body);
        Some(Message::new(raw, MESSAGE_HEADER_LEN))
    }

    // 對方上一趟的最後一個片段又來了。間隔太短的不算：那是亂序、兩邊同時重送，或有人想拿我們放大流量
    fn asks_for_resend(&self, header: &FragmentHeader, fragment: &[u8]) -> bool {
        Some(header.sequence) == self.last_received
            && header.offset + fragment.len() == header.length
            && self.sent_at.elapsed() >= self.initial_timeout / 2
    }
}

impl<T: DatagramTransport> DtlsLayer<T> {
    // 送出這一趟從第 from 項起的部分，盡量合併在同一個資料包裡
    fn transmit(&mut self, from: usize) -> Result<(), TlsError> {
        for item in &self.flight[from..] {
            match item {
                Outgoing::ChangeCipherSpec => {
                    if self.records.room(Epoch::Plain) == 0 {
                        self.records.flush()?;
                    }
                    self.records
                        .queue(Epoch::Plain, ContentType::CHANGE_CIPHER_SPEC, &[1])?;
                }
                Outgoing::Message(epoch, raw) => send_message(&mut self.records, *epoch, raw)?,
            }
        }
        self.records.flush()?;
        self.sent = self.flight.len();
        self.sent_at = Instant::now();
        Ok(())
    }

    // 警示不重送：對方沒收到的話，會自己等到逾時
    pub(crate) fn send_alert(
        &mut self,
        level: u8,
        description: AlertDescription,
    ) -> Result<(), TlsError> {
        let epoch = self.records.write_epoch();
        self.records
            .queue(epoch, ContentType::ALERT, &[level, description.as_u8()])?;
        Ok(self.records.flush()?)
    }

    pub(crate) fn send_warning(&mut self, description: AlertDescription) -> Result<(), TlsError> {
        self.send_alert(WARNING, description)
    }

    // 盡力通知對方；連線已經要放棄，送不出去也無妨
    pub(crate) fn send_fatal(&mut self, error: &TlsError) {
        if let TlsError::FatalAlert { description, .. } = error {
            let _ = self.send_alert(FATAL, *description);
        }
    }

    pub(crate) fn send_application_data(&mut self, content: &[u8]) -> Result<(), TlsError> {
        self.records
            .queue(Epoch::Protected, ContentType::APPLICATION_DATA, content)?;
        Ok(self.records.flush()?)
    }

    // 握手中收到的一筆記錄
    fn receive_handshake(
        &mut self,
        content_type: ContentType,
        epoch: Epoch,
        payload: &[u8],
    ) -> Result<(), TlsError> {
        match content_type {
            ContentType::HANDSHAKE => {
                let mut content = payload;
                while let Some((header, fragment, rest)) = FragmentHeader::split_from(content) {
                    content = rest;
                    if let Some(ahead) = header.sequence.checked_sub(self.next_receive) {
                        if ahead < MAX_AHEAD && epoch == self.records.read_epoch() {
                            self.add_fragment(&header, fragment);
                        }
                    } else if self.asks_for_resend(&header, fragment) {
                        self.transmit(0)?;
                    }
                }
                Ok(())
            }
            // 還沒有金鑰時，警示是明文，沒有驗證過，但不看的話就只能等到逾時
            ContentType::ALERT if epoch == self.records.read_epoch() => match *payload {
                [level, description] => {
                    let description = AlertDescription::from_u8(description);
                    if level == WARNING && description != AlertDescription::CLOSE_NOTIFY {
                        Ok(())
                    } else {
                        Err(TlsError::FatalAlertReceived(description))
                    }
                }
                _ => Ok(()),
            },
            // change_cipher_spec 可能遺失，換金鑰看 epoch 就知道。應用資料比 Finished 先到，還不能信任
            _ => Ok(()),
        }
    }

    // 握手完成之後的下一件事；None 是到了 until 還沒有
    pub(crate) fn next_event(
        &mut self,
        is_client: bool,
        until: Option<Instant>,
    ) -> Result<Option<DtlsEvent>, TlsError> {
        let renegotiation = if is_client {
            HandshakeType::HELLO_REQUEST
        } else {
            HandshakeType::CLIENT_HELLO
        };
        while let Some(record) = self.records.receive(until)? {
            // 明文已經沒有意義；同一個位址上的新用戶端也不能影響這條連線（RFC 6347 第 4.2.8 節）
            if record.epoch == Epoch::Plain {
                continue;
            }
            match record.content_type {
                ContentType::APPLICATION_DATA => {
                    // 對方完成握手才會送，所以最後一趟已經到了
                    self.flight.clear();
                    return Ok(Some(DtlsEvent::ApplicationData(record.payload)));
                }
                ContentType::ALERT => {
                    let [level, description] = record.payload[..] else {
                        return Err(TlsError::decode("malformed alert"));
                    };
                    let description = AlertDescription::from_u8(description);
                    if description == AlertDescription::CLOSE_NOTIFY {
                        return Ok(Some(DtlsEvent::CloseNotify));
                    }
                    if level != WARNING {
                        return Err(TlsError::FatalAlertReceived(description));
                    }
                }
                ContentType::HANDSHAKE => {
                    let mut content = &record.payload[..];
                    while let Some((header, fragment, rest)) = FragmentHeader::split_from(content) {
                        content = rest;
                        if header.kind == renegotiation.as_u8() {
                            return Ok(Some(DtlsEvent::Renegotiation));
                        }
                        if self.asks_for_resend(&header, fragment) {
                            self.transmit(0)?;
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(None)
    }
}

// 目前的資料包放不下整則時換一個新的，再放不下才分段
fn send_message<T: DatagramTransport>(
    records: &mut DtlsRecords<T>,
    epoch: Epoch,
    raw: &[u8],
) -> Result<(), TlsError> {
    if records.room(epoch) < raw.len() {
        records.flush()?;
    }
    let (header, body, _) = FragmentHeader::split_from(raw)
        .ok_or(TlsError::internal("malformed outgoing handshake message"))?;
    let mut offset = 0;
    loop {
        let rest = &body[offset..];
        let room = records.room(epoch).saturating_sub(MESSAGE_HEADER_LEN);
        if room == 0 {
            return Err(TlsError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the datagrams of the transport are too short",
            )));
        }
        let (fragment, rest) = rest.split_at(rest.len().min(room));
        let mut content = Vec::with_capacity(MESSAGE_HEADER_LEN + fragment.len());
        FragmentHeader { offset, ..header }.put(&mut content, fragment);
        records.queue(epoch, ContentType::HANDSHAKE, &content)?;
        if rest.is_empty() {
            return Ok(());
        }
        records.flush()?;
        offset += fragment.len();
    }
}

impl<T: DatagramTransport> Channel for DtlsLayer<T> {
    fn version(&self) -> ProtocolVersion {
        self.records.version()
    }

    fn set_version(&mut self, version: ProtocolVersion) {
        self.records.set_version(version);
    }

    fn transcript(&self) -> &[u8] {
        &self.transcript
    }

    fn clear_transcript(&mut self) {
        self.transcript = Vec::new();
    }

    fn record_message(&mut self, message: &Message) {
        self.transcript.extend_from_slice(message.raw());
    }

    fn queue_message(&mut self, kind: HandshakeType, body: &[u8]) -> Result<(), TlsError> {
        self.begin_flight();
        let raw = whole_message(kind.as_u8(), self.next_send, body);
        self.next_send += 1;
        self.transcript.extend_from_slice(&raw);
        self.flight
            .push(Outgoing::Message(self.records.write_epoch(), raw));
        Ok(())
    }

    fn flush(&mut self) -> Result<(), TlsError> {
        self.timeout = self.initial_timeout;
        self.transmit(self.sent)
    }

    async fn next_message(&mut self) -> Result<Message, TlsError> {
        loop {
            if let Some(message) = self.take_message() {
                return Ok(message);
            }
            let now = Instant::now();
            if self.deadline.is_some_and(|deadline| now >= deadline) {
                return Err(TlsError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the DTLS handshake timed out",
                )));
            }
            let mut until = self.deadline;
            if !self.flight.is_empty() {
                // 設定得太長，超出時鐘能表示的範圍，就是不重送
                let resend = self.sent_at.checked_add(self.timeout);
                if resend.is_some_and(|resend| now >= resend) {
                    self.timeout = self.timeout.saturating_mul(2).min(MAX_RESEND_TIMEOUT);
                    self.transmit(0)?;
                    continue;
                }
                until = until.into_iter().chain(resend).min();
            }
            if let Some(record) = self.records.receive(until)? {
                self.receive_handshake(record.content_type, record.epoch, &record.payload)?;
            }
        }
    }

    fn start_writing(&mut self, cipher: RecordCipher) -> Result<(), TlsError> {
        self.begin_flight();
        self.flight.push(Outgoing::ChangeCipherSpec);
        self.records.set_write_cipher(cipher);
        Ok(())
    }

    fn set_connection_ids(&mut self, local: Vec<u8>, peer: Vec<u8>) {
        self.records.set_connection_ids(local, peer);
    }

    // 不等 change_cipher_spec。之前收下的明文訊息不能混進新的 epoch
    async fn start_reading(&mut self, cipher: RecordCipher) -> Result<(), TlsError> {
        self.incoming.clear();
        self.records.set_read_cipher(cipher);
        Ok(())
    }
}
