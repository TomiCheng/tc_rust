use std::io::{Read, Write};

use crate::TlsError;
use crate::codec::put_vec24;
use crate::crypto::{RecordCipher, Secret, TlsCrypto, TlsHash};
use crate::protocol::{AlertDescription, ContentType, HandshakeType};
use crate::record_stream::RecordStream;

// 夠放很長的憑證鏈，又不讓對方叫我們無限配置
pub(super) const MAX_MESSAGE_LEN: usize = 1 << 17;
const HEADER_LEN: usize = 4;
pub(super) const WARNING: u8 = 1;
pub(super) const FATAL: u8 = 2;

// 一則握手訊息。raw 是進 transcript 的原文，標頭在 TLS 是 4 位元組，在 DTLS 是 12
pub(crate) struct Message {
    kind: HandshakeType,
    raw: Vec<u8>,
    header_len: usize,
}

impl Message {
    pub(super) fn new(raw: Vec<u8>, header_len: usize) -> Self {
        Self {
            kind: HandshakeType::from_u8(raw[0]),
            raw,
            header_len,
        }
    }

    pub(super) fn raw(&self) -> &[u8] {
        &self.raw
    }

    pub(crate) fn kind(&self) -> HandshakeType {
        self.kind
    }

    pub(crate) fn body(&self) -> &[u8] {
        &self.raw[self.header_len..]
    }
}

// 握手層收到的東西；change_cipher_spec 只在 TLS 1.2 會出現
pub(crate) enum Event {
    Message(Message),
    ApplicationData(Secret),
    ChangeCipherSpec,
    CloseNotify,
}

// 握手訊息的分段與重組、transcript 與警示，架在記錄層之上
pub(crate) struct HandshakeLayer<S> {
    records: RecordStream<S>,
    // 握手訊息只含公開值，不需要清除
    partial: Vec<u8>,
    // partial 開頭已經取走的部分。一筆記錄可以塞幾千則訊息，不能每取一則就搬移一次；全部取完時
    // 兩者都歸零
    taken: usize,
    // 到目前為止的握手訊息原文。hash 演算法要等 cipher suite 選定才知道，TLS 1.2 的
    // CertificateVerify 又可能用別的 hash，所以留原文
    transcript: Vec<u8>,
}

impl<S> HandshakeLayer<S> {
    pub(crate) fn new(transport: S, is_client: bool) -> Self {
        Self {
            records: RecordStream::new(transport, is_client),
            partial: Vec::new(),
            taken: 0,
            transcript: Vec::new(),
        }
    }

    pub(crate) fn records(&self) -> &RecordStream<S> {
        &self.records
    }

    pub(crate) fn records_mut(&mut self) -> &mut RecordStream<S> {
        &mut self.records
    }

    pub(crate) fn into_transport(self) -> S {
        self.records.into_transport()
    }

    pub(super) fn transcript(&self) -> &[u8] {
        &self.transcript
    }

    pub(super) fn transcript_hash(
        &self,
        crypto: &TlsCrypto,
        hash: TlsHash,
    ) -> Result<Vec<u8>, TlsError> {
        hash.digest(crypto, &self.transcript)
    }

    // 收到的訊息由呼叫處在驗證過之後才記入，因為簽章與 Finished 要用它之前的 hash
    pub(super) fn record_message(&mut self, message: &Message) {
        self.transcript.extend_from_slice(&message.raw);
    }

    // RFC 8446 第 4.4.1 節：HelloRetryRequest 之前的 ClientHello 換成它的 hash
    pub(super) fn replace_with_message_hash(
        &mut self,
        crypto: &TlsCrypto,
        hash: TlsHash,
    ) -> Result<(), TlsError> {
        let digest = self.transcript_hash(crypto, hash)?;
        self.transcript.clear();
        self.transcript.push(HandshakeType::MESSAGE_HASH.as_u8());
        put_vec24(&mut self.transcript, &digest)
    }

    // 握手後的驗證接續主握手的 transcript（RFC 8446 第 4.4 節），所以留一份，要用時再放回來
    pub(super) fn take_transcript(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.transcript)
    }

    pub(super) fn restore_transcript(&mut self, transcript: &[u8]) {
        self.transcript = transcript.to_vec();
    }

    pub(super) fn clear_transcript(&mut self) {
        self.transcript = Vec::new();
    }

    // 換讀取金鑰時不可以有半則訊息跨過去（RFC 8446 第 5.1 節）
    pub(crate) fn set_read_cipher(&mut self, cipher: RecordCipher) -> Result<(), TlsError> {
        if !self.partial.is_empty() {
            return Err(TlsError::unexpected(
                "handshake data crosses a change of keys",
            ));
        }
        self.records.set_read_cipher(cipher);
        Ok(())
    }
}

impl<S: Write> HandshakeLayer<S> {
    // 握手中的訊息：記入 transcript 並排進佇列
    pub(super) fn queue_message(
        &mut self,
        kind: HandshakeType,
        body: &[u8],
    ) -> Result<(), TlsError> {
        #[cfg(fuzzing)]
        let (kind, body) =
            crate::fuzzing::tamper(crate::fuzzing::Unit::Message, kind.as_u8(), body);
        #[cfg(fuzzing)]
        let (kind, body) = (HandshakeType::from_u8(kind), &body[..]);
        let start = self.transcript.len();
        self.transcript.push(kind.as_u8());
        put_vec24(&mut self.transcript, body)?;
        self.records
            .queue(ContentType::HANDSHAKE, &self.transcript[start..])
    }

    // 握手後的訊息不進 transcript
    pub(crate) fn queue_post_handshake(
        &mut self,
        kind: HandshakeType,
        body: &[u8],
    ) -> Result<(), TlsError> {
        #[cfg(fuzzing)]
        let (kind, body) =
            crate::fuzzing::tamper(crate::fuzzing::Unit::Message, kind.as_u8(), body);
        #[cfg(fuzzing)]
        let (kind, body) = (HandshakeType::from_u8(kind), &body[..]);
        let mut raw = vec![kind.as_u8()];
        put_vec24(&mut raw, body)?;
        self.records.queue(ContentType::HANDSHAKE, &raw)
    }

    pub(super) fn queue_change_cipher_spec(&mut self) -> Result<(), TlsError> {
        self.records.queue(ContentType::CHANGE_CIPHER_SPEC, &[1])
    }

    pub(crate) fn queue_application_data(&mut self, content: &[u8]) -> Result<(), TlsError> {
        self.records.queue(ContentType::APPLICATION_DATA, content)
    }

    pub(crate) fn flush(&mut self) -> Result<(), TlsError> {
        self.records.flush()
    }

    pub(crate) fn send_warning(&mut self, description: AlertDescription) -> Result<(), TlsError> {
        self.records
            .queue(ContentType::ALERT, &[WARNING, description.as_u8()])?;
        self.records.flush()
    }

    // 盡力通知對方；連線已經要放棄，送不出去也無妨
    pub(crate) fn send_fatal(&mut self, error: &TlsError) {
        if let TlsError::FatalAlert { description, .. } = error {
            let alert = [FATAL, description.as_u8()];
            if self.records.queue(ContentType::ALERT, &alert).is_ok() {
                let _ = self.records.flush();
            }
        }
    }
}

impl<S: Read> HandshakeLayer<S> {
    fn take_message(&mut self) -> Result<Option<Message>, TlsError> {
        let rest = &self.partial[self.taken..];
        let Some((header, _)) = rest.split_first_chunk::<HEADER_LEN>() else {
            return Ok(None);
        };
        let [_, a, b, c] = *header;
        let len = u32::from_be_bytes([0, a, b, c]) as usize;
        if len > MAX_MESSAGE_LEN {
            return Err(TlsError::illegal("handshake message is too long"));
        }
        let end = HEADER_LEN + len;
        let Some(raw) = rest.get(..end).map(<[u8]>::to_vec) else {
            return Ok(None);
        };
        self.taken += end;
        if self.taken == self.partial.len() {
            self.partial.clear();
            self.taken = 0;
        }
        Ok(Some(Message::new(raw, HEADER_LEN)))
    }

    // tls13 決定 close_notify 與 user_canceled 以外的警示是否一律致命（RFC 8446 第 6 節）
    pub(crate) async fn next_event(&mut self, tls13: bool) -> Result<Event, TlsError> {
        loop {
            if let Some(message) = self.take_message()? {
                return Ok(Event::Message(message));
            }
            let record = self.records.read().await?;
            // 警示與其他記錄不可以插在一則分段的訊息中間；致命警示例外，仍要讓上層看到原因
            if record.content_type != ContentType::HANDSHAKE
                && record.content_type != ContentType::ALERT
                && !self.partial.is_empty()
            {
                return Err(TlsError::unexpected(
                    "another record inside a fragmented handshake message",
                ));
            }
            match record.content_type {
                ContentType::HANDSHAKE => {
                    self.partial.drain(..std::mem::take(&mut self.taken));
                    self.partial.extend_from_slice(&record.payload);
                }
                ContentType::ALERT => {
                    let [level, description] = record.payload[..] else {
                        return Err(TlsError::decode("malformed alert"));
                    };
                    let description = AlertDescription::from_u8(description);
                    match description {
                        AlertDescription::CLOSE_NOTIFY => return Ok(Event::CloseNotify),
                        AlertDescription::USER_CANCELED => {}
                        _ if level == WARNING && !tls13 => {}
                        _ => return Err(TlsError::FatalAlertReceived(description)),
                    }
                }
                ContentType::CHANGE_CIPHER_SPEC => {
                    return if record.payload[..] == [1] {
                        Ok(Event::ChangeCipherSpec)
                    } else {
                        Err(TlsError::unexpected("malformed change_cipher_spec"))
                    };
                }
                _ => return Ok(Event::ApplicationData(record.payload)),
            }
        }
    }

    pub(super) async fn next_message(&mut self, tls13: bool) -> Result<Message, TlsError> {
        match self.next_event(tls13).await? {
            Event::Message(message) => Ok(message),
            Event::CloseNotify => Err(TlsError::FatalAlertReceived(AlertDescription::CLOSE_NOTIFY)),
            Event::ApplicationData(_) | Event::ChangeCipherSpec => {
                Err(TlsError::unexpected("expected a handshake message"))
            }
        }
    }

    pub(super) async fn expect_message(
        &mut self,
        kind: HandshakeType,
        tls13: bool,
    ) -> Result<Message, TlsError> {
        let message = self.next_message(tls13).await?;
        if message.kind == kind {
            Ok(message)
        } else {
            Err(TlsError::unexpected("handshake message out of order"))
        }
    }

    pub(super) async fn expect_change_cipher_spec(&mut self) -> Result<(), TlsError> {
        match self.next_event(false).await? {
            Event::ChangeCipherSpec => Ok(()),
            Event::CloseNotify => Err(TlsError::FatalAlertReceived(AlertDescription::CLOSE_NOTIFY)),
            Event::Message(_) | Event::ApplicationData(_) => {
                Err(TlsError::unexpected("expected change_cipher_spec"))
            }
        }
    }
}
