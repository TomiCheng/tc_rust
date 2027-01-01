use std::io::{self, Read, Write};
use std::task::Poll;

use crate::crypto::{RecordCipher, Secret};
use crate::protocol::{AlertDescription, ContentType};
use crate::{ProtocolVersion, TlsError};

const MAX_PLAINTEXT: usize = 1 << 14;
const HEADER_LEN: usize = 5;
// RFC 5246 第 6.2.3 節與 RFC 8446 第 5.2 節各自的密文上限
const MAX_EXPANSION_12: usize = 2048;
const MAX_EXPANSION_13: usize = 256;
// 內層的類型與最短的 AEAD 標籤
const MIN_EXPANSION_13: usize = 1 + 8;
// 收了也沒有用的記錄最多連續幾筆；沒有上限的話，對方可以讓一次讀取永遠不回來
const MAX_USELESS: u32 = 32;

pub(crate) struct Record {
    pub(crate) content_type: ContentType,
    pub(crate) payload: Secret,
}

// 記錄層：分段、加解密與序號，對應 Bouncy Castle 的 RecordStream
pub(crate) struct RecordStream<S> {
    transport: S,
    // 收到一半的記錄；逾時之後再讀可以接著收
    incoming: Vec<u8>,
    // 排好還沒送出的記錄
    outgoing: Vec<u8>,
    read_cipher: Option<RecordCipher>,
    write_cipher: Option<RecordCipher>,
    // 用戶端第一個 ClientHello 的記錄版本填 0x0301，舊伺服器才肯收（RFC 8446 附錄 D.4）
    initial: bool,
    // 協商出來的版本，寫在之後的明文記錄；TLS 1.3 也填 TLS 1.2
    version: ProtocolVersion,
    // TLS 1.3 握手期間丟棄對方為了相容送的 change_cipher_spec
    ignore_change_cipher_spec: bool,
    // 伺服器拒絕早期資料之後，還可以略過多少位元組解不開的記錄
    skippable: usize,
    // 連續收了幾筆警示、空的應用資料與相容用的 change_cipher_spec
    useless: u32,
    // 傳輸說 WouldBlock 時讓出而不是失敗，呼叫者之後會再輪詢
    yields: bool,
}

// 讓出一次；下次被輪詢時繼續
async fn yield_once() {
    let mut yielded = false;
    std::future::poll_fn(|_| {
        if std::mem::replace(&mut yielded, true) {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
}

impl<S> RecordStream<S> {
    pub(crate) fn new(transport: S, is_client: bool) -> Self {
        Self {
            transport,
            incoming: Vec::new(),
            outgoing: Vec::new(),
            read_cipher: None,
            write_cipher: None,
            initial: is_client,
            version: ProtocolVersion::TLS_1_2,
            ignore_change_cipher_spec: false,
            skippable: 0,
            useless: 0,
            yields: false,
        }
    }

    pub(crate) fn set_yields(&mut self, yields: bool) {
        self.yields = yields;
    }

    pub(crate) fn version(&self) -> ProtocolVersion {
        self.version
    }

    pub(crate) fn set_version(&mut self, version: ProtocolVersion) {
        self.version = version;
    }

    pub(crate) fn transport(&self) -> &S {
        &self.transport
    }

    pub(crate) fn transport_mut(&mut self) -> &mut S {
        &mut self.transport
    }

    pub(crate) fn into_transport(self) -> S {
        self.transport
    }

    pub(crate) fn set_read_cipher(&mut self, cipher: RecordCipher) {
        self.read_cipher = Some(cipher);
    }

    pub(crate) fn set_write_cipher(&mut self, cipher: RecordCipher) {
        self.write_cipher = Some(cipher);
    }

    // 用戶端的早期資料被拒絕，回到明文
    pub(crate) fn clear_write_cipher(&mut self) {
        self.write_cipher = None;
    }

    // 用戶端送早期資料時還不知道會被拒絕，所以已經送出的要略過（RFC 8446 第 4.2.10 節）。
    // 還沒有讀取金鑰時略過應用資料，有了之後略過解不開的，解開第一筆就停止
    pub(crate) fn set_skippable(&mut self, len: usize) {
        self.skippable = len;
    }

    fn skip(&mut self, len: usize) -> Result<Option<Record>, TlsError> {
        self.skippable = self
            .skippable
            .checked_sub(len.saturating_sub(MIN_EXPANSION_13).max(1))
            .ok_or(TlsError::unexpected("too much rejected early data"))?;
        Ok(None)
    }

    fn count_useless(&mut self) -> Result<(), TlsError> {
        self.useless += 1;
        if self.useless > MAX_USELESS {
            return Err(TlsError::unexpected("too many records without content"));
        }
        Ok(())
    }

    pub(crate) fn set_ignore_change_cipher_spec(&mut self, ignore: bool) {
        self.ignore_change_cipher_spec = ignore;
    }

    pub(crate) fn written_records(&self) -> u64 {
        self.write_cipher.as_ref().map_or(0, RecordCipher::sequence)
    }
}

impl<S: Write> RecordStream<S> {
    // 分段後排進送出佇列；空的內容也會成為一筆記錄
    #[cfg_attr(fuzzing, allow(unused_mut))]
    pub(crate) fn queue(
        &mut self,
        content_type: ContentType,
        mut content: &[u8],
    ) -> Result<(), TlsError> {
        #[cfg(fuzzing)]
        let tampered =
            crate::fuzzing::tamper(crate::fuzzing::Unit::Record, content_type.as_u8(), content);
        #[cfg(fuzzing)]
        let content_type = ContentType::from_u8(tampered.0);
        #[cfg(fuzzing)]
        let mut content = &tampered.1[..];
        let mut splits = content_type == ContentType::APPLICATION_DATA
            && self
                .write_cipher
                .as_ref()
                .is_some_and(RecordCipher::splits_application_data);
        loop {
            let max = if std::mem::take(&mut splits) {
                1
            } else {
                MAX_PLAINTEXT
            };
            let (fragment, rest) = content.split_at(content.len().min(max));
            match &mut self.write_cipher {
                // 相容用的 change_cipher_spec 永遠不加密
                Some(cipher)
                    if !(cipher.is_tls13() && content_type == ContentType::CHANGE_CIPHER_SPEC) =>
                {
                    cipher.seal(content_type, fragment, &mut self.outgoing)?;
                }
                _ => {
                    let hello = self.initial && content_type == ContentType::HANDSHAKE;
                    let minor = if hello { 1 } else { self.version.minor() };
                    self.outgoing.extend([content_type.as_u8(), 3, minor]);
                    self.outgoing.extend((fragment.len() as u16).to_be_bytes());
                    self.outgoing.extend_from_slice(fragment);
                }
            }
            content = rest;
            if content.is_empty() {
                return Ok(());
            }
        }
    }

    // 沒送完的部分留著，下次再送：傳輸可能只是逾時
    pub(crate) fn flush(&mut self) -> Result<(), TlsError> {
        self.initial = false;
        let mut sent = 0;
        let result = loop {
            if sent == self.outgoing.len() {
                break self.transport.flush();
            }
            match self.transport.write(&self.outgoing[sent..]) {
                Ok(0) => break Err(io::ErrorKind::WriteZero.into()),
                Ok(written) => sent += written,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => break Err(error),
            }
        };
        self.outgoing.drain(..sent);
        Ok(result?)
    }
}

impl<S: Read> RecordStream<S> {
    // 只讀需要的量，不會多吃這筆記錄之後的位元組
    async fn fill(&mut self, len: usize) -> io::Result<()> {
        while self.incoming.len() < len {
            let start = self.incoming.len();
            self.incoming.resize(len, 0);
            let result = self.transport.read(&mut self.incoming[start..]);
            self.incoming
                .truncate(start + result.as_ref().map_or(0, |&read| read));
            match result {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "the transport closed without close_notify",
                    ));
                }
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock && self.yields => {
                    yield_once().await;
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    pub(crate) async fn read(&mut self) -> Result<Record, TlsError> {
        loop {
            if let Some(record) = self.read_one().await? {
                return Ok(record);
            }
        }
    }

    // None 是該丟棄的記錄
    async fn read_one(&mut self) -> Result<Option<Record>, TlsError> {
        self.fill(HEADER_LEN).await?;
        let mut header = [0; HEADER_LEN];
        header.copy_from_slice(&self.incoming[..HEADER_LEN]);
        let content_type = ContentType::from_u8(header[0]);
        if !matches!(
            content_type,
            ContentType::CHANGE_CIPHER_SPEC
                | ContentType::ALERT
                | ContentType::HANDSHAKE
                | ContentType::APPLICATION_DATA
        ) {
            return Err(TlsError::unexpected("unknown record type"));
        }
        // 次版本號忽略（RFC 8446 第 5.1 節）
        if header[1] != 3 {
            return Err(TlsError::fatal(
                AlertDescription::PROTOCOL_VERSION,
                "not a TLS record",
            ));
        }
        let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        let max = match &self.read_cipher {
            None if self.skippable == 0 => MAX_PLAINTEXT,
            None => MAX_PLAINTEXT + MAX_EXPANSION_13,
            Some(cipher) if cipher.is_tls13() => MAX_PLAINTEXT + MAX_EXPANSION_13,
            Some(_) => MAX_PLAINTEXT + MAX_EXPANSION_12,
        };
        if len > max {
            return Err(TlsError::fatal(
                AlertDescription::RECORD_OVERFLOW,
                "record is too long",
            ));
        }
        self.fill(HEADER_LEN + len).await?;
        let incoming = std::mem::take(&mut self.incoming);
        let body = &incoming[HEADER_LEN..];

        if content_type == ContentType::CHANGE_CIPHER_SPEC && self.ignore_change_cipher_spec {
            if body != [1] {
                return Err(TlsError::unexpected("malformed change_cipher_spec"));
            }
            self.count_useless()?;
            return Ok(None);
        }
        let (content_type, payload) = match &mut self.read_cipher {
            None if self.skippable > 0 && content_type == ContentType::APPLICATION_DATA => {
                return self.skip(len);
            }
            None => (content_type, Secret::new(body.to_vec())),
            Some(cipher) if cipher.is_tls13() && content_type != ContentType::APPLICATION_DATA => {
                // 對方可能還沒有握手金鑰就要放棄，此時的警示是明文。沒有驗證過，但結果只是握手失敗，
                // 而能插入記錄的人本來就能切斷連線
                if content_type == ContentType::ALERT && self.ignore_change_cipher_spec {
                    (content_type, Secret::new(body.to_vec()))
                } else {
                    return Err(TlsError::unexpected("unprotected record"));
                }
            }
            Some(cipher) => match cipher.open(header, body) {
                Ok(opened) => {
                    self.skippable = 0;
                    opened
                }
                Err(TlsError::FatalAlert { description, .. })
                    if self.skippable > 0 && description == AlertDescription::BAD_RECORD_MAC =>
                {
                    return self.skip(len);
                }
                Err(error) => return Err(error),
            },
        };
        // 只有應用資料可以是空的（RFC 8446 第 5.1 節）
        if payload.is_empty() && content_type != ContentType::APPLICATION_DATA {
            return Err(TlsError::unexpected("empty record"));
        }
        if payload.is_empty() || content_type == ContentType::ALERT {
            self.count_useless()?;
        } else {
            self.useless = 0;
        }
        Ok(Some(Record {
            content_type,
            payload,
        }))
    }
}
