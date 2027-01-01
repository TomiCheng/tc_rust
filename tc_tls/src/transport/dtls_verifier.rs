use std::ops::Range;

use crate::codec::{Reader, put_vec8, put_vec16};
use crate::crypto::{Secret, TlsCrypto, TlsHash};
use crate::dtls_records::{RawRecord, put_header};
use crate::handshake::FragmentHeader;
use crate::protocol::{ContentType, HandshakeType};
use crate::{ProtocolVersion, TlsError};

// 訊息編號只有 16 位元，握手還要接著往下編，所以太大的不收；正常的用戶端由 0 開始，每被要求一次加一
const MAX_MESSAGE_SEQUENCE: u16 = 255;

/// 用 cookie 確認用戶端真的在它自稱的位址上（RFC 6347 第 4.2.1 節），對應 Bouncy Castle 的
/// `DtlsVerifier`。
///
/// UDP 的來源位址可以偽造。沒有這一步的話，攻擊者只要送出一堆 ClientHello，就能讓伺服器替每一個做昂貴的
/// 運算並保留狀態，還能讓伺服器把長得多的回應送給受害者。這裡不保留任何狀態，回應也不比要求長多少。
///
/// cookie 由這個值自己的亂數金鑰算出，沒有期限；長時間執行的伺服器應該定期換一個新的，並讓舊的再多用
/// 一會兒，因為拿到舊 cookie 的用戶端不會理會第二次要求。只看得懂沒有分段的 ClientHello，分段的會被
/// 忽略。
///
/// # 範例
///
/// ```no_run
/// use std::net::UdpSocket;
/// use tc_tls::{DtlsTransport, DtlsVerification, DtlsVerifier, TlsCrypto, TlsServerParams};
///
/// # fn run(params: TlsServerParams) -> Result<(), Box<dyn std::error::Error>> {
/// let verifier = DtlsVerifier::new(&TlsCrypto::default())?;
/// let socket = UdpSocket::bind("0.0.0.0:4433")?;
/// let mut datagram = [0; 2048];
/// let (request, peer) = loop {
///     let (len, peer) = socket.recv_from(&mut datagram)?;
///     match verifier.verify(peer.to_string().as_bytes(), &datagram[..len])? {
///         DtlsVerification::Verified(request) => break (request, peer),
///         DtlsVerification::Reply(reply) => {
///             socket.send_to(&reply, peer)?;
///         }
///         DtlsVerification::Ignored => {}
///     }
/// };
/// // 從這裡起只收這個用戶端的資料包
/// socket.connect(peer)?;
/// let transport = DtlsTransport::accept_verified(socket, &params, request)?;
/// # let _ = transport;
/// # Ok(())
/// # }
/// ```
pub struct DtlsVerifier {
    crypto: TlsCrypto,
    key: Secret,
}

/// 一個資料包交給 [`DtlsVerifier::verify`] 的結果。
pub enum DtlsVerification {
    /// 帶著正確的 cookie，可以開始握手。
    Verified(DtlsRequest),
    /// 還沒有正確的 cookie，把這個資料包送回給它。
    Reply(Vec<u8>),
    /// 不是 ClientHello，不必理會。
    Ignored,
}

/// 通過 [`DtlsVerifier`] 的 ClientHello，由 [`DtlsTransport::accept_verified`] 接續。
///
/// [`DtlsTransport::accept_verified`]: crate::DtlsTransport::accept_verified
pub struct DtlsRequest {
    record_sequence: u64,
    message_sequence: u16,
    body: Vec<u8>,
}

impl DtlsRequest {
    pub(crate) fn into_parts(self) -> (u64, u16, Vec<u8>) {
        (self.record_sequence, self.message_sequence, self.body)
    }
}

impl DtlsVerifier {
    /// 以新的亂數金鑰建立。常數時間。
    pub fn new(crypto: &TlsCrypto) -> Result<Self, TlsError> {
        Ok(Self {
            crypto: crypto.clone(),
            key: Secret::new(crypto.random()?.to_vec()),
        })
    }

    /// 檢查一個還沒有連線的資料包。
    ///
    /// `client` 是用戶端的位址與連接埠，內容怎麼編排都可以，但同一個用戶端每次都要一樣。cookie 以常數時間
    /// 比對；整體時間隨公開的 ClientHello 而變。
    pub fn verify(&self, client: &[u8], datagram: &[u8]) -> Result<DtlsVerification, TlsError> {
        let Some(hello) = Hello::parse(datagram) else {
            return Ok(DtlsVerification::Ignored);
        };
        // 涵蓋 cookie 與它的長度以外的整個 ClientHello，所以拿到 cookie 之後不能換成別的內容
        let mut covered = Vec::new();
        put_vec16(&mut covered, client)?;
        covered.extend_from_slice(&hello.body[..hello.cookie.start - 1]);
        covered.extend_from_slice(&hello.body[hello.cookie.end..]);
        let cookie = TlsHash::Sha256.hmac(&self.crypto, &self.key, &covered)?;
        let received = &hello.body[hello.cookie];
        if tc_constant_time::fixed_time_eq(&cookie, received) {
            return Ok(DtlsVerification::Verified(DtlsRequest {
                record_sequence: hello.record_sequence,
                message_sequence: hello.message_sequence,
                body: hello.body,
            }));
        }

        // 版本一律填 DTLS 1.0，不代表協商的結果；記錄的序號照抄 ClientHello 的
        let version = ProtocolVersion::DTLS_1_0;
        let mut body = version.to_be_bytes().to_vec();
        put_vec8(&mut body, &cookie)?;
        let mut message = Vec::new();
        FragmentHeader {
            kind: HandshakeType::HELLO_VERIFY_REQUEST.as_u8(),
            length: body.len(),
            sequence: 0,
            offset: 0,
        }
        .put(&mut message, &body);
        let mut reply = Vec::new();
        let sequence = hello.record_sequence;
        put_header(
            &mut reply,
            ContentType::HANDSHAKE,
            version,
            sequence,
            &[],
            message.len(),
        );
        reply.extend(message);
        Ok(DtlsVerification::Reply(reply))
    }
}

// 資料包的第一筆記錄恰好是一則完整的 ClientHello；只拆到 cookie 為止，其餘留給握手檢查
struct Hello {
    record_sequence: u64,
    message_sequence: u16,
    body: Vec<u8>,
    cookie: Range<usize>,
}

impl Hello {
    fn parse(datagram: &[u8]) -> Option<Self> {
        let (record, _) = RawRecord::split_from(datagram, 0)?;
        if !record.is_plain() || record.content_type != ContentType::HANDSHAKE {
            return None;
        }
        let (header, body, rest) = FragmentHeader::split_from(&record.body)?;
        if header.kind != HandshakeType::CLIENT_HELLO.as_u8()
            || body.len() != header.length
            || !rest.is_empty()
            || header.sequence > MAX_MESSAGE_SEQUENCE
        {
            return None;
        }
        // 版本與 random 之後是 session ID，接著就是 cookie
        let mut reader = Reader::new(body);
        reader.take(34).ok()?;
        let start = 34 + 1 + reader.vec8().ok()?.len() + 1;
        let cookie = start..start + reader.vec8().ok()?.len();
        if reader.is_empty() {
            return None;
        }
        Some(Self {
            record_sequence: record.sequence,
            message_sequence: header.sequence,
            body: body.to_vec(),
            cookie,
        })
    }
}
