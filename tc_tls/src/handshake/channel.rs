use std::io::{Read, Write};

use super::handshake_layer::{HandshakeLayer, Message};
use crate::crypto::{RecordCipher, TlsCrypto, TlsHash};
use crate::protocol::HandshakeType;
use crate::{ProtocolVersion, TlsError};

// TLS 1.2 以下的握手流程需要的訊息收送，TLS 與 DTLS 各有一份：訊息的內容幾乎相同，
// 差別在怎麼送達、transcript 的標頭，以及 change_cipher_spec 的意義
pub(super) trait Channel {
    // 協商出來的版本，寫進訊息、記錄與 session
    fn version(&self) -> ProtocolVersion;

    fn set_version(&mut self, version: ProtocolVersion);

    fn transcript(&self) -> &[u8];

    fn clear_transcript(&mut self);

    // 收到的訊息由呼叫處在驗證過之後才記入，因為簽章與 Finished 要用它之前的 hash
    fn record_message(&mut self, message: &Message);

    // 記入 transcript 並排進佇列
    fn queue_message(&mut self, kind: HandshakeType, body: &[u8]) -> Result<(), TlsError>;

    fn flush(&mut self) -> Result<(), TlsError>;

    async fn next_message(&mut self) -> Result<Message, TlsError>;

    // 排入 change_cipher_spec，之後寫的都用這把金鑰
    fn start_writing(&mut self, cipher: RecordCipher) -> Result<(), TlsError>;

    // 等到對方的 change_cipher_spec，之後讀的都用這把金鑰
    async fn start_reading(&mut self, cipher: RecordCipher) -> Result<(), TlsError>;

    // 之後以新的金鑰收與送的記錄各自帶著的編號；只有 DTLS 會協商
    fn set_connection_ids(&mut self, _local: Vec<u8>, _peer: Vec<u8>) {}

    fn transcript_hash(&self, crypto: &TlsCrypto, hash: TlsHash) -> Result<Vec<u8>, TlsError> {
        hash.digest(crypto, self.transcript())
    }

    async fn expect_message(&mut self, kind: HandshakeType) -> Result<Message, TlsError> {
        let message = self.next_message().await?;
        if message.kind() == kind {
            Ok(message)
        } else {
            Err(TlsError::unexpected("handshake message out of order"))
        }
    }
}

impl<S: Read + Write> Channel for HandshakeLayer<S> {
    fn version(&self) -> ProtocolVersion {
        self.records().version()
    }

    fn set_version(&mut self, version: ProtocolVersion) {
        self.records_mut().set_version(version);
    }

    fn transcript(&self) -> &[u8] {
        self.transcript()
    }

    fn clear_transcript(&mut self) {
        self.clear_transcript();
    }

    fn record_message(&mut self, message: &Message) {
        self.record_message(message);
    }

    fn queue_message(&mut self, kind: HandshakeType, body: &[u8]) -> Result<(), TlsError> {
        self.queue_message(kind, body)
    }

    fn flush(&mut self) -> Result<(), TlsError> {
        self.flush()
    }

    async fn next_message(&mut self) -> Result<Message, TlsError> {
        self.next_message(false).await
    }

    fn start_writing(&mut self, cipher: RecordCipher) -> Result<(), TlsError> {
        self.queue_change_cipher_spec()?;
        self.records_mut().set_write_cipher(cipher);
        Ok(())
    }

    async fn start_reading(&mut self, cipher: RecordCipher) -> Result<(), TlsError> {
        self.expect_change_cipher_spec().await?;
        self.set_read_cipher(cipher)
    }
}
