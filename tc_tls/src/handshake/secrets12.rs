use std::io::{Read, Write};

use super::certificates::check_finished;
use super::handshake_layer::HandshakeLayer;
use crate::TlsError;
use crate::crypto::{
    CipherSuiteInfo, Exporter, KeyBlock, RecordCipher, Secret, TlsCrypto, finished_verify_data_12,
};
use crate::protocol::HandshakeType;

// TLS 1.2 有了 master secret 之後的部分；用戶端、伺服器、完整的握手與恢復都相同
pub(super) struct Secrets12<'a> {
    pub(super) crypto: &'a TlsCrypto,
    pub(super) suite: &'static CipherSuiteInfo,
    pub(super) master_secret: Secret,
    pub(super) client_random: [u8; 32],
    pub(super) server_random: [u8; 32],
}

impl Secrets12<'_> {
    pub(super) fn keys(&self) -> Result<KeyBlock, TlsError> {
        KeyBlock::derive(
            self.crypto,
            self.suite,
            &self.master_secret,
            &self.client_random,
            &self.server_random,
        )
    }

    fn verify_data<S>(
        &self,
        layer: &HandshakeLayer<S>,
        from_client: bool,
    ) -> Result<Secret, TlsError> {
        let hash = self.suite.hash;
        let transcript_hash = layer.transcript_hash(self.crypto, hash)?;
        finished_verify_data_12(
            self.crypto,
            hash,
            &self.master_secret,
            from_client,
            &transcript_hash,
        )
    }

    // 換上寫入金鑰並送出 Finished
    pub(super) fn send_finished<S: Write>(
        &self,
        layer: &mut HandshakeLayer<S>,
        from_client: bool,
        cipher: RecordCipher,
    ) -> Result<(), TlsError> {
        layer.queue_change_cipher_spec()?;
        layer.records_mut().set_write_cipher(cipher);
        let verify_data = self.verify_data(layer, from_client)?;
        layer.queue_message(HandshakeType::FINISHED, &verify_data)?;
        layer.flush()
    }

    // 換上讀取金鑰並驗證對方的 Finished
    pub(super) fn read_finished<S: Read>(
        &self,
        layer: &mut HandshakeLayer<S>,
        from_client: bool,
        cipher: RecordCipher,
    ) -> Result<(), TlsError> {
        layer.expect_change_cipher_spec()?;
        layer.set_read_cipher(cipher)?;
        let message = layer.expect_message(HandshakeType::FINISHED, false)?;
        check_finished(&message, &self.verify_data(layer, from_client)?)?;
        layer.record_message(&message);
        Ok(())
    }

    // 存進快取用的複本
    pub(super) fn copy_master_secret(&self) -> Secret {
        Secret::new(self.master_secret.to_vec())
    }

    pub(super) fn into_exporter(self, extended_master_secret: bool) -> Exporter {
        Exporter::Tls12 {
            master_secret: self.master_secret,
            client_random: self.client_random,
            server_random: self.server_random,
            extended_master_secret,
        }
    }
}
