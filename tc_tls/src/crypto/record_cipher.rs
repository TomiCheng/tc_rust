use tc_algo::cipher::CipherDirection;
use tc_algo::params::cipher::AeadParamsOwned;
use tc_zeroize::Zeroize;

use super::{CipherSuiteInfo, Protection, Secret, TlsCrypto};
use crate::protocol::{AlertDescription, ContentType};
use crate::{ProtocolVersion, TlsError};

#[cfg(feature = "legacy")]
mod cbc;

pub(crate) const MAX_PLAINTEXT: usize = 1 << 14;
pub(crate) const RECORD_HEADER_LEN: usize = 5;
const EXPLICIT_NONCE_LEN: usize = 8;
const BAD_MAC: TlsError = TlsError::fatal(
    AlertDescription::BAD_RECORD_MAC,
    "record authentication failed",
);

fn check_len(plaintext: &[u8], max: usize) -> Result<(), TlsError> {
    if plaintext.len() > max {
        return Err(TlsError::fatal(
            AlertDescription::RECORD_OVERFLOW,
            "record plaintext is too long",
        ));
    }
    Ok(())
}

// 真正的內容類型接在明文後面，TLS 1.3 與帶 connection ID 的記錄相同；自己不補零
fn inner_plaintext(content_type: ContentType, plaintext: &[u8]) -> Secret {
    let mut inner = Secret::new(Vec::with_capacity(plaintext.len() + 1));
    inner.extend_from_slice(plaintext);
    inner.push(content_type.as_u8());
    inner
}

// 去掉補零，取出真正的內容類型
fn split_inner(mut plaintext: Secret) -> Result<(ContentType, Secret), TlsError> {
    let end = plaintext
        .iter()
        .rposition(|&byte| byte != 0)
        .ok_or(TlsError::unexpected("record without a content type"))?;
    let content_type = ContentType::from_u8(plaintext[end]);
    plaintext.truncate(end);
    Ok((content_type, plaintext))
}

// 一個方向的記錄加密：金鑰、IV 與序號
pub(crate) struct RecordCipher {
    crypto: TlsCrypto,
    suite: &'static CipherSuiteInfo,
    key: Secret,
    iv: Secret,
    sequence: u64,
    version: ProtocolVersion,
    #[cfg(feature = "legacy")]
    cbc: Option<cbc::Cbc>,
}

impl RecordCipher {
    pub(crate) fn tls13(
        crypto: &TlsCrypto,
        suite: &'static CipherSuiteInfo,
        key: Secret,
        iv: Secret,
    ) -> Self {
        Self {
            crypto: crypto.clone(),
            suite,
            key,
            iv,
            sequence: 0,
            version: ProtocolVersion::TLS_1_3,
            #[cfg(feature = "legacy")]
            cbc: None,
        }
    }

    // TLS 1.2 以下；AEAD 沒有 MAC 金鑰
    pub(crate) fn tls12(
        crypto: &TlsCrypto,
        protection: Protection,
        mac_key: Secret,
        key: Secret,
        iv: Secret,
    ) -> Self {
        debug_assert_eq!(mac_key.is_empty(), protection.suite.tag_len > 0);
        Self {
            #[cfg(feature = "legacy")]
            cbc: cbc::Cbc::new(protection, mac_key, &key, &iv),
            version: protection.version,
            ..Self::tls13(crypto, protection.suite, key, iv)
        }
    }

    pub(crate) fn is_tls13(&self) -> bool {
        self.version == ProtocolVersion::TLS_1_3
    }

    pub(crate) fn sequence(&self) -> u64 {
        self.sequence
    }

    // TLS 1.2 的 GCM 與 CCM 把 nonce 的後 8 位元組放在每筆記錄前面
    fn has_explicit_nonce(&self) -> bool {
        self.iv.len() == 4
    }

    // AEAD 的密文比明文多出的長度
    fn overhead(&self) -> usize {
        let nonce = if self.has_explicit_nonce() {
            EXPLICIT_NONCE_LEN
        } else {
            0
        };
        nonce + self.suite.tag_len
    }

    // 這麼長的內容加密之後的長度，不含標頭
    pub(crate) fn sealed_len(&self, len: usize) -> usize {
        #[cfg(feature = "legacy")]
        if let Some(cbc) = &self.cbc {
            return cbc.sealed_len(len);
        }
        len + self.overhead()
    }

    // 加密之後不超過 room 的話，內容最長多少
    pub(crate) fn max_content_len(&self, room: usize) -> usize {
        #[cfg(feature = "legacy")]
        if let Some(cbc) = &self.cbc {
            return cbc.max_content_len(room);
        }
        room.saturating_sub(self.overhead())
    }

    // TLS 1.0 的 CBC 以前一筆的密文當 IV，對手能選明文時猜得出內容（BEAST）；應用資料先送一個位元組
    // 自成一筆，它的 MAC 讓接下來的 IV 猜不到
    pub(crate) fn splits_application_data(&self) -> bool {
        #[cfg(feature = "legacy")]
        return self.cbc.as_ref().is_some_and(cbc::Cbc::is_chained);
        #[cfg(not(feature = "legacy"))]
        false
    }

    // 序號用盡就不能再用這把金鑰；nonce 重複會毀掉 AEAD
    fn next_sequence(&mut self) -> Result<u64, TlsError> {
        let sequence = self.sequence;
        self.sequence = sequence
            .checked_add(1)
            .ok_or(TlsError::internal("record sequence number exhausted"))?;
        Ok(sequence)
    }

    // RFC 8446 第 5.3 節與 RFC 7905：IV 與左側補零的序號 XOR
    fn implicit_nonce(&self, sequence: u64) -> Vec<u8> {
        let mut nonce = self.iv.to_vec();
        let start = nonce.len() - 8;
        for (byte, mask) in nonce[start..].iter_mut().zip(sequence.to_be_bytes()) {
            *byte ^= mask;
        }
        nonce
    }

    // RFC 5246 第 6.2.3.3 節
    fn aad_12(
        version: ProtocolVersion,
        sequence: u64,
        content_type: ContentType,
        len: usize,
    ) -> Vec<u8> {
        let mut aad = sequence.to_be_bytes().to_vec();
        aad.push(content_type.as_u8());
        aad.extend(version.to_be_bytes());
        aad.extend((len as u16).to_be_bytes());
        aad
    }

    // RFC 9146 第 5.3 節；len 是加密前的長度，含真正的類型與補零
    fn aad_cid(sequence: u64, connection_id: &[u8], len: usize) -> Vec<u8> {
        let outer = ContentType::TLS12_CID.as_u8();
        let mut aad = vec![0xFF; 8];
        aad.extend([outer, connection_id.len() as u8, outer]);
        aad.extend(ProtocolVersion::DTLS_1_2.to_be_bytes());
        aad.extend(sequence.to_be_bytes());
        aad.extend_from_slice(connection_id);
        aad.extend((len as u16).to_be_bytes());
        aad
    }

    fn run(
        &self,
        direction: CipherDirection,
        nonce: Vec<u8>,
        aad: Vec<u8>,
        input: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<(), tc_algo::AlgoError> {
        let mut cipher = self.crypto.algo().cipher().get_by_name(self.suite.cipher)?;
        let params = AeadParamsOwned::new(self.key.to_vec(), nonce, self.suite.tag_len, aad);
        cipher.init(direction, &params)?;
        let start = output.len();
        output.resize(start + cipher.output_len(input.len())?, 0);
        let mut written = cipher.process_bytes(input, &mut output[start..])?;
        written += cipher.do_final(&mut output[start + written..])?;
        output.truncate(start + written);
        Ok(())
    }

    // 把一段明文封成完整的記錄，含 5 位元組的標頭
    pub(crate) fn seal(
        &mut self,
        content_type: ContentType,
        plaintext: &[u8],
        record: &mut Vec<u8>,
    ) -> Result<(), TlsError> {
        let sequence = self.next_sequence()?;
        let tls13 = self.is_tls13();
        let len = self.sealed_len(plaintext.len() + usize::from(tls13));
        let outer_type = if tls13 {
            ContentType::APPLICATION_DATA
        } else {
            content_type
        };
        let [high, low] = (len as u16).to_be_bytes();
        // TLS 1.3 的記錄看起來和 TLS 1.2 的一樣（RFC 8446 第 5.2 節）
        let minor = self.version.minor().min(3);
        let header = [outer_type.as_u8(), 3, minor, high, low];
        record.extend_from_slice(&header);

        if tls13 {
            let inner = inner_plaintext(content_type, plaintext);
            let nonce = self.implicit_nonce(sequence);
            self.run(
                CipherDirection::Encrypt,
                nonce,
                header.to_vec(),
                &inner,
                record,
            )?;
            return Ok(());
        }
        self.seal_12(sequence, content_type, plaintext, record)
    }

    // TLS 1.2 與 DTLS 1.2 以下的記錄內容，不含標頭。同一把金鑰的 sequence 不可以重複；
    // DTLS 的前 16 位元是 epoch（RFC 6347 第 4.1.2.1 節）
    pub(crate) fn seal_12(
        &mut self,
        sequence: u64,
        content_type: ContentType,
        plaintext: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<(), TlsError> {
        let version = self.version;
        let aad = |len| Self::aad_12(version, sequence, content_type, len);
        self.seal_with(sequence, aad, plaintext, output)
    }

    // aad 由長度得到：AEAD 是明文的，CBC 則是 MAC 涵蓋的內容的
    fn seal_with(
        &mut self,
        sequence: u64,
        aad: impl Fn(usize) -> Vec<u8>,
        plaintext: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<(), TlsError> {
        #[cfg(feature = "legacy")]
        if let Some(cbc) = &mut self.cbc {
            return cbc.seal(&self.crypto, aad, plaintext, output);
        }
        let aad = aad(plaintext.len());
        let nonce = if self.has_explicit_nonce() {
            // 以序號當明寫的 nonce，同一把金鑰下必不重複
            let explicit = sequence.to_be_bytes();
            output.extend_from_slice(&explicit);
            [self.iv.as_slice(), &explicit].concat()
        } else {
            self.implicit_nonce(sequence)
        };
        self.run(CipherDirection::Encrypt, nonce, aad, plaintext, output)?;
        Ok(())
    }

    // 帶 connection ID 的 DTLS 1.2 記錄的內容：真正的類型接在明文後面一起加密（RFC 9146 第 4 節）
    pub(crate) fn seal_cid(
        &mut self,
        sequence: u64,
        connection_id: &[u8],
        content_type: ContentType,
        plaintext: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<(), TlsError> {
        let inner = inner_plaintext(content_type, plaintext);
        let aad = |len| Self::aad_cid(sequence, connection_id, len);
        self.seal_with(sequence, aad, &inner, output)
    }

    // seal_cid 的反向，得到真正的類型；補零見 open
    pub(crate) fn open_cid(
        &mut self,
        sequence: u64,
        connection_id: &[u8],
        body: &[u8],
    ) -> Result<(ContentType, Secret), TlsError> {
        let aad = |len| Self::aad_cid(sequence, connection_id, len);
        let plaintext = self.open_with(sequence, aad, body)?;
        check_len(&plaintext, MAX_PLAINTEXT + 1)?;
        split_inner(plaintext)
    }

    // seal_12 的反向；驗證失敗一律是 bad_record_mac
    pub(crate) fn open_12(
        &mut self,
        sequence: u64,
        content_type: ContentType,
        body: &[u8],
    ) -> Result<Secret, TlsError> {
        let version = self.version;
        let aad = |len| Self::aad_12(version, sequence, content_type, len);
        let plaintext = self.open_with(sequence, aad, body)?;
        check_len(&plaintext, MAX_PLAINTEXT)?;
        Ok(plaintext)
    }

    fn open_with(
        &mut self,
        sequence: u64,
        aad: impl Fn(usize) -> Vec<u8>,
        body: &[u8],
    ) -> Result<Secret, TlsError> {
        #[cfg(feature = "legacy")]
        if let Some(cbc) = &mut self.cbc {
            return cbc.open(&self.crypto, aad, body);
        }
        let aad = aad(body.len().checked_sub(self.overhead()).ok_or(BAD_MAC)?);
        let (nonce, input) = if self.has_explicit_nonce() {
            let (explicit, input) = body.split_at(EXPLICIT_NONCE_LEN);
            ([self.iv.as_slice(), explicit].concat(), input)
        } else {
            (self.implicit_nonce(sequence), body)
        };
        self.decrypt(nonce, aad, input)
    }

    fn decrypt(&self, nonce: Vec<u8>, aad: Vec<u8>, input: &[u8]) -> Result<Secret, TlsError> {
        // 一次配足，之後不會搬移而留下明文的複本
        let mut plaintext = Secret::new(Vec::with_capacity(input.len() + 32));
        if let Err(error) = self.run(CipherDirection::Decrypt, nonce, aad, input, &mut plaintext) {
            plaintext.zeroize();
            return Err(TlsError::fatal_with_source(
                AlertDescription::BAD_RECORD_MAC,
                "record authentication failed",
                error,
            ));
        }
        Ok(plaintext)
    }

    // 解開一筆記錄，得到真正的內容類型與明文。
    //
    // 驗證失敗一律是 bad_record_mac，不透露是哪一步。TLS 1.3 去掉補零要由尾端往前找，花的時間隨補零的
    // 長度而變；RFC 8446 附錄 E.3 承認這點，本 crate 自己送出的記錄不補零。
    pub(crate) fn open(
        &mut self,
        header: [u8; RECORD_HEADER_LEN],
        body: &[u8],
    ) -> Result<(ContentType, Secret), TlsError> {
        let sequence = self.sequence;
        let result = self.open_next(header, body);
        // 解不開的記錄可能是被拒絕的早期資料，不算在序號裡；其餘情況連線都會結束
        if result.is_err() {
            self.sequence = sequence;
        }
        result
    }

    fn open_next(
        &mut self,
        header: [u8; RECORD_HEADER_LEN],
        body: &[u8],
    ) -> Result<(ContentType, Secret), TlsError> {
        let sequence = self.next_sequence()?;
        if !self.is_tls13() {
            let content_type = ContentType::from_u8(header[0]);
            let plaintext = self.open_12(sequence, content_type, body)?;
            return Ok((content_type, plaintext));
        }
        if body.len() < self.overhead() {
            return Err(BAD_MAC);
        }
        let nonce = self.implicit_nonce(sequence);
        let plaintext = self.decrypt(nonce, header.to_vec(), body)?;
        check_len(&plaintext, MAX_PLAINTEXT + 1)?;
        split_inner(plaintext)
    }
}
