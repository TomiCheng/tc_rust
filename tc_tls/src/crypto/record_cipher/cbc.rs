use std::iter::repeat_n;

use tc_algo::cipher::CipherDirection;
use tc_algo::params::cipher::KeyWithIvOwned;
use tc_algo::params::key::KeyOwned;
use tc_constant_time::{Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeOrd};

use super::BAD_MAC;
use crate::crypto::{CbcMac, CipherSuiteInfo, Protection, Secret, TlsCrypto};
use crate::{ProtocolVersion, TlsError};

// 填補最長 255 位元組，外加它自己的長度
const MAX_PADDING: usize = 256;
// 兩種長度相差最多 257 位元組，以 64 位元組的區塊計是 5 個
const DUMMY: [u8; 5 * 64 + 1] = [0; 5 * 64 + 1];

// CBC 加上 HMAC 的記錄保護（RFC 5246 第 6.2.3.2 節），對應 Bouncy Castle 的 TlsBlockCipher。
//
// 先算 MAC 再加密時，解密後要從秘密的長度找出 MAC，時間差就是 Lucky Thirteen 攻擊的入口。這裡不依
// 填補的內容分支，並補上空轉讓 hash 處理的區塊數固定；hash 內部的緩衝隨長度而變，還有細微的差異，
// 攔不住。協商了 encrypt-then-MAC 就沒有這個問題
pub(super) struct Cbc {
    suite: &'static CipherSuiteInfo,
    mac: CbcMac,
    mac_key: Secret,
    key: Secret,
    block_len: usize,
    encrypt_then_mac: bool,
    // TLS 1.0 以前一筆記錄的最後一塊當 IV；之後的版本是 None，IV 放在記錄裡
    chained_iv: Option<Vec<u8>>,
}

impl Cbc {
    // None 是 AEAD 的 suite
    pub(super) fn new(
        protection: Protection,
        mac_key: Secret,
        key: &[u8],
        iv: &[u8],
    ) -> Option<Self> {
        Some(Self {
            suite: protection.suite,
            mac: protection.suite.cbc?,
            mac_key,
            key: Secret::new(key.to_vec()),
            block_len: protection.suite.cbc_block_len(),
            encrypt_then_mac: protection.encrypt_then_mac(),
            chained_iv: (protection.version == ProtocolVersion::TLS_1_0).then(|| iv.to_vec()),
        })
    }

    pub(super) fn is_chained(&self) -> bool {
        self.chained_iv.is_some()
    }

    fn explicit_iv_len(&self) -> usize {
        if self.is_chained() { 0 } else { self.block_len }
    }

    // 加密的內容裡，明文與填補之外的長度
    fn inner_mac_len(&self) -> usize {
        if self.encrypt_then_mac {
            0
        } else {
            self.mac.size()
        }
    }

    pub(super) fn sealed_len(&self, len: usize) -> usize {
        let encrypted = (len + self.inner_mac_len() + 1).next_multiple_of(self.block_len);
        self.explicit_iv_len() + encrypted + self.mac.size() - self.inner_mac_len()
    }

    // 密文不超過 room 的話，明文最長多少
    pub(super) fn max_content_len(&self, room: usize) -> usize {
        let outside = self.explicit_iv_len() + self.mac.size() - self.inner_mac_len();
        let encrypted = room.saturating_sub(outside) / self.block_len * self.block_len;
        encrypted.saturating_sub(self.inner_mac_len() + 1)
    }

    fn run(
        &self,
        crypto: &TlsCrypto,
        direction: CipherDirection,
        iv: &[u8],
        input: &[u8],
    ) -> Result<Secret, TlsError> {
        let mut cipher = crypto.algo().cipher().get_by_name(self.suite.cipher)?;
        cipher.init(
            direction,
            &KeyWithIvOwned::new(self.key.to_vec(), iv.to_vec()),
        )?;
        let mut output = Secret::new(vec![0; cipher.output_len(input.len())?]);
        let mut written = cipher.process_bytes(input, &mut output)?;
        written += cipher.do_final(&mut output[written..])?;
        output.truncate(written);
        Ok(output)
    }

    fn compute_mac(
        &self,
        crypto: &TlsCrypto,
        header: &[u8],
        content: &[u8],
        // 空轉這麼多個區塊
        extra_blocks: usize,
    ) -> Result<Secret, TlsError> {
        let mut mac = crypto.algo().mac().get_by_name(self.mac.name())?;
        mac.init(&KeyOwned::new(self.mac_key.to_vec()))?;
        mac.update(header)?;
        mac.update(content)?;
        let tag = Secret::new(mac.finalize()?);
        // 多一個位元組，因為實作可能等到下一個區塊開始才處理前一個
        mac.update(&DUMMY[..(extra_blocks << self.hash_block_bits()) + 1])?;
        Ok(tag)
    }

    fn hash_block_bits(&self) -> u32 {
        match self.mac {
            CbcMac::Sha1 | CbcMac::Sha256 => 6,
            CbcMac::Sha384 => 7,
        }
    }

    // 這麼長的輸入，hash 要處理的區塊數減一；每個區塊的八分之一是長度欄位。用移位，除法的時間隨數值而變
    fn hash_blocks(&self, len: usize) -> usize {
        let bits = self.hash_block_bits();
        (len + (1 << (bits - 3))) >> bits
    }

    // header 由長度得到 MAC 涵蓋的標頭
    pub(super) fn seal(
        &mut self,
        crypto: &TlsCrypto,
        header: impl Fn(usize) -> Vec<u8>,
        plaintext: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<(), TlsError> {
        let start = output.len();
        let iv = match &self.chained_iv {
            Some(iv) => iv.clone(),
            None => {
                let iv = crypto.random()?[..self.block_len].to_vec();
                output.extend_from_slice(&iv);
                iv
            }
        };
        let mut content = Secret::new(Vec::with_capacity(self.sealed_len(plaintext.len())));
        content.extend_from_slice(plaintext);
        if !self.encrypt_then_mac {
            content.extend_from_slice(&self.compute_mac(
                crypto,
                &header(plaintext.len()),
                plaintext,
                0,
            )?);
        }
        let total = (content.len() + 1).next_multiple_of(self.block_len);
        let padding = total - content.len();
        content.extend(repeat_n((padding - 1) as u8, padding));
        let ciphertext = self.run(crypto, CipherDirection::Encrypt, &iv, &content)?;
        if let Some(iv) = &mut self.chained_iv {
            *iv = ciphertext[ciphertext.len() - self.block_len..].to_vec();
        }
        output.extend_from_slice(&ciphertext);
        if self.encrypt_then_mac {
            let covered = &output[start..];
            let tag = self.compute_mac(crypto, &header(covered.len()), covered, 0)?;
            output.extend_from_slice(&tag);
        }
        Ok(())
    }

    // 填補不對與 MAC 不對是同一個錯誤，花的時間也盡量相同
    pub(super) fn open(
        &mut self,
        crypto: &TlsCrypto,
        header: impl Fn(usize) -> Vec<u8>,
        body: &[u8],
    ) -> Result<Secret, TlsError> {
        let mut body = body;
        if self.encrypt_then_mac {
            let end = body.len().checked_sub(self.mac.size()).ok_or(BAD_MAC)?;
            let (covered, tag) = body.split_at(end);
            let expected = self.compute_mac(crypto, &header(covered.len()), covered, 0)?;
            if !tc_constant_time::fixed_time_eq(&expected, tag) {
                return Err(BAD_MAC);
            }
            body = covered;
        }
        let (explicit_iv, ciphertext) = body
            .split_at_checked(self.explicit_iv_len())
            .ok_or(BAD_MAC)?;
        let reserved = self.inner_mac_len();
        if ciphertext.len() <= reserved || !ciphertext.len().is_multiple_of(self.block_len) {
            return Err(BAD_MAC);
        }
        let iv = match &mut self.chained_iv {
            Some(iv) => {
                let last = ciphertext[ciphertext.len() - self.block_len..].to_vec();
                std::mem::replace(iv, last)
            }
            None => explicit_iv.to_vec(),
        };
        let mut plaintext = self.run(crypto, CipherDirection::Decrypt, &iv, ciphertext)?;
        let (mut valid, end) = unpad(&plaintext, reserved);
        let len = end - reserved;
        if !self.encrypt_then_mac {
            valid = valid & self.check_inner_mac(crypto, header, &plaintext, len)?;
        }
        if valid.unwrap_u8() == 0 {
            return Err(BAD_MAC);
        }
        plaintext.truncate(len);
        Ok(plaintext)
    }

    // len 是秘密，MAC 就在它後面
    fn check_inner_mac(
        &self,
        crypto: &TlsCrypto,
        header: impl Fn(usize) -> Vec<u8>,
        plaintext: &[u8],
        len: usize,
    ) -> Result<Choice, TlsError> {
        let max = plaintext.len() - self.mac.size();
        let header = header(len);
        let extra = self.hash_blocks(header.len() + max) - self.hash_blocks(header.len() + len);
        let computed = self.compute_mac(crypto, &header, &plaintext[..len], extra)?;
        // 每個可能的位置都讀過一遍，不以秘密的長度當索引
        let mut received = Secret::new(vec![0; self.mac.size()]);
        for start in max.saturating_sub(MAX_PADDING)..=max {
            let here = start.ct_eq(&len);
            let candidate = &plaintext[start..start + self.mac.size()];
            for (byte, value) in received.iter_mut().zip(candidate) {
                byte.conditional_assign(value, here);
            }
        }
        Ok(received.as_slice().ct_eq(computed.as_slice()))
    }
}

// 填補對不對，與去掉填補之後的長度，其中至少有 reserved；不對的當成沒有填補，接著照樣算 MAC
fn unpad(plaintext: &[u8], reserved: usize) -> (Choice, usize) {
    let len = plaintext.len();
    let padding = plaintext[len - 1];
    let removed = usize::from(padding) + 1;
    let mut valid = (removed + reserved).ct_le(&len);
    for (distance, byte) in plaintext.iter().rev().take(MAX_PADDING).enumerate() {
        let inside = distance.ct_lt(&removed);
        valid = valid & (!inside | byte.ct_eq(&padding));
    }
    (valid, len - usize::conditional_select(&0, &removed, valid))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CipherSuite;
    use crate::crypto::find_suite;

    fn cbc(suite: CipherSuite, version: ProtocolVersion, encrypt_then_mac: bool) -> Cbc {
        let suite = find_suite(suite).unwrap();
        let protection = Protection::new(version, suite, encrypt_then_mac);
        let mac_key = Secret::new(vec![1; suite.cbc.unwrap().size()]);
        Cbc::new(
            protection,
            mac_key,
            &vec![2; suite.key_len],
            &[3; 16][..suite.cbc_block_len()],
        )
        .unwrap()
    }

    fn header(len: usize) -> Vec<u8> {
        let mut header = vec![0; 11];
        header.extend((len as u16).to_be_bytes());
        header
    }

    const SUITES: [CipherSuite; 4] = [
        CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA,
        CipherSuite::TLS_RSA_WITH_3DES_EDE_CBC_SHA,
        CipherSuite::TLS_RSA_WITH_AES_256_CBC_SHA256,
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384,
    ];
    const VERSIONS: [ProtocolVersion; 2] = [ProtocolVersion::TLS_1_0, ProtocolVersion::TLS_1_2];

    #[test]
    fn records_of_every_length_round_trip_and_match_the_predicted_length() {
        let crypto = TlsCrypto::default();
        for suite in SUITES {
            for (version, encrypt_then_mac) in
                VERSIONS.into_iter().flat_map(|v| [(v, false), (v, true)])
            {
                let mut writer = cbc(suite, version, encrypt_then_mac);
                let mut reader = cbc(suite, version, encrypt_then_mac);
                for len in (0..70).chain([255, 256, 1000, 1 << 14]) {
                    let plaintext: Vec<u8> = (0..len).map(|i| i as u8).collect();
                    let mut sealed = Vec::new();
                    writer
                        .seal(&crypto, header, &plaintext, &mut sealed)
                        .unwrap();
                    assert_eq!(sealed.len(), writer.sealed_len(len));
                    let longest = writer.max_content_len(sealed.len());
                    assert!(longest >= len);
                    assert_eq!(writer.sealed_len(longest), sealed.len());
                    assert!(writer.sealed_len(longest + 1) > sealed.len());
                    assert_eq!(*reader.open(&crypto, header, &sealed).unwrap(), plaintext);
                }
            }
        }
    }

    // 對方可以用比需要更長的填補；自己不會，所以要從加密前的內容做起
    fn seal_raw(cbc: &Cbc, crypto: &TlsCrypto, content: &[u8]) -> Vec<u8> {
        let iv = [9; 16];
        let iv = &iv[..cbc.block_len];
        let ciphertext = cbc
            .run(crypto, CipherDirection::Encrypt, iv, content)
            .unwrap();
        [iv, &ciphertext].concat()
    }

    #[test]
    fn every_padding_length_is_accepted_and_any_wrong_padding_byte_or_mac_is_refused() {
        let crypto = TlsCrypto::default();
        for suite in SUITES {
            let mut cbc = cbc(suite, ProtocolVersion::TLS_1_2, false);
            let plaintext = [7; 21];
            let mac = cbc
                .compute_mac(&crypto, &header(plaintext.len()), &plaintext, 0)
                .unwrap();
            let content = [&plaintext[..], &mac].concat();
            let mut accepted = 0;
            for padding in 0..=255_u8 {
                let mut padded = content.clone();
                padded.extend(vec![padding; usize::from(padding) + 1]);
                if !padded.len().is_multiple_of(cbc.block_len) {
                    continue;
                }
                accepted += 1;
                let sealed = seal_raw(&cbc, &crypto, &padded);
                let opened = cbc.open(&crypto, header, &sealed).unwrap();
                assert_eq!(*opened, plaintext);
                // 填補的第一個、中間的一個位元組，MAC 的頭尾與內容
                let first = content.len();
                let middle = first + usize::from(padding) / 2;
                for position in [first, middle, first - 1, plaintext.len(), 0] {
                    let mut wrong = padded.clone();
                    wrong[position] ^= 0x80;
                    let sealed = seal_raw(&cbc, &crypto, &wrong);
                    assert!(cbc.open(&crypto, header, &sealed).is_err());
                }
            }
            assert_eq!(accepted, 256 / cbc.block_len);
        }
    }

    #[test]
    fn padding_that_reaches_into_the_mac_or_past_the_record_is_refused() {
        let crypto = TlsCrypto::default();
        let mut cbc = cbc(SUITES[0], ProtocolVersion::TLS_1_2, false);
        for len in [32, 48, 64] {
            for byte in [0_u8, 15, 31, 63, 255] {
                let sealed = seal_raw(&cbc, &crypto, &vec![byte; len]);
                assert!(cbc.open(&crypto, header, &sealed).is_err());
            }
        }
        for len in [0, 1, 16, 17, 32, 33] {
            assert!(cbc.open(&crypto, header, &vec![0; len]).is_err());
        }
    }
}
