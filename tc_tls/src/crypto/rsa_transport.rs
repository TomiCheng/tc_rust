use tc_algo::Params;
use tc_algo::cipher::CipherDirection;
use tc_asn1_x509::cert::SubjectPublicKeyInfo;
use tc_constant_time::{ConditionallySelectable, ConstantTimeEq};

use super::{Secret, TlsCrypto};
use crate::protocol::AlertDescription;
use crate::{ProtocolVersion, TlsError};

const PRE_MASTER_SECRET_LEN: usize = 48;

fn random_pre_master_secret(crypto: &TlsCrypto) -> Result<Secret, TlsError> {
    let mut secret = Secret::new(Vec::with_capacity(64));
    secret.extend_from_slice(&Secret::new(crypto.random()?.to_vec()));
    secret.extend_from_slice(&Secret::new(crypto.random()?.to_vec()));
    secret.truncate(PRE_MASTER_SECRET_LEN);
    Ok(secret)
}

// 用戶端選秘密並以伺服器的公鑰加密（RFC 5246 第 7.4.7.1 節）；version 是 ClientHello 裡的版本
pub(crate) fn encrypt_pre_master_secret(
    crypto: &TlsCrypto,
    public_key: &SubjectPublicKeyInfo,
    version: ProtocolVersion,
) -> Result<(Secret, Vec<u8>), TlsError> {
    let mut secret = random_pre_master_secret(crypto)?;
    secret[..2].copy_from_slice(&version.to_be_bytes());
    let key = crypto.x509().spki().decode(public_key).map_err(|error| {
        TlsError::fatal_with_source(
            AlertDescription::BAD_CERTIFICATE,
            "malformed public key in the peer's certificate",
            error,
        )
    })?;
    let ciphertext =
        crypto
            .algo()
            .cipher()
            .encrypt_by_name("RSA//PKCS1PADDING", key.as_ref(), &secret)?;
    Ok((secret, ciphertext))
}

// 填補或版本不對時改用一份亂數，握手就會敗在 Finished，和金鑰不對一樣；讓對方看得出差別，就成了
// Bleichenbacher 攻擊的 oracle（RFC 5246 第 7.4.7.1 節）。檢查與挑選都是常數時間
pub(crate) fn decrypt_pre_master_secret(
    crypto: &TlsCrypto,
    private_key: &dyn Params,
    version: ProtocolVersion,
    ciphertext: &[u8],
) -> Result<Secret, TlsError> {
    // 先備好，不論用不用得到
    let mut secret = random_pre_master_secret(crypto)?;
    let mut cipher = crypto.algo().cipher().get_by_name("RSA")?;
    cipher.init(CipherDirection::Decrypt, private_key)?;
    // 失敗只會是密文太長或不小於模數，都看得出來，不是秘密
    let mut block = Secret::new(vec![0; cipher.output_len(ciphertext.len())?]);
    let written = cipher
        .process_bytes(ciphertext, &mut block)
        .and_then(|written| Ok(written + cipher.do_final(&mut block[written..])?));
    let Ok(written) = written else {
        return Ok(secret);
    };
    block.truncate(written);
    // 0, 2, 至少八個非零的亂數, 0, 秘密
    let Some(separator) = block
        .len()
        .checked_sub(PRE_MASTER_SECRET_LEN + 1)
        .filter(|&separator| separator >= 10)
    else {
        return Ok(secret);
    };
    let mut valid = block[0].ct_eq(&0) & block[1].ct_eq(&2) & block[separator].ct_eq(&0);
    for byte in &block[2..separator] {
        valid = valid & !byte.ct_eq(&0);
    }
    let message = &block[separator + 1..];
    // 版本是防止降版用的；舊的用戶端可能填成協商出來的版本，和 Bouncy Castle 相同，不通融
    for (byte, wanted) in message.iter().zip(version.to_be_bytes()) {
        valid = valid & byte.ct_eq(&wanted);
    }
    for (byte, value) in secret.iter_mut().zip(message) {
        byte.conditional_assign(value, valid);
    }
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use tc_algo::params::generate::RsaKeyGenParams;

    use super::*;

    #[test]
    fn a_well_formed_secret_is_recovered_and_anything_else_gives_an_unrelated_one() {
        let crypto = TlsCrypto::default();
        let pair = crypto
            .algo()
            .key_pair_generator()
            .generate_by_name_with("RSA", &RsaKeyGenParams::new(1024))
            .unwrap();
        let spki = crypto.x509().spki().encode(pair.public()).unwrap();
        let version = ProtocolVersion::TLS_1_2;
        let open = |ciphertext: &[u8]| {
            let secret =
                decrypt_pre_master_secret(&crypto, pair.private(), version, ciphertext).unwrap();
            assert_eq!(secret.len(), PRE_MASTER_SECRET_LEN);
            secret
        };
        for _ in 0..8 {
            let (secret, ciphertext) = encrypt_pre_master_secret(&crypto, &spki, version).unwrap();
            assert_eq!(*open(&ciphertext), *secret);
        }

        let raw = |block: &[u8]| {
            let cipher = crypto.algo().cipher();
            cipher.encrypt_by_name("RSA", pair.public(), block).unwrap()
        };
        let mut block = vec![1; 128];
        (block[0], block[1], block[79], block[80], block[81]) = (0, 2, 0, 3, 3);
        let message = block[80..].to_vec();
        assert_eq!(*open(&raw(&block)), message);
        // 前兩個位元組、補上的亂數出現零、分隔的零不見、版本不對
        for (position, value) in [(0, 1), (1, 1), (2, 0), (78, 0), (79, 1), (80, 2), (81, 2)] {
            let mut wrong = block.clone();
            wrong[position] = value;
            let secret = open(&raw(&wrong));
            assert_ne!(*secret, wrong[80..]);
            // 每次都是新的亂數
            assert_ne!(*secret, *open(&raw(&wrong)));
        }
        for ciphertext in [&[][..], &[0; 128], &[0xFF; 128], &[1; 200]] {
            assert_ne!(*open(ciphertext), *open(ciphertext));
        }
    }
}
