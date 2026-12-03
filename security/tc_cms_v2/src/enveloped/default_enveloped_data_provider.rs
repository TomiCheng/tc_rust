use std::io::{Read, Write};
use std::mem;

use rand::rngs::SysRng;
use rand_core::{Rng, UnwrapErr};
use tc_algo_v2::Params;
use tc_algo_v2::params::cipher::{KeyWithIvOwned, ParamsWithIvOwned, Rc2ParamsOwned};
use tc_algo_v2::params::key::KeyOwned;
use tc_asn1_cms_v2::content::{EncryptedContentInfo, EnvelopedData};
use tc_asn1_cms_v2::recipient::{
    KeyAgreeRecipientInfo, OriginatorIdentifierOrKey, PasswordRecipientInfo, RecipientInfo,
};
use tc_asn1_pkcs_v2::{
    Pbkdf2Params, Pkcs1Algorithm, Pkcs5Algorithm, Rc2CbcParameter, RsaesOaepParams,
};
use tc_asn1_v2::{Asn1Object, Asn1OctetString, Asn1Oid, Asn1SequenceOf};
use tc_asn1_x509_v2::alg::AlgorithmIdentifier;
use tc_asn1_x509_v2::cert::SubjectPublicKeyInfo;
use tc_zeroize::Zeroizing;

use crate::algorithms::{
    PWRI_KEK, RSA_ENCRYPTION, RSAES_OAEP, content_key_length, equivalent, oaep_digest,
    rfc3211_wrapper,
};
use crate::default_cms_operator::DefaultCmsOperator;
use crate::der::convert;
use crate::enveloped::enveloped_data_parser;
use crate::enveloped::password_key::derive;
use crate::enveloped::rc2_cbc;
use crate::enveloped::recipient_information::is_key_agree_recipient;
use crate::enveloped::{
    CmsEnvelopedData, CmsEnvelopedDataGenerator, EnvelopedDataProvider, EnvelopedDataWriter,
    KeyAgreeKey, PasswordKey, RecipientInformation,
};
use crate::{CmsError, CmsStreamOutput};

impl EnvelopedDataProvider for DefaultCmsOperator {
    fn generate(
        &self,
        generator: &CmsEnvelopedDataGenerator,
        content: &[u8],
        encryption: &Asn1Oid,
    ) -> Result<CmsEnvelopedData, CmsError> {
        let mut key = Zeroizing::new(random(content_key_length(encryption)?));
        let info = self.encrypt_content(&generator.content_type, encryption, &key, content)?;

        let mut recipients = Vec::new();
        for recipient in &generator.recipients {
            recipients.push(recipient.generate(self.algo.as_ref(), self.x509.as_ref(), &key)?);
        }
        mem::take(&mut *key);
        Ok(CmsEnvelopedData::new(EnvelopedData::new(recipients, info)))
    }

    fn open<'a, 'out>(
        &self,
        generator: &CmsEnvelopedDataGenerator,
        output: &'a mut CmsStreamOutput<'out>,
        encryption: &Asn1Oid,
    ) -> Result<EnvelopedDataWriter<'a, 'out>, CmsError> {
        EnvelopedDataWriter::open(self, generator, output, encryption)
    }

    fn decrypt_stream(
        &self,
        input: &mut dyn Read,
        select: &dyn Fn(&RecipientInformation) -> bool,
        key: &dyn Params,
        output: &mut dyn Write,
    ) -> Result<(), CmsError> {
        enveloped_data_parser::decrypt(self, input, select, key, output)
    }

    fn decrypt(
        &self,
        enveloped: &CmsEnvelopedData,
        recipient: &RecipientInformation,
        key: &dyn Params,
    ) -> Result<Zeroizing<Vec<u8>>, CmsError> {
        let key = self.content_key(recipient, key)?;
        self.decrypt_content(enveloped.enveloped_data().encrypted_content_info(), &key)
    }
}

impl DefaultCmsOperator {
    // 以 CBC 與亂數 IV 加密內容，參數是 IV；EnvelopedData 與 EncryptedData 共用
    pub(crate) fn encrypt_content(
        &self,
        content_type: &Asn1Oid,
        encryption: &Asn1Oid,
        key: &[u8],
        content: &[u8],
    ) -> Result<EncryptedContentInfo, CmsError> {
        if key.len() != content_key_length(encryption)? {
            return Err(CmsError::InvalidKey);
        }
        let block = self.algo.cipher().get_by_oid(encryption)?.block_size();
        let iv = random(block);
        let encrypted = self.algo.cipher().encrypt_by_oid(
            encryption,
            &KeyWithIvOwned::new(key.to_vec(), iv.clone()),
            content,
        )?;
        let algorithm = AlgorithmIdentifier::with_parameters(
            encryption.clone(),
            Asn1Object::OctetString(Asn1OctetString::new(&iv)),
        );
        Ok(EncryptedContentInfo::new(content_type.clone(), algorithm)
            .with_encrypted_content(Asn1OctetString::new(&encrypted)))
    }

    // 解開 EncryptedContentInfo，RC2-CBC 也解得開；EnvelopedData 與 EncryptedData 共用
    pub(crate) fn decrypt_content(
        &self,
        encrypted: &EncryptedContentInfo,
        key: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CmsError> {
        let algorithm = encrypted.content_encryption_algorithm();
        let sealed = encrypted
            .encrypted_content()
            .ok_or(CmsError::MissingContent)?;
        let params = content_params(algorithm, key)?;
        Ok(Zeroizing::new(self.algo.cipher().decrypt_by_oid(
            algorithm.algorithm(),
            params.as_ref(),
            sealed.as_bytes(),
        )?))
    }

    // 依收件人的種類取回內容加密金鑰，EnvelopedData 與 AuthEnvelopedData 共用
    pub(crate) fn content_key(
        &self,
        recipient: &RecipientInformation,
        key: &dyn Params,
    ) -> Result<Zeroizing<Vec<u8>>, CmsError> {
        Ok(match recipient.recipient_info() {
            RecipientInfo::KeyTrans(info) => {
                let name = key_trans_cipher(info.key_encryption_algorithm())?;
                Zeroizing::new(self.algo.cipher().decrypt_by_name(
                    &name,
                    key,
                    info.encrypted_key().as_bytes(),
                )?)
            }
            RecipientInfo::Kek(info) => {
                let kek = key
                    .as_any()
                    .downcast_ref::<KeyOwned>()
                    .ok_or(CmsError::WrongRecipientKey)?;
                Zeroizing::new(self.algo.wrap().unwrap_by_oid(
                    info.key_encryption_algorithm().algorithm(),
                    kek,
                    info.encrypted_key().as_bytes(),
                )?)
            }
            RecipientInfo::Password(info) => {
                let password = key
                    .as_any()
                    .downcast_ref::<PasswordKey>()
                    .ok_or(CmsError::WrongRecipientKey)?;
                self.unwrap_with_password(info, password)?
            }
            RecipientInfo::KeyAgree(info) => {
                let key = key
                    .as_any()
                    .downcast_ref::<KeyAgreeKey>()
                    .ok_or(CmsError::WrongRecipientKey)?;
                self.unwrap_with_agreement(info, key)?
            }
            _ => return Err(CmsError::UnknownAlgorithm),
        })
    }

    // 同 BC 的 KeyAgreeRecipientInformation：寄件人的臨時公鑰以收件人憑證的演算法（曲線）讀出，
    // 與收件人私鑰協商，經 KDF 推出 KEK，解開屬於這張憑證的 RecipientEncryptedKey。帶 UKM 的
    // 訊息目前解不開：tc_algo_v2 的 UkmParams 要具體的金鑰型別
    fn unwrap_with_agreement(
        &self,
        info: &KeyAgreeRecipientInfo,
        key: &KeyAgreeKey,
    ) -> Result<Zeroizing<Vec<u8>>, CmsError> {
        if info.ukm().is_some() {
            return Err(CmsError::UnknownAlgorithm);
        }
        let OriginatorIdentifierOrKey::OriginatorKey(originator) = info.originator() else {
            return Err(CmsError::UnknownAlgorithm);
        };
        let encrypted = info
            .recipient_encrypted_keys()
            .iter()
            .find(|encrypted| is_key_agree_recipient(encrypted.rid(), key.certificate()))
            .ok_or(CmsError::WrongRecipientKey)?;

        let algorithm = info.key_encryption_algorithm();
        let wrap: AlgorithmIdentifier =
            convert(algorithm.parameters().ok_or(CmsError::UnknownAlgorithm)?)?;
        let spki = SubjectPublicKeyInfo::new(
            key.certificate()
                .subject_public_key_info()
                .algorithm()
                .clone(),
            originator.public_key().clone(),
        );
        let originator = self.x509.spki().decode(&spki)?;

        let mut agreement = self
            .algo
            .agreement()
            .get_with_kdf_by_oid(algorithm.algorithm(), &wrap)?;
        agreement.init(key.private_key())?;
        let mut kek = Zeroizing::new(vec![0; agreement.agreement_size()]);
        agreement.calculate_agreement(originator.as_ref(), &mut kek)?;
        Ok(Zeroizing::new(self.algo.wrap().unwrap_by_oid(
            wrap.algorithm(),
            &KeyOwned::new(kek.to_vec()),
            encrypted.encrypted_key().as_bytes(),
        )?))
    }

    // 同 BC 的 PasswordRecipientInformation：PBKDF2 推出 KEK，長度是 PWRI-KEK 參數裡 cipher 的
    // 金鑰長度，再以 RFC 3211 解開
    fn unwrap_with_password(
        &self,
        info: &PasswordRecipientInfo,
        password: &PasswordKey,
    ) -> Result<Zeroizing<Vec<u8>>, CmsError> {
        let derivation = info
            .key_derivation_algorithm()
            .ok_or(CmsError::UnknownAlgorithm)?;
        if Pkcs5Algorithm::PBKDF2 != *derivation.algorithm() {
            return Err(CmsError::UnknownAlgorithm);
        }
        let pbkdf2: Pbkdf2Params =
            convert(derivation.parameters().ok_or(CmsError::UnknownAlgorithm)?)?;

        let algorithm = info.key_encryption_algorithm();
        if algorithm.algorithm().to_string() != PWRI_KEK {
            return Err(CmsError::UnknownAlgorithm);
        }
        let params: Asn1SequenceOf<Asn1Object> =
            convert(algorithm.parameters().ok_or(CmsError::UnknownAlgorithm)?)?;
        let [Asn1Object::Oid(cipher), Asn1Object::OctetString(iv)] = params.elements() else {
            return Err(CmsError::UnknownAlgorithm);
        };
        let wrapper = rfc3211_wrapper(cipher)?;
        let kek = derive(
            self.algo.as_ref(),
            &pbkdf2,
            password.bytes(),
            content_key_length(cipher)?,
        )?;
        Ok(Zeroizing::new(self.algo.wrap().unwrap_by_name(
            wrapper,
            &KeyWithIvOwned::new(kek.to_vec(), iv.as_bytes().to_vec()),
            info.encrypted_key().as_bytes(),
        )?))
    }
}

// 金鑰加密演算法對到 tc_algo_v2 的 RSA 列：rsaEncryption 是 PKCS#1 v1.5，id-RSAES-OAEP 依參數，
// MGF1 要與 hash 同一個摘要、label 要是空的
fn key_trans_cipher(algorithm: &AlgorithmIdentifier) -> Result<String, CmsError> {
    let dotted = algorithm.algorithm().to_string();
    if dotted == RSA_ENCRYPTION {
        return Ok("RSA//PKCS1PADDING".to_string());
    }
    if dotted != RSAES_OAEP {
        return Err(CmsError::UnknownAlgorithm);
    }
    let params: RsaesOaepParams = match algorithm.parameters() {
        Some(params) => convert(params)?,
        None => RsaesOaepParams::default_params(),
    };
    let hash = params.hash_algorithm();
    let mgf = params.mask_gen_algorithm();
    let mgf_hash: Option<AlgorithmIdentifier> =
        mgf.parameters().and_then(|params| convert(params).ok());
    if *mgf.algorithm() != Pkcs1Algorithm::MGF1
        || !mgf_hash.is_some_and(|mgf_hash| equivalent(&mgf_hash, hash))
        || *params.p_source_algorithm() != RsaesOaepParams::p_specified_empty()
    {
        return Err(CmsError::UnknownAlgorithm);
    }
    Ok(format!(
        "RSA//OAEPWITH{}ANDMGF1PADDING",
        oaep_digest(hash.algorithm())?
    ))
}

pub(crate) fn random(length: usize) -> Vec<u8> {
    let mut bytes = vec![0; length];
    UnwrapErr(SysRng).fill_bytes(&mut bytes);
    bytes
}

// 內容加密演算法的參數加上金鑰，給 cipher 的 init。RC2-CBC 只用於解密舊訊息：金鑰長度就是取回的
// 內容金鑰，有效位元數取自 RC2-CBC-Parameter 的 version；其他的參數是 IV，金鑰長度要合演算法
pub(crate) fn content_params(
    algorithm: &AlgorithmIdentifier,
    key: &[u8],
) -> Result<Box<dyn Params>, CmsError> {
    if rc2_cbc::RC2_CBC == *algorithm.algorithm() {
        let params: Rc2CbcParameter =
            convert(algorithm.parameters().ok_or(CmsError::UnknownAlgorithm)?)?;
        let bits =
            rc2_cbc::effective_key_bits(params.version()).ok_or(CmsError::UnknownAlgorithm)?;
        return Ok(Box::new(ParamsWithIvOwned::new(
            Rc2ParamsOwned::with_effective_key_bits(key.to_vec(), bits),
            params.iv().as_bytes().to_vec(),
        )));
    }
    if key.len() != content_key_length(algorithm.algorithm())? {
        return Err(CmsError::InvalidKey);
    }
    let Some(Asn1Object::OctetString(iv)) = algorithm.parameters() else {
        return Err(CmsError::UnknownAlgorithm);
    };
    Ok(Box::new(KeyWithIvOwned::new(
        key.to_vec(),
        iv.as_bytes().to_vec(),
    )))
}
