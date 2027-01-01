#[cfg(feature = "legacy")]
use tc_asn1_x509::cert::SubjectPublicKeyInfo;

use super::certificates::verify_signed;
use super::client::ClientState;
use super::messages::SignedData;
#[cfg(feature = "legacy")]
use crate::codec::put_vec16;
use crate::codec::{Reader, put_vec8};
use crate::crypto::{
    CipherSuiteInfo, EphemeralKey, KeyExchange, Secret, TlsCrypto, is_tls12_group,
};
#[cfg(feature = "legacy")]
use crate::crypto::{
    DhGroup, DhKey, KeyKind, SrpKey, decrypt_pre_master_secret, encrypt_pre_master_secret,
    group_prime, srp_client, static_agree,
};
use crate::identity::Identity;
#[cfg(feature = "legacy")]
use crate::protocol::AlertDescription;
use crate::protocol::NamedGroup;
use crate::{ProtocolVersion, TlsError, TlsSettings};
#[cfg(feature = "legacy")]
use crate::{SrpGroup, SrpVerifier, TlsCredentials};

const NAMED_CURVE: u8 = 3;

// TLS 1.2 以下的金鑰交換：ServerKeyExchange 與 ClientKeyExchange 裡隨 cipher suite 而變的部分。
// PSK 與簽章之外的都在這裡，對應 Bouncy Castle 的各個 TlsKeyExchange

// 伺服器打算用的
pub(super) enum KeyExchangePlan {
    Ecdhe(NamedGroup),
    #[cfg(feature = "legacy")]
    Dhe(NamedGroup),
    #[cfg(feature = "legacy")]
    Srp(SrpVerifier),
    // 用憑證裡的金鑰，或只有預先共享金鑰
    #[cfg(feature = "legacy")]
    Static,
}

// 伺服器這一側的金鑰
pub(super) enum ServerKey {
    Ecdhe(EphemeralKey),
    #[cfg(feature = "legacy")]
    Dhe(DhKey),
    #[cfg(feature = "legacy")]
    Srp(SrpKey),
    #[cfg(feature = "legacy")]
    Static,
}

impl ServerKey {
    pub(super) fn generate(crypto: &TlsCrypto, plan: KeyExchangePlan) -> Result<Self, TlsError> {
        Ok(match plan {
            KeyExchangePlan::Ecdhe(group) => Self::Ecdhe(EphemeralKey::generate(crypto, group)?),
            #[cfg(feature = "legacy")]
            KeyExchangePlan::Dhe(group) => {
                Self::Dhe(DhKey::generate(crypto, DhGroup::named(group)?)?)
            }
            #[cfg(feature = "legacy")]
            KeyExchangePlan::Srp(verifier) => Self::Srp(SrpKey::generate(crypto, verifier)?),
            #[cfg(feature = "legacy")]
            KeyExchangePlan::Static => Self::Static,
        })
    }

    pub(super) fn group(&self) -> Option<NamedGroup> {
        match self {
            Self::Ecdhe(key) => Some(key.group()),
            #[cfg(feature = "legacy")]
            Self::Dhe(key) => key.group(),
            #[cfg(feature = "legacy")]
            _ => None,
        }
    }

    // ServerKeyExchange 的參數；None 是沒有參數
    pub(super) fn encode_params(&self) -> Result<Option<Vec<u8>>, TlsError> {
        let mut params = Vec::new();
        match self {
            Self::Ecdhe(key) => {
                params.push(NAMED_CURVE);
                params.extend(key.group().to_be_bytes());
                put_vec8(&mut params, key.public())?;
            }
            #[cfg(feature = "legacy")]
            Self::Dhe(key) => params = key.encode_params()?,
            // RFC 5054 第 2.8.1 節
            #[cfg(feature = "legacy")]
            Self::Srp(key) => {
                let (prime, generator) = group_prime(key.verifier().group());
                put_vec16(&mut params, &prime)?;
                put_vec16(&mut params, &[generator])?;
                put_vec8(&mut params, key.verifier().salt())?;
                put_vec16(&mut params, key.public())?;
            }
            #[cfg(feature = "legacy")]
            Self::Static => return Ok(None),
        }
        Ok(Some(params))
    }

    // 讀 ClientKeyExchange 得到 pre-master secret；只有預先共享金鑰時是 None
    pub(super) fn agree(
        self,
        crypto: &TlsCrypto,
        reader: &mut Reader<'_>,
        #[cfg(feature = "legacy")] static_key: StaticKey<'_>,
    ) -> Result<Option<Secret>, TlsError> {
        Ok(Some(match self {
            Self::Ecdhe(key) => key.agree(crypto, reader.vec8()?)?,
            #[cfg(feature = "legacy")]
            Self::Dhe(key) => key.agree(crypto, reader.vec16()?)?,
            #[cfg(feature = "legacy")]
            Self::Srp(key) => key.agree(crypto, reader.vec16()?)?,
            #[cfg(feature = "legacy")]
            Self::Static => return static_key.agree(crypto, reader),
        }))
    }
}

// 沒有一次性金鑰的金鑰交換用的是憑證的私鑰
#[cfg(feature = "legacy")]
pub(super) struct StaticKey<'a> {
    pub(super) suite: &'static CipherSuiteInfo,
    pub(super) credentials: Option<&'a TlsCredentials>,
    // ClientHello 裡的
    pub(super) client_version: ProtocolVersion,
}

#[cfg(feature = "legacy")]
impl StaticKey<'_> {
    fn agree(
        self,
        crypto: &TlsCrypto,
        reader: &mut Reader<'_>,
    ) -> Result<Option<Secret>, TlsError> {
        if self.suite.key_exchange == KeyExchange::Psk {
            return Ok(None);
        }
        let credentials = self
            .credentials
            .ok_or(TlsError::internal("a static key exchange without a key"))?;
        let key = credentials.private_key();
        let secret = match self.suite.key_exchange {
            KeyExchange::Rsa => {
                decrypt_pre_master_secret(crypto, key, self.client_version, reader.vec16()?)?
            }
            _ => {
                let (group, _) = credentials
                    .identity()
                    .public_key()
                    .and_then(static_group)
                    .ok_or(TlsError::internal("the certificate's key is not for ECDH"))?;
                static_agree(crypto, key, group, reader.vec8()?)?
            }
        };
        Ok(Some(secret))
    }
}

// 憑證裡的公鑰所在的曲線與它的點
#[cfg(feature = "legacy")]
fn static_group(public_key: &SubjectPublicKeyInfo) -> Option<(NamedGroup, &[u8])> {
    let Some(KeyKind::Ec(Some(curve))) = KeyKind::of(public_key) else {
        return None;
    };
    Some((
        curve.group(false)?,
        public_key.subject_public_key().as_bytes(),
    ))
}

// 用戶端收到的 ServerKeyExchange
pub(super) enum ServerParams {
    Ecdhe {
        group: NamedGroup,
        public: Vec<u8>,
    },
    #[cfg(feature = "legacy")]
    Dhe {
        p: Vec<u8>,
        g: Vec<u8>,
        public: Vec<u8>,
    },
    #[cfg(feature = "legacy")]
    Srp {
        n: Vec<u8>,
        g: Vec<u8>,
        salt: Vec<u8>,
        public: Vec<u8>,
    },
    // 沒有這則訊息，或只有預先共享金鑰的提示
    #[cfg(feature = "legacy")]
    None,
}

// 要不要有 ServerKeyExchange；兩者皆非就是可有可無（RFC 4279 第 2 與 4 節）
pub(super) fn has_server_params(suite: &CipherSuiteInfo) -> bool {
    #[cfg(feature = "legacy")]
    if matches!(
        suite.key_exchange,
        KeyExchange::Rsa | KeyExchange::Ecdh | KeyExchange::Psk
    ) {
        return false;
    }
    !suite.is_tls13()
}

impl ServerParams {
    // 伺服器沒有送 ServerKeyExchange
    pub(super) fn absent() -> Result<Self, TlsError> {
        #[cfg(feature = "legacy")]
        return Ok(Self::None);
        #[cfg(not(feature = "legacy"))]
        Err(TlsError::internal("every key exchange has parameters"))
    }

    // PSK 的 suite 開頭多了提示（RFC 4279 第 2 節）；用戶端自己知道要用哪一把，所以忽略
    pub(super) fn read(
        body: &[u8],
        settings: &TlsSettings,
        suite: &CipherSuiteInfo,
        version: ProtocolVersion,
        randoms: &[u8],
        identity: &Identity,
    ) -> Result<Self, TlsError> {
        let mut reader = Reader::new(body);
        if suite.uses_psk() {
            reader.vec16()?;
        }
        let start = reader.rest();
        let params = Self::read_params(&mut reader, suite)?;
        if suite.is_signed() {
            let content = [randoms, &start[..start.len() - reader.rest().len()]].concat();
            let signed = SignedData::read(&mut reader, version)?;
            let public_key = identity
                .public_key()
                .ok_or(TlsError::internal("no key to verify the signature with"))?;
            verify_signed(settings, public_key, &signed, version, &content)?;
        }
        reader.finish()?;
        Ok(params)
    }

    fn read_params(reader: &mut Reader<'_>, suite: &CipherSuiteInfo) -> Result<Self, TlsError> {
        Ok(match suite.key_exchange {
            KeyExchange::Tls13 => return Err(TlsError::internal("not a TLS 1.2 cipher suite")),
            KeyExchange::Ecdhe => {
                if reader.u8()? != NAMED_CURVE {
                    return Err(TlsError::illegal("explicit curves are not supported"));
                }
                Self::Ecdhe {
                    group: NamedGroup::from_be_bytes(reader.array()?),
                    public: reader.vec8()?.to_vec(),
                }
            }
            #[cfg(feature = "legacy")]
            KeyExchange::Dhe => Self::Dhe {
                p: reader.vec16()?.to_vec(),
                g: reader.vec16()?.to_vec(),
                public: reader.vec16()?.to_vec(),
            },
            #[cfg(feature = "legacy")]
            KeyExchange::Srp => Self::Srp {
                n: reader.vec16()?.to_vec(),
                g: reader.vec16()?.to_vec(),
                salt: reader.vec8()?.to_vec(),
                public: reader.vec16()?.to_vec(),
            },
            #[cfg(feature = "legacy")]
            KeyExchange::Rsa | KeyExchange::Ecdh | KeyExchange::Psk => Self::None,
        })
    }

    // 寫 ClientKeyExchange 並得到 pre-master secret；只有預先共享金鑰時是 None
    pub(super) fn respond(
        self,
        state: &ClientState<'_>,
        #[cfg(feature = "legacy")] suite: &CipherSuiteInfo,
        #[cfg(feature = "legacy")] identity: &Identity,
        body: &mut Vec<u8>,
    ) -> Result<(Option<NamedGroup>, Option<Secret>), TlsError> {
        let settings = state.params.settings();
        #[cfg(feature = "legacy")]
        let crypto = settings.crypto();
        Ok(match self {
            Self::Ecdhe { group, public } => {
                let secret = agree_on_curve(settings, group, &public, body)?;
                (Some(group), Some(secret))
            }
            #[cfg(feature = "legacy")]
            Self::Dhe { p, g, public } => {
                let group = DhGroup::from_wire(&p, &g, settings.min_dh_prime_bits())?;
                let name = group.name;
                let key = DhKey::generate(crypto, group)?;
                put_vec16(body, key.public())?;
                (name, Some(key.agree(crypto, &public)?))
            }
            #[cfg(feature = "legacy")]
            Self::Srp { n, g, salt, public } => {
                let group = SrpGroup::from_wire(&n, &g)
                    .filter(|group| group.bits() >= settings.min_dh_prime_bits())
                    .ok_or(TlsError::fatal(
                        AlertDescription::INSUFFICIENT_SECURITY,
                        "the server chose an unsuitable SRP group",
                    ))?;
                let credentials = state
                    .params
                    .srp_credentials()
                    .ok_or(TlsError::internal("no SRP credentials"))?;
                let (own, secret) = srp_client(crypto, group, credentials, &salt, &public)?;
                put_vec16(body, &own)?;
                (None, Some(secret))
            }
            #[cfg(feature = "legacy")]
            Self::None if suite.key_exchange == KeyExchange::Psk => (None, None),
            #[cfg(feature = "legacy")]
            Self::None => {
                let public_key = identity
                    .public_key()
                    .ok_or(TlsError::internal("a static key exchange without a key"))?;
                if suite.key_exchange == KeyExchange::Rsa {
                    let version = state.hello.legacy_version;
                    let (secret, sealed) = encrypt_pre_master_secret(crypto, public_key, version)?;
                    put_vec16(body, &sealed)?;
                    return Ok((None, Some(secret)));
                }
                let (group, point) = static_group(public_key)
                    .ok_or(TlsError::illegal("the server's key is not for ECDH"))?;
                let secret = agree_on_curve(settings, group, point, body)?;
                (Some(group), Some(secret))
            }
        })
    }
}

fn agree_on_curve(
    settings: &TlsSettings,
    group: NamedGroup,
    public: &[u8],
    body: &mut Vec<u8>,
) -> Result<Secret, TlsError> {
    if !is_tls12_group(group) || !settings.groups().contains(&group) {
        return Err(TlsError::illegal(
            "the server chose a group that was not offered",
        ));
    }
    let key = EphemeralKey::generate(settings.crypto(), group)?;
    put_vec8(body, key.public())?;
    key.agree(settings.crypto(), public)
}
