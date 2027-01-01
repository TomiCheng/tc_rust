use tc_algo::generate::KeyPair;
use tc_algo::params::key::{DhParameters, DhPublicKey, dh_groups};
use tc_bigint::{ArrayEncoding, PaddedBigUint};

use super::{Secret, TlsCrypto, without_leading_zeros};
use crate::TlsError;
use crate::codec::put_vec16;
use crate::protocol::{AlertDescription, NamedGroup};

// 再大只是讓對方叫我們白費運算
const MAX_PRIME_BITS: u32 = 8192;

// 沒有設定 ffdhe 群組的伺服器用這個；舊的實作未必能處理更大的
pub(crate) const DEFAULT_DH_GROUP: NamedGroup = NamedGroup::FFDHE2048;

fn named_params(group: NamedGroup) -> Option<DhParameters> {
    Some(match group {
        NamedGroup::FFDHE2048 => dh_groups::rfc7919_ffdhe2048(),
        NamedGroup::FFDHE3072 => dh_groups::rfc7919_ffdhe3072(),
        NamedGroup::FFDHE4096 => dh_groups::rfc7919_ffdhe4096(),
        NamedGroup::FFDHE6144 => dh_groups::rfc7919_ffdhe6144(),
        NamedGroup::FFDHE8192 => dh_groups::rfc7919_ffdhe8192(),
        _ => return None,
    })
}

const NAMED: [NamedGroup; 5] = [
    NamedGroup::FFDHE2048,
    NamedGroup::FFDHE3072,
    NamedGroup::FFDHE4096,
    NamedGroup::FFDHE6144,
    NamedGroup::FFDHE8192,
];

// 有限體的 Diffie-Hellman 群組（RFC 7919），在這裡只用於 TLS 1.2 以下
pub(crate) fn is_dh_group(group: NamedGroup) -> bool {
    NAMED.contains(&group)
}

// 伺服器在 ServerKeyExchange 給的群組，可能是它自己編的
pub(crate) struct DhGroup {
    params: DhParameters,
    // 認得的話是哪一個
    pub(crate) name: Option<NamedGroup>,
}

impl DhGroup {
    pub(crate) fn named(group: NamedGroup) -> Result<Self, TlsError> {
        Ok(Self {
            params: named_params(group)
                .ok_or(TlsError::internal("unsupported Diffie-Hellman group"))?,
            name: Some(group),
        })
    }

    // 認不得的群組沒辦法確認它安不安全，只能看大小；認得的有子群的階，對方的公鑰才檢查得出來
    pub(crate) fn from_wire(p: &[u8], g: &[u8], min_bits: u32) -> Result<Self, TlsError> {
        let p = decode(p);
        let g = decode(g);
        let bits = p.bits();
        if bits > MAX_PRIME_BITS {
            return Err(TlsError::illegal("the Diffie-Hellman prime is too large"));
        }
        if bits < min_bits {
            return Err(TlsError::fatal(
                AlertDescription::INSUFFICIENT_SECURITY,
                "the Diffie-Hellman prime is too small",
            ));
        }
        let same = |params: &DhParameters| *params.p() == p && *params.g() == g;
        for group in NAMED {
            if let Some(params) = named_params(group).filter(same) {
                let name = Some(group);
                return Ok(Self { params, name });
            }
        }
        let modp = [
            dh_groups::rfc2409_1024,
            dh_groups::rfc3526_1536,
            dh_groups::rfc3526_2048,
            dh_groups::rfc3526_3072,
            dh_groups::rfc3526_4096,
            dh_groups::rfc3526_6144,
            dh_groups::rfc3526_8192,
        ];
        let known = modp.into_iter().map(|group| group()).find(same);
        let params = known.unwrap_or_else(|| DhParameters::new(p, g));
        params.validate().map_err(|error| {
            TlsError::fatal_with_source(
                AlertDescription::ILLEGAL_PARAMETER,
                "invalid Diffie-Hellman parameters",
                error,
            )
        })?;
        Ok(Self { params, name: None })
    }

    fn encoded_len(&self) -> usize {
        (self.params.p().bits() as usize).div_ceil(8)
    }
}

// 輸入是公開值，前導零沒有意義
fn decode(bytes: &[u8]) -> PaddedBigUint {
    let start = bytes.iter().position(|&byte| byte != 0);
    let Ok(value) = PaddedBigUint::from_be(&bytes[start.unwrap_or(bytes.len())..]);
    value
}

// 左側補零到這麼長
fn encode(value: &PaddedBigUint, len: usize) -> Vec<u8> {
    let bytes: Vec<u8> = value.to_be();
    let mut output = vec![0; len.saturating_sub(bytes.len())];
    output.extend_from_slice(&bytes[bytes.len().saturating_sub(len)..]);
    output
}

// 一次性的金鑰
pub(crate) struct DhKey {
    group: DhGroup,
    pair: KeyPair,
    public: Vec<u8>,
}

impl DhKey {
    pub(crate) fn generate(crypto: &TlsCrypto, group: DhGroup) -> Result<Self, TlsError> {
        let pair = crypto
            .algo()
            .key_pair_generator()
            .generate_by_name_with("DH", &group.params)?;
        let public = pair
            .public()
            .as_any()
            .downcast_ref::<DhPublicKey>()
            .ok_or(TlsError::internal("an unexpected type of DH key"))?;
        let public = encode(public.y(), group.encoded_len());
        Ok(Self {
            group,
            pair,
            public,
        })
    }

    pub(crate) fn group(&self) -> Option<NamedGroup> {
        self.group.name
    }

    // 和質數一樣長
    pub(crate) fn public(&self) -> &[u8] {
        &self.public
    }

    // ServerKeyExchange 的參數（RFC 5246 第 7.4.3 節）
    pub(crate) fn encode_params(&self) -> Result<Vec<u8>, TlsError> {
        let mut output = Vec::new();
        for value in [self.group.params.p(), self.group.params.g()] {
            let len = (value.bits() as usize).div_ceil(8);
            put_vec16(&mut output, &encode(value, len))?;
        }
        put_vec16(&mut output, &self.public)?;
        Ok(output)
    }

    // TLS 1.2 以下規定去掉秘密的前導零（RFC 5246 第 8.1.2 節），所以它的長度看得出來。這就是 Raccoon
    // 攻擊的入口，但它要同一把金鑰用很多次才有用，這裡每次握手都換
    pub(crate) fn agree(self, crypto: &TlsCrypto, peer: &[u8]) -> Result<Secret, TlsError> {
        let unusable = "the peer's Diffie-Hellman public value is not usable";
        let peer = decode(peer);
        if peer.bits() > self.group.params.p().bits() {
            return Err(TlsError::illegal(unusable));
        }
        let peer = DhPublicKey::new(peer, self.group.params.clone());
        let mut agreement = crypto.algo().agreement().get_by_name("DH")?;
        agreement.init(self.pair.private())?;
        let mut secret = Secret::new(vec![0; agreement.agreement_size()]);
        agreement
            .calculate_agreement(&peer, &mut secret)
            .map_err(|error| {
                TlsError::fatal_with_source(AlertDescription::ILLEGAL_PARAMETER, unusable, error)
            })?;
        Ok(without_leading_zeros(&secret))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert<T>(result: Result<T, TlsError>) -> AlertDescription {
        match result {
            Err(TlsError::FatalAlert { description, .. }) => description,
            _ => panic!("the group was accepted"),
        }
    }

    fn wire(params: &DhParameters) -> (Vec<u8>, Vec<u8>) {
        (params.p().to_be(), params.g().to_be())
    }

    #[test]
    fn both_sides_agree_in_a_named_group_and_recognise_it_from_its_parameters() {
        let crypto = TlsCrypto::default();
        let server = DhKey::generate(&crypto, DhGroup::named(DEFAULT_DH_GROUP).unwrap()).unwrap();
        assert_eq!(server.public().len(), 256);
        let (p, g) = wire(&dh_groups::rfc7919_ffdhe2048());
        let group = DhGroup::from_wire(&p, &g, 2048).unwrap();
        assert_eq!(group.name, Some(NamedGroup::FFDHE2048));
        let client = DhKey::generate(&crypto, group).unwrap();
        let (client_public, server_public) = (client.public().to_vec(), server.public().to_vec());
        let secret = client.agree(&crypto, &server_public).unwrap();
        assert_eq!(*secret, *server.agree(&crypto, &client_public).unwrap());
    }

    #[test]
    fn small_even_and_degenerate_groups_are_refused() {
        let (p, g) = wire(&dh_groups::rfc2409_1024());
        assert_eq!(
            alert(DhGroup::from_wire(&p, &g, 2048)),
            AlertDescription::INSUFFICIENT_SECURITY
        );
        assert!(DhGroup::from_wire(&p, &g, 1024).unwrap().name.is_none());
        let mut even = p.clone();
        *even.last_mut().unwrap() &= 0xFE;
        for (p, g) in [(&even, &g[..]), (&p, &[1]), (&p, &[]), (&p, &p)] {
            assert_eq!(
                alert(DhGroup::from_wire(p, g, 1024)),
                AlertDescription::ILLEGAL_PARAMETER
            );
        }
        assert!(DhGroup::from_wire(&[0xFF; 1025], &[2], 1024).is_err());
    }

    #[test]
    fn a_public_value_outside_the_group_is_refused() {
        let crypto = TlsCrypto::default();
        let (p, _) = wire(&dh_groups::rfc7919_ffdhe2048());
        let mut minus_one = p.clone();
        *minus_one.last_mut().unwrap() -= 1;
        for peer in [vec![], vec![0], vec![1], minus_one, p, vec![0xFF; 300]] {
            let key = DhKey::generate(&crypto, DhGroup::named(DEFAULT_DH_GROUP).unwrap()).unwrap();
            assert_eq!(
                alert(key.agree(&crypto, &peer)),
                AlertDescription::ILLEGAL_PARAMETER
            );
        }
    }
}
