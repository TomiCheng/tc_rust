use tc_algo::generate::KeyPair;
use tc_algo::params::generate::{EcKeyGenParams, MlKemParameters};
use tc_algo::params::key::{MlKemPublicKey, X448PublicKey, X25519PublicKey};
use tc_algo::{AlgoError, Params};
use tc_asn1::{Asn1BitString, Asn1Object, Asn1Oid};
use tc_asn1_x509::alg::AlgorithmIdentifier;
use tc_asn1_x509::cert::SubjectPublicKeyInfo;

use super::{Secret, TlsCrypto};
use crate::TlsError;
use crate::protocol::{AlertDescription, NamedGroup};

const ID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";

// 憑證與金鑰交換都用得到的曲線
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Curve {
    name: &'static str,
    // X.509 的 OID
    oid: &'static str,
    // 未壓縮點的長度
    point_len: usize,
    // 各版本的代碼；沒有就不能用在那個版本
    tls12: Option<NamedGroup>,
    tls13: Option<NamedGroup>,
}

impl Curve {
    pub(crate) fn by_oid(oid: &str) -> Option<&'static Self> {
        CURVES.iter().find(|curve| curve.oid == oid)
    }

    pub(crate) fn group(&self, tls13: bool) -> Option<NamedGroup> {
        if tls13 { self.tls13 } else { self.tls12 }
    }
}

type G = NamedGroup;

const fn curve(
    name: &'static str,
    oid: &'static str,
    point_len: usize,
    tls12: Option<NamedGroup>,
    tls13: Option<NamedGroup>,
) -> Curve {
    Curve {
        name,
        oid,
        point_len,
        tls12,
        tls13,
    }
}

const fn nist(name: &'static str, oid: &'static str, point_len: usize, group: NamedGroup) -> Curve {
    curve(name, oid, point_len, Some(group), Some(group))
}

// Brainpool 在 TLS 1.3 換了一組代碼，舊伺服器才不會誤以為舊的代碼也能用（RFC 8734）
static CURVES: &[Curve] = &[
    nist("secp256r1", "1.2.840.10045.3.1.7", 65, G::SECP256R1),
    nist("secp384r1", "1.3.132.0.34", 97, G::SECP384R1),
    nist("secp521r1", "1.3.132.0.35", 133, G::SECP521R1),
    curve(
        "brainpoolP256r1",
        "1.3.36.3.3.2.8.1.1.7",
        65,
        Some(G::BRAINPOOLP256R1),
        Some(G::BRAINPOOLP256R1_TLS13),
    ),
    curve(
        "brainpoolP384r1",
        "1.3.36.3.3.2.8.1.1.11",
        97,
        Some(G::BRAINPOOLP384R1),
        Some(G::BRAINPOOLP384R1_TLS13),
    ),
    curve(
        "brainpoolP512r1",
        "1.3.36.3.3.2.8.1.1.13",
        129,
        Some(G::BRAINPOOLP512R1),
        Some(G::BRAINPOOLP512R1_TLS13),
    ),
    curve(
        "sm2p256v1",
        "1.2.156.10197.1.301",
        65,
        None,
        Some(G::CURVE_SM2),
    ),
];

// 一個 ML-KEM 參數組在線上的長度
struct Kem {
    name: &'static str,
    params: MlKemParameters,
    public_len: usize,
    ciphertext_len: usize,
}

const MLKEM512: Kem = Kem {
    name: "ML-KEM-512",
    params: MlKemParameters::ML_KEM_512,
    public_len: 800,
    ciphertext_len: 768,
};
const MLKEM768: Kem = Kem {
    name: "ML-KEM-768",
    params: MlKemParameters::ML_KEM_768,
    public_len: 1184,
    ciphertext_len: 1088,
};
const MLKEM1024: Kem = Kem {
    name: "ML-KEM-1024",
    params: MlKemParameters::ML_KEM_1024,
    public_len: 1568,
    ciphertext_len: 1568,
};

// 群組由哪些部分組成。混合的群組把各部分的公鑰與秘密依序串接，沒有長度前綴；只有 X25519MLKEM768
// 是 ML-KEM 在前（draft-ietf-tls-ecdhe-mlkem）
enum Parts {
    Classical(NamedGroup),
    Kem(&'static Kem),
    ClassicalThenKem(NamedGroup, &'static Kem),
    KemThenClassical(&'static Kem, NamedGroup),
}

fn parts(group: NamedGroup) -> Option<Parts> {
    Some(match group {
        NamedGroup::MLKEM512 => Parts::Kem(&MLKEM512),
        NamedGroup::MLKEM768 => Parts::Kem(&MLKEM768),
        NamedGroup::MLKEM1024 => Parts::Kem(&MLKEM1024),
        NamedGroup::SECP256R1_MLKEM768 => Parts::ClassicalThenKem(NamedGroup::SECP256R1, &MLKEM768),
        NamedGroup::X25519_MLKEM768 => Parts::KemThenClassical(&MLKEM768, NamedGroup::X25519),
        NamedGroup::SECP384R1_MLKEM1024 => {
            Parts::ClassicalThenKem(NamedGroup::SECP384R1, &MLKEM1024)
        }
        NamedGroup::X25519 | NamedGroup::X448 => Parts::Classical(group),
        _ => {
            find_curve(group)?;
            Parts::Classical(group)
        }
    })
}

pub(crate) fn is_supported_group(group: NamedGroup) -> bool {
    parts(group).is_some()
}

pub(crate) fn is_classical_group(group: NamedGroup) -> bool {
    matches!(parts(group), Some(Parts::Classical(_)))
}

// ML-KEM 的群組只有 TLS 1.3 定義；TLS 1.2 的 ServerKeyExchange 裝不下它的公鑰
pub(crate) fn is_tls12_group(group: NamedGroup) -> bool {
    match find_curve(group) {
        Some(curve) => curve.tls12 == Some(group),
        None => is_classical_group(group),
    }
}

pub(crate) fn is_tls13_group(group: NamedGroup) -> bool {
    match find_curve(group) {
        Some(curve) => curve.tls13 == Some(group),
        None => is_supported_group(group),
    }
}

fn find_curve(group: NamedGroup) -> Option<&'static Curve> {
    let group = Some(group);
    CURVES
        .iter()
        .find(|curve| curve.tls12 == group || curve.tls13 == group)
}

const UNSUPPORTED: TlsError = TlsError::internal("unsupported key exchange group");

// 先送出公鑰的一方持有的一次性金鑰；私鑰在 drop 時由金鑰型別自行清除
pub(crate) struct EphemeralKey {
    group: NamedGroup,
    pairs: Pairs,
    public: Vec<u8>,
}

enum Pairs {
    Classical(ClassicalKey),
    Kem(KemKey),
    ClassicalThenKem(ClassicalKey, KemKey),
    KemThenClassical(KemKey, ClassicalKey),
}

impl EphemeralKey {
    pub(crate) fn generate(crypto: &TlsCrypto, group: NamedGroup) -> Result<Self, TlsError> {
        let (pairs, public) = match parts(group).ok_or(UNSUPPORTED)? {
            Parts::Classical(group) => {
                let (key, public) = ClassicalKey::generate(crypto, group)?;
                (Pairs::Classical(key), public)
            }
            Parts::Kem(kem) => {
                let (key, public) = KemKey::generate(crypto, kem)?;
                (Pairs::Kem(key), public)
            }
            Parts::ClassicalThenKem(group, kem) => {
                let (first, mut public) = ClassicalKey::generate(crypto, group)?;
                let (second, rest) = KemKey::generate(crypto, kem)?;
                public.extend(rest);
                (Pairs::ClassicalThenKem(first, second), public)
            }
            Parts::KemThenClassical(kem, group) => {
                let (first, mut public) = KemKey::generate(crypto, kem)?;
                let (second, rest) = ClassicalKey::generate(crypto, group)?;
                public.extend(rest);
                (Pairs::KemThenClassical(first, second), public)
            }
        };
        Ok(Self {
            group,
            pairs,
            public,
        })
    }

    pub(crate) fn group(&self) -> NamedGroup {
        self.group
    }

    // 公鑰的線上編碼：有曲線名稱的是未壓縮點，X25519 與 X448 是 u 座標，ML-KEM 是封裝金鑰
    pub(crate) fn public(&self) -> &[u8] {
        &self.public
    }

    // 以對方的回應得到共享秘密。取走自己，一把金鑰只能用一次
    pub(crate) fn agree(self, crypto: &TlsCrypto, peer: &[u8]) -> Result<Secret, TlsError> {
        match self.pairs {
            Pairs::Classical(key) => key.agree(crypto, peer),
            Pairs::Kem(key) => key.decapsulate(crypto, peer),
            Pairs::ClassicalThenKem(first, second) => {
                let split = peer.len().checked_sub(second.kem.ciphertext_len);
                let (left, right) = peer.split_at(split.ok_or(MALFORMED)?);
                let left = first.agree(crypto, left)?;
                Ok(concat(&left, &second.decapsulate(crypto, right)?))
            }
            Pairs::KemThenClassical(first, second) => {
                let (left, right) = peer
                    .split_at_checked(first.kem.ciphertext_len)
                    .ok_or(MALFORMED)?;
                let left = first.decapsulate(crypto, left)?;
                Ok(concat(&left, &second.agree(crypto, right)?))
            }
        }
    }
}

// 伺服器以憑證的私鑰和用戶端的一次性公鑰做 ECDH；私鑰外洩之後，過去的連線都解得開
#[cfg(feature = "legacy")]
pub(crate) fn static_agree(
    crypto: &TlsCrypto,
    private_key: &dyn Params,
    group: NamedGroup,
    peer: &[u8],
) -> Result<Secret, TlsError> {
    ecdh(crypto, "ECDH", private_key, group, peer)
}

fn ecdh(
    crypto: &TlsCrypto,
    name: &str,
    private_key: &dyn Params,
    group: NamedGroup,
    peer: &[u8],
) -> Result<Secret, TlsError> {
    let peer = decode_public(crypto, group, peer)?;
    let mut agreement = crypto.algo().agreement().get_by_name(name)?;
    agreement.init(private_key)?;
    let mut secret = Secret::new(vec![0; agreement.agreement_size()]);
    // X25519 與 X448 的低階點會得到全零的秘密，由演算法拒絕（RFC 8446 第 7.4.2 節）
    agreement
        .calculate_agreement(peer.as_ref(), &mut secret)
        .map_err(unusable)?;
    Ok(secret)
}

// 收到對方公鑰的一方：得到要送回的回應與共享秘密。傳統的群組產生自己的公鑰，ML-KEM 則封裝秘密
pub(crate) fn respond(
    crypto: &TlsCrypto,
    group: NamedGroup,
    peer: &[u8],
) -> Result<(Vec<u8>, Secret), TlsError> {
    let classical = |group, peer: &[u8]| {
        let (key, public) = ClassicalKey::generate(crypto, group)?;
        Ok::<_, TlsError>((public, key.agree(crypto, peer)?))
    };
    let (left, right) = match parts(group).ok_or(UNSUPPORTED)? {
        Parts::Classical(group) => return classical(group, peer),
        Parts::Kem(kem) => return encapsulate(crypto, kem, peer),
        Parts::ClassicalThenKem(group, kem) => {
            let split = peer.len().checked_sub(kem.public_len);
            let (left, right) = peer.split_at(split.ok_or(MALFORMED)?);
            (classical(group, left)?, encapsulate(crypto, kem, right)?)
        }
        Parts::KemThenClassical(kem, group) => {
            let (left, right) = peer.split_at_checked(kem.public_len).ok_or(MALFORMED)?;
            (encapsulate(crypto, kem, left)?, classical(group, right)?)
        }
    };
    Ok(([left.0, right.0].concat(), concat(&left.1, &right.1)))
}

// 各部分的秘密都是定長，所以串接不會有歧義
fn concat(first: &[u8], second: &[u8]) -> Secret {
    let mut secret = Secret::new(Vec::with_capacity(first.len() + second.len()));
    secret.extend_from_slice(first);
    secret.extend_from_slice(second);
    secret
}

const MALFORMED: TlsError = TlsError::illegal("malformed key share");

fn unusable(error: AlgoError) -> TlsError {
    TlsError::fatal_with_source(
        AlertDescription::ILLEGAL_PARAMETER,
        "the peer's key share is not usable",
        error,
    )
}

struct KemKey {
    kem: &'static Kem,
    pair: KeyPair,
}

impl KemKey {
    fn generate(crypto: &TlsCrypto, kem: &'static Kem) -> Result<(Self, Vec<u8>), TlsError> {
        let pair = crypto
            .algo()
            .key_pair_generator()
            .generate_by_name_with("ML-KEM", &kem.params)?;
        let public = pair
            .public()
            .as_any()
            .downcast_ref::<MlKemPublicKey>()
            .ok_or(TlsError::internal("an unexpected type of ML-KEM key"))?
            .encoding()
            .to_vec();
        Ok((Self { kem, pair }, public))
    }

    // 長度正確但被改過的密文不會報錯，而是得到無關的秘密，之後敗在 Finished（FIPS 203 第 6.3 節）
    fn decapsulate(self, crypto: &TlsCrypto, ciphertext: &[u8]) -> Result<Secret, TlsError> {
        if ciphertext.len() != self.kem.ciphertext_len {
            return Err(MALFORMED);
        }
        let mut decapsulator = crypto
            .algo()
            .kem()
            .get_decapsulator_by_name(self.kem.name)?;
        decapsulator.init(self.pair.private())?;
        let mut secret = Secret::new(vec![0; decapsulator.secret_length()]);
        decapsulator.decapsulate(ciphertext, &mut secret)?;
        Ok(secret)
    }
}

// 封裝金鑰的係數超出範圍時由 init 拒絕（FIPS 203 第 7.2 節）
fn encapsulate(
    crypto: &TlsCrypto,
    kem: &Kem,
    public: &[u8],
) -> Result<(Vec<u8>, Secret), TlsError> {
    if public.len() != kem.public_len {
        return Err(MALFORMED);
    }
    let public = MlKemPublicKey::from_encoding(kem.params, public.to_vec());
    let mut encapsulator = crypto.algo().kem().get_encapsulator_by_name(kem.name)?;
    encapsulator.init(&public).map_err(unusable)?;
    let mut ciphertext = vec![0; encapsulator.encapsulation_length()];
    let mut secret = Secret::new(vec![0; encapsulator.secret_length()]);
    encapsulator.encapsulate(&mut ciphertext, &mut secret)?;
    Ok((ciphertext, secret))
}

struct ClassicalKey {
    group: NamedGroup,
    pair: KeyPair,
}

impl ClassicalKey {
    fn generate(crypto: &TlsCrypto, group: NamedGroup) -> Result<(Self, Vec<u8>), TlsError> {
        let generators = crypto.algo().key_pair_generator();
        let pair = match group {
            NamedGroup::X25519 => generators.generate_by_name("X25519")?,
            NamedGroup::X448 => generators.generate_by_name("X448")?,
            _ => {
                let name = find_curve(group).ok_or(UNSUPPORTED)?.name;
                generators.generate_by_name_with("EC", &EcKeyGenParams::new(name))?
            }
        };
        let public = encode_public(crypto, pair.public())?;
        Ok((Self { group, pair }, public))
    }

    // 有曲線名稱的得到定長的 x 座標，前導零保留
    fn agree(self, crypto: &TlsCrypto, peer: &[u8]) -> Result<Secret, TlsError> {
        let name = match self.group {
            NamedGroup::X25519 => "X25519",
            NamedGroup::X448 => "X448",
            _ => "ECDH",
        };
        ecdh(crypto, name, self.pair.private(), self.group, peer)
    }
}

fn encode_public(crypto: &TlsCrypto, key: &dyn Params) -> Result<Vec<u8>, TlsError> {
    if let Some(key) = key.as_any().downcast_ref::<X25519PublicKey>() {
        return Ok(key.u().to_vec());
    }
    if let Some(key) = key.as_any().downcast_ref::<X448PublicKey>() {
        return Ok(key.u().to_vec());
    }
    // EC 公鑰的 SubjectPublicKeyInfo，BIT STRING 內容就是 TLS 用的未壓縮點
    let spki = crypto.x509().spki().encode(key)?;
    Ok(spki.subject_public_key().as_bytes().to_vec())
}

fn decode_public(
    crypto: &TlsCrypto,
    group: NamedGroup,
    bytes: &[u8],
) -> Result<Box<dyn Params>, TlsError> {
    match group {
        NamedGroup::X25519 => Ok(Box::new(X25519PublicKey::new(
            bytes.try_into().map_err(|_| MALFORMED)?,
        ))),
        NamedGroup::X448 => Ok(Box::new(X448PublicKey::new(
            bytes.try_into().map_err(|_| MALFORMED)?,
        ))),
        _ => {
            let curve = find_curve(group).ok_or(MALFORMED)?;
            // 只收未壓縮點（RFC 8446 第 4.2.8.2 節）；點在曲線上由解碼驗證
            if bytes.len() != curve.point_len || bytes[0] != 4 {
                return Err(MALFORMED);
            }
            let spki = SubjectPublicKeyInfo::new(
                AlgorithmIdentifier::with_parameters(
                    ID_EC_PUBLIC_KEY.parse::<Asn1Oid>().expect("a valid OID"),
                    Asn1Object::Oid(curve.oid.parse().expect("a valid OID")),
                ),
                Asn1BitString::from_bytes(bytes),
            );
            crypto.x509().spki().decode(&spki).map_err(|_| MALFORMED)
        }
    }
}
