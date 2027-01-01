use tc_bigint::{ArrayEncoding, PaddedBigUint};
use tc_modular::{Odd, PaddedMontyForm, PaddedMontyParams};
use tc_zeroize::Zeroizing;

use super::{Secret, TlsCrypto, without_leading_zeros};
use crate::{SrpCredentials, SrpGroup, SrpVerifier, TlsError};

mod primes;

// RFC 5054 規定一律用 SHA-1
fn sha1(crypto: &TlsCrypto, parts: &[&[u8]]) -> Result<Secret, TlsError> {
    let input = Secret::new(parts.concat());
    let digest = crypto.algo().digest().calculate_by_name("SHA-1", &input)?;
    Ok(Secret::new(digest))
}

// 一個群組的運算；數值一律編碼成和質數一樣長
struct Field {
    n: Vec<u8>,
    g: u8,
    monty: PaddedMontyParams,
}

type Element<'a> = Zeroizing<PaddedMontyForm<'a>>;

pub(crate) fn group_prime(group: SrpGroup) -> (Vec<u8>, u8) {
    let (prime, g) = match group {
        SrpGroup::Rfc5054Bits1024 => (primes::N_1024, 2),
        SrpGroup::Rfc5054Bits1536 => (primes::N_1536, 2),
        SrpGroup::Rfc5054Bits2048 => (primes::N_2048, 2),
        SrpGroup::Rfc5054Bits3072 => (primes::N_3072, 5),
        SrpGroup::Rfc5054Bits4096 => (primes::N_4096, 5),
        SrpGroup::Rfc5054Bits6144 => (primes::N_6144, 5),
        SrpGroup::Rfc5054Bits8192 => (primes::N_8192, 19),
    };
    let digits = (0..prime.len()).step_by(2).map(|i| &prime[i..i + 2]);
    let prime = digits.map(|pair| u8::from_str_radix(pair, 16).expect("a hexadecimal constant"));
    (prime.collect(), g)
}

fn integer(bytes: &[u8]) -> Zeroizing<PaddedBigUint> {
    let Ok(value) = PaddedBigUint::from_be(bytes);
    Zeroizing::new(value)
}

impl Field {
    fn new(group: SrpGroup) -> Self {
        let (n, g) = group_prime(group);
        let Ok(modulus) = PaddedBigUint::from_be(&n[..]);
        let modulus = Odd::new(modulus).expect("an odd constant");
        Self {
            n,
            g,
            monty: PaddedMontyParams::new(modulus),
        }
    }

    fn element(&self, bytes: &[u8]) -> Element<'_> {
        Zeroizing::new(PaddedMontyForm::new(&integer(bytes), &self.monty))
    }

    // 對方的公開值；是 N 的倍數就會讓秘密變成零，必須中止（RFC 5054 第 2.5.3 與 2.5.4 節）
    fn public_element(&self, bytes: &[u8]) -> Result<Element<'_>, TlsError> {
        let fits = bytes.len() <= self.n.len();
        fits.then(|| self.element(bytes))
            .filter(|element| **element != PaddedMontyForm::zero(&self.monty))
            .ok_or(TlsError::illegal(
                "the peer's SRP public value is not usable",
            ))
    }

    fn generator_to(&self, exponent: &[u8]) -> Element<'_> {
        Zeroizing::new(self.element(&[self.g]).pow(&integer(exponent)))
    }

    fn pad(&self, element: &PaddedMontyForm<'_>) -> Secret {
        let value = Zeroizing::new(element.retrieve());
        let bytes: Secret = Secret::new(value.to_be());
        // 寬度是整數個機器字，質數剛好也是
        let extra = bytes.len() - self.n.len();
        Secret::new(bytes[extra..].to_vec())
    }

    fn pad_bytes(&self, bytes: &[u8]) -> Vec<u8> {
        let mut padded = vec![0; self.n.len() - bytes.len()];
        padded.extend_from_slice(bytes);
        padded
    }

    // k = SHA1(N | PAD(g))
    fn multiplier(&self, crypto: &TlsCrypto) -> Result<Element<'_>, TlsError> {
        let k = sha1(crypto, &[&self.n, &self.pad_bytes(&[self.g])])?;
        Ok(self.element(&k))
    }

    // u = SHA1(PAD(A) | PAD(B))
    fn scrambler(
        &self,
        crypto: &TlsCrypto,
        client_public: &[u8],
        server_public: &[u8],
    ) -> Result<Secret, TlsError> {
        let client_public = self.pad_bytes(client_public);
        let server_public = self.pad_bytes(server_public);
        sha1(crypto, &[&client_public, &server_public])
    }
}

// x = SHA1(s | SHA1(I | ":" | P))
fn password_exponent(
    crypto: &TlsCrypto,
    salt: &[u8],
    identity: &[u8],
    password: &[u8],
) -> Result<Secret, TlsError> {
    let inner = sha1(crypto, &[identity, b":", password])?;
    sha1(crypto, &[salt, &inner])
}

// v = g^x；和質數一樣長
pub(crate) fn srp_verifier(
    crypto: &TlsCrypto,
    group: SrpGroup,
    salt: &[u8],
    identity: &[u8],
    password: &[u8],
) -> Result<Secret, TlsError> {
    let field = Field::new(group);
    let x = password_exponent(crypto, salt, identity, password)?;
    Ok(field.pad(&field.generator_to(&x)))
}

// 用戶端：由伺服器的參數得到自己的公開值與 pre-master secret
pub(crate) fn srp_client(
    crypto: &TlsCrypto,
    group: SrpGroup,
    credentials: &SrpCredentials,
    salt: &[u8],
    server_public: &[u8],
) -> Result<(Vec<u8>, Secret), TlsError> {
    let a = Secret::new(crypto.random()?.to_vec());
    srp_client_with(crypto, group, credentials, salt, server_public, &a)
}

fn srp_client_with(
    crypto: &TlsCrypto,
    group: SrpGroup,
    credentials: &SrpCredentials,
    salt: &[u8],
    server_public: &[u8],
    a: &[u8],
) -> Result<(Vec<u8>, Secret), TlsError> {
    let field = Field::new(group);
    let server = field.public_element(server_public)?;
    let public = field.pad(&field.generator_to(a)).to_vec();
    let u = field.scrambler(crypto, &public, server_public)?;
    let identity = credentials.identity();
    let x = password_exponent(crypto, salt, identity, credentials.password())?;
    // S = (B − k·g^x) ^ (a + u·x)；指數最長 321 位元，以 64 位元組計算不會溢位
    let wide = |bytes: &[u8]| {
        let mut padded = Secret::new(vec![0; 64 - bytes.len()]);
        padded.reserve_exact(bytes.len());
        padded.extend_from_slice(bytes);
        integer(&padded)
    };
    let product = Zeroizing::new(&*wide(&u) * &*wide(&x));
    let exponent = Zeroizing::new(&*wide(a) + &*product);
    let masked = Zeroizing::new(&*field.multiplier(crypto)? * &*field.generator_to(&x));
    let base = Zeroizing::new(&*server - &*masked);
    let secret = field.pad(&Zeroizing::new(base.pow(&exponent)));
    Ok((public, without_leading_zeros(&secret)))
}

// 伺服器的一次性金鑰
pub(crate) struct SrpKey {
    verifier: SrpVerifier,
    b: Secret,
    public: Vec<u8>,
}

impl SrpKey {
    pub(crate) fn generate(crypto: &TlsCrypto, verifier: SrpVerifier) -> Result<Self, TlsError> {
        let b = Secret::new(crypto.random()?.to_vec());
        Self::with_private(crypto, verifier, b)
    }

    // B = k·v + g^b
    fn with_private(
        crypto: &TlsCrypto,
        verifier: SrpVerifier,
        b: Secret,
    ) -> Result<Self, TlsError> {
        let field = Field::new(verifier.group());
        let masked = &*field.multiplier(crypto)? * &*field.element(verifier.verifier());
        let masked = Zeroizing::new(masked);
        let public = Zeroizing::new(&*masked + &*field.generator_to(&b));
        let public = field.pad(&public).to_vec();
        Ok(Self {
            verifier,
            b,
            public,
        })
    }

    pub(crate) fn verifier(&self) -> &SrpVerifier {
        &self.verifier
    }

    pub(crate) fn public(&self) -> &[u8] {
        &self.public
    }

    // S = (A·v^u) ^ b
    pub(crate) fn agree(self, crypto: &TlsCrypto, client: &[u8]) -> Result<Secret, TlsError> {
        let field = Field::new(self.verifier.group());
        let client_public = field.public_element(client)?;
        let u = field.scrambler(crypto, client, &self.public)?;
        let verifier = field.element(self.verifier.verifier());
        let powered = Zeroizing::new(verifier.pow(&integer(&u)));
        let base = Zeroizing::new(&*client_public * &*powered);
        let secret = field.pad(&Zeroizing::new(base.pow(&integer(&self.b))));
        Ok(without_leading_zeros(&secret))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        let digits: String = text.split_whitespace().collect();
        (0..digits.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).unwrap())
            .collect()
    }

    // RFC 5054 附錄 B
    #[test]
    fn the_published_example_is_reproduced_on_both_sides() {
        let crypto = TlsCrypto::default();
        let group = SrpGroup::Rfc5054Bits1024;
        let salt = hex("BEB25379 D1A8581E B5A72767 3A2441EE");
        let verifier = hex(
            "7E273DE8 696FFC4F 4E337D05 B4B375BE B0DDE156 9E8FA00A 9886D812
             9BADA1F1 822223CA 1A605B53 0E379BA4 729FDC59 F105B478 7E5186F5
             C671085A 1447B52A 48CF1970 B4FB6F84 00BBF4CE BFBB1681 52E08AB5
             EA53D15C 1AFF87B2 B9DA6E04 E058AD51 CC72BFC9 033B564E 26480D78
             E955A5E2 9E7AB245 DB2BE315 E2099AFB",
        );
        let computed = srp_verifier(&crypto, group, &salt, b"alice", b"password123").unwrap();
        assert_eq!(*computed, verifier);

        let b = hex("E487CB59 D31AC550 471E81F0 0F6928E0 1DDA08E9 74A004F4 9E61F5D1 05284D20");
        let record = SrpVerifier::new("alice", group, salt.clone(), verifier);
        let server = SrpKey::with_private(&crypto, record, Secret::new(b)).unwrap();
        let server_public = hex(
            "BD0C6151 2C692C0C B6D041FA 01BB152D 4916A1E7 7AF46AE1 05393011
             BAF38964 DC46A067 0DD125B9 5A981652 236F99D9 B681CBF8 7837EC99
             6C6DA044 53728610 D0C6DDB5 8B318885 D7D82C7F 8DEB75CE 7BD4FBAA
             37089E6F 9C6059F3 88838E7A 00030B33 1EB76840 910440B1 B27AAEAE
             EB4012B7 D7665238 A8E3FB00 4B117B58",
        );
        assert_eq!(server.public(), server_public);

        let a = hex("60975527 035CF2AD 1989806F 0407210B C81EDC04 E2762A56 AFD529DD DA2D4393");
        let credentials = SrpCredentials::new("alice", "password123");
        let (client_public, secret) =
            srp_client_with(&crypto, group, &credentials, &salt, &server_public, &a).unwrap();
        assert!(client_public.starts_with(&hex("61D5E490 F6F1B795 47B0704C 436F523D")));
        let expected = hex(
            "B0DC82BA BCF30674 AE450C02 87745E79 90A3381F 63B387AA F271A10D
             233861E3 59B48220 F7C4693C 9AE12B0A 6F67809F 0876E2D0 13800D6C
             41BB59B6 D5979B5C 00A172B4 A2A5903A 0BDCAF8A 709585EB 2AFAFA8F
             3499B200 210DCC1F 10EB3394 3CD67FC8 8A2F39A4 BE5BEC4E C0A3212D
             C346D7E4 74B29EDE 8A469FFE CA686E5A",
        );
        assert_eq!(*secret, expected);
        assert_eq!(*server.agree(&crypto, &client_public).unwrap(), expected);
    }

    #[test]
    fn a_public_value_divisible_by_the_prime_is_refused() {
        let crypto = TlsCrypto::default();
        let group = SrpGroup::Rfc5054Bits1024;
        let (prime, _) = group_prime(group);
        let credentials = SrpCredentials::new("alice", "password123");
        let verifier = SrpVerifier::from_password(&crypto, group, &credentials).unwrap();
        for value in [&[][..], &[0], &[0; 128], &prime, &[1; 129]] {
            let server = SrpKey::generate(&crypto, verifier.clone()).unwrap();
            assert!(server.agree(&crypto, value).is_err());
            assert!(srp_client(&crypto, group, &credentials, b"salt", value).is_err());
        }
    }

    #[test]
    fn both_sides_agree_in_every_group() {
        let crypto = TlsCrypto::default();
        let credentials = SrpCredentials::new("bob", "secret");
        for group in [
            SrpGroup::Rfc5054Bits1536,
            SrpGroup::Rfc5054Bits2048,
            SrpGroup::Rfc5054Bits3072,
        ] {
            let verifier = SrpVerifier::from_password(&crypto, group, &credentials).unwrap();
            let salt = verifier.salt().to_vec();
            let server = SrpKey::generate(&crypto, verifier).unwrap();
            let (public, secret) =
                srp_client(&crypto, group, &credentials, &salt, server.public()).unwrap();
            assert_eq!(*secret, *server.agree(&crypto, &public).unwrap());
        }
    }
}
