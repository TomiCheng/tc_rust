use core::error::Error;

use tc_agreement::AgreementInit;
use tc_asn1::Asn1Oid;
use tc_asn1_x509::alg::AlgorithmIdentifier;
use tc_bigint::PaddedBigUint;
use tc_digest::Digest;
use tc_ec_core::Curve;
#[cfg(all(
    feature = "ec-agreement",
    any(
        feature = "fp-custom",
        feature = "fp-curve",
        feature = "f2m-custom",
        feature = "f2m-curve"
    )
))]
use tc_ec_key::EcPrivateKey;
use tc_ecdh_kek::EcdhKek;
use tc_ecdh_kek::{AgreementWithKdf, UkmParams, UkmParamsOwned, UkmParamsRef};

use super::typed::{Erased, Inner, init_as, init_with};
use crate::agreement::{Agreement, AgreementEntry};
use crate::params::ec_curves::ct_curves;
use crate::{AlgoError, DefaultAlgoContext, EntryBase, ErrorKind, Params};

type Try = fn(&dyn Params) -> Option<Result<Box<dyn Inner>, AlgoError>>;
type KdfTry =
    fn(&dyn Params, &AlgorithmIdentifier, u32) -> Option<Result<Box<dyn Inner>, AlgoError>>;

// The rows of the agreements over EC keys, to give to DefaultAlgoBuilder::reg_agreement: ECDH,
// ECDHC and ECMQV, and their variants with the KDF of RFC 5753 over SHA-1 to SHA-512, with the
// names, aliases and OIDs of Bouncy Castle's AgreementUtilities. As in ECIES, the curve comes from
// the keys: each row tries the constant-time curve types in turn when it is initialized. A KDF row
// is made by get_with_kdf_by_name or get_with_kdf_by_oid, as Bouncy Castle's
// GetBasicAgreementWithKdf makes it, and exists when the features of both its agreement and its
// digest are on
#[allow(clippy::vec_init_then_push, reason = "each push is behind a feature")]
pub(super) fn ec(_context: &DefaultAlgoContext) -> Vec<Box<dyn AgreementEntry>> {
    let mut rows: Vec<Box<dyn AgreementEntry>> = Vec::new();
    #[cfg(all(
        feature = "ec-agreement",
        any(
            feature = "fp-custom",
            feature = "fp-curve",
            feature = "f2m-custom",
            feature = "f2m-curve"
        )
    ))]
    rows.push(row("ECDH", &[], ct_curves!(ecdh)));
    #[cfg(all(
        feature = "ec-agreement",
        any(
            feature = "fp-custom",
            feature = "fp-curve",
            feature = "f2m-custom",
            feature = "f2m-curve"
        )
    ))]
    rows.push(row("ECDHC", &["ECCDH"], ct_curves!(ecdhc)));
    #[cfg(all(
        feature = "ec-agreement",
        any(
            feature = "fp-custom",
            feature = "fp-curve",
            feature = "f2m-custom",
            feature = "f2m-curve"
        )
    ))]
    rows.push(row("ECMQV", &[], ct_curves!(ecmqv)));

    #[cfg(all(
        feature = "ec-agreement",
        any(
            feature = "fp-custom",
            feature = "fp-curve",
            feature = "f2m-custom",
            feature = "f2m-curve"
        ),
        feature = "sha"
    ))]
    rows.push(kdf_row(
        "ECDHWITHSHA1KDF",
        &["DHWITHSHA1KDF"],
        "1.3.133.16.840.63.0.2",
        ct_curves!(ecdh_sha1),
    ));
    #[cfg(all(
        feature = "ec-agreement",
        any(
            feature = "fp-custom",
            feature = "fp-curve",
            feature = "f2m-custom",
            feature = "f2m-curve"
        ),
        feature = "sha"
    ))]
    rows.push(kdf_row(
        "ECDHWITHSHA224KDF",
        &[],
        "1.3.132.1.11.0",
        ct_curves!(ecdh_sha224),
    ));
    #[cfg(all(
        feature = "ec-agreement",
        any(
            feature = "fp-custom",
            feature = "fp-curve",
            feature = "f2m-custom",
            feature = "f2m-curve"
        ),
        feature = "sha"
    ))]
    rows.push(kdf_row(
        "ECDHWITHSHA256KDF",
        &[],
        "1.3.132.1.11.1",
        ct_curves!(ecdh_sha256),
    ));
    #[cfg(all(
        feature = "ec-agreement",
        any(
            feature = "fp-custom",
            feature = "fp-curve",
            feature = "f2m-custom",
            feature = "f2m-curve"
        ),
        feature = "sha"
    ))]
    rows.push(kdf_row(
        "ECDHWITHSHA384KDF",
        &[],
        "1.3.132.1.11.2",
        ct_curves!(ecdh_sha384),
    ));
    #[cfg(all(
        feature = "ec-agreement",
        any(
            feature = "fp-custom",
            feature = "fp-curve",
            feature = "f2m-custom",
            feature = "f2m-curve"
        ),
        feature = "sha"
    ))]
    rows.push(kdf_row(
        "ECDHWITHSHA512KDF",
        &[],
        "1.3.132.1.11.3",
        ct_curves!(ecdh_sha512),
    ));

    #[cfg(all(
        feature = "ec-agreement",
        any(
            feature = "fp-custom",
            feature = "fp-curve",
            feature = "f2m-custom",
            feature = "f2m-curve"
        ),
        feature = "sha"
    ))]
    rows.push(kdf_row(
        "ECCDHWITHSHA1KDF",
        &[],
        "1.3.133.16.840.63.0.3",
        ct_curves!(ecdhc_sha1),
    ));
    #[cfg(all(
        feature = "ec-agreement",
        any(
            feature = "fp-custom",
            feature = "fp-curve",
            feature = "f2m-custom",
            feature = "f2m-curve"
        ),
        feature = "sha"
    ))]
    rows.push(kdf_row(
        "ECCDHWITHSHA224KDF",
        &[],
        "1.3.132.1.14.0",
        ct_curves!(ecdhc_sha224),
    ));
    #[cfg(all(
        feature = "ec-agreement",
        any(
            feature = "fp-custom",
            feature = "fp-curve",
            feature = "f2m-custom",
            feature = "f2m-curve"
        ),
        feature = "sha"
    ))]
    rows.push(kdf_row(
        "ECCDHWITHSHA256KDF",
        &[],
        "1.3.132.1.14.1",
        ct_curves!(ecdhc_sha256),
    ));
    #[cfg(all(
        feature = "ec-agreement",
        any(
            feature = "fp-custom",
            feature = "fp-curve",
            feature = "f2m-custom",
            feature = "f2m-curve"
        ),
        feature = "sha"
    ))]
    rows.push(kdf_row(
        "ECCDHWITHSHA384KDF",
        &[],
        "1.3.132.1.14.2",
        ct_curves!(ecdhc_sha384),
    ));
    #[cfg(all(
        feature = "ec-agreement",
        any(
            feature = "fp-custom",
            feature = "fp-curve",
            feature = "f2m-custom",
            feature = "f2m-curve"
        ),
        feature = "sha"
    ))]
    rows.push(kdf_row(
        "ECCDHWITHSHA512KDF",
        &[],
        "1.3.132.1.14.3",
        ct_curves!(ecdhc_sha512),
    ));

    #[cfg(all(
        feature = "ec-agreement",
        any(
            feature = "fp-custom",
            feature = "fp-curve",
            feature = "f2m-custom",
            feature = "f2m-curve"
        ),
        feature = "sha"
    ))]
    rows.push(kdf_row(
        "ECMQVWITHSHA1KDF",
        &[],
        "1.3.133.16.840.63.0.16",
        ct_curves!(ecmqv_sha1),
    ));
    #[cfg(all(
        feature = "ec-agreement",
        any(
            feature = "fp-custom",
            feature = "fp-curve",
            feature = "f2m-custom",
            feature = "f2m-curve"
        ),
        feature = "sha"
    ))]
    rows.push(kdf_row(
        "ECMQVWITHSHA224KDF",
        &[],
        "1.3.132.1.15.0",
        ct_curves!(ecmqv_sha224),
    ));
    #[cfg(all(
        feature = "ec-agreement",
        any(
            feature = "fp-custom",
            feature = "fp-curve",
            feature = "f2m-custom",
            feature = "f2m-curve"
        ),
        feature = "sha"
    ))]
    rows.push(kdf_row(
        "ECMQVWITHSHA256KDF",
        &[],
        "1.3.132.1.15.1",
        ct_curves!(ecmqv_sha256),
    ));
    #[cfg(all(
        feature = "ec-agreement",
        any(
            feature = "fp-custom",
            feature = "fp-curve",
            feature = "f2m-custom",
            feature = "f2m-curve"
        ),
        feature = "sha"
    ))]
    rows.push(kdf_row(
        "ECMQVWITHSHA384KDF",
        &[],
        "1.3.132.1.15.2",
        ct_curves!(ecmqv_sha384),
    ));
    #[cfg(all(
        feature = "ec-agreement",
        any(
            feature = "fp-custom",
            feature = "fp-curve",
            feature = "f2m-custom",
            feature = "f2m-curve"
        ),
        feature = "sha"
    ))]
    rows.push(kdf_row(
        "ECMQVWITHSHA512KDF",
        &[],
        "1.3.132.1.15.3",
        ct_curves!(ecmqv_sha512),
    ));
    rows
}

struct Row {
    name: &'static str,
    aliases: Vec<String>,
    tries: &'static [Try],
}

fn row(name: &'static str, aliases: &[&str], tries: &'static [Try]) -> Box<dyn AgreementEntry> {
    Box::new(Row {
        name,
        aliases: aliases.iter().map(|alias| alias.to_string()).collect(),
        tries,
    })
}

impl EntryBase for Row {
    fn name(&self) -> &str {
        self.name
    }

    fn aliases(&self) -> &[String] {
        &self.aliases
    }
}

impl AgreementEntry for Row {
    fn create(&self) -> Option<Box<dyn Agreement>> {
        let tries = self.tries;
        Some(Erased::boxed(move |params: &dyn Params| {
            tries.iter().find_map(|init| init(params))
        }))
    }
}

#[allow(dead_code)]
struct KdfRow {
    name: &'static str,
    aliases: Vec<String>,
    oids: Vec<Asn1Oid>,
    tries: &'static [KdfTry],
}

#[allow(dead_code)]
fn kdf_row(
    name: &'static str,
    aliases: &[&str],
    oid: &str,
    tries: &'static [KdfTry],
) -> Box<dyn AgreementEntry> {
    Box::new(KdfRow {
        name,
        aliases: aliases.iter().map(|alias| alias.to_string()).collect(),
        oids: vec![oid.parse().expect("a dotted OID")],
        tries,
    })
}

impl EntryBase for KdfRow {
    fn name(&self) -> &str {
        self.name
    }

    fn aliases(&self) -> &[String] {
        &self.aliases
    }

    fn oids(&self) -> &[Asn1Oid] {
        &self.oids
    }
}

impl AgreementEntry for KdfRow {
    // Without a key-wrap algorithm there is no key size, so only create_with_kdf makes it
    fn create(&self) -> Option<Box<dyn Agreement>> {
        None
    }

    // The KDF derives a key of the default size of `wrap`; a key-wrap algorithm without one is
    // InvalidParams
    fn create_with_kdf(
        &self,
        wrap: &AlgorithmIdentifier,
    ) -> Option<Result<Box<dyn Agreement>, AlgoError>> {
        let Some(bits) = wrap_key_size(wrap.algorithm()) else {
            return Some(Err(AlgoError::new(ErrorKind::InvalidParams)));
        };
        let (wrap, tries) = (wrap.clone(), self.tries);
        Some(Ok(Erased::boxed(move |params: &dyn Params| {
            tries.iter().find_map(|init| init(params, &wrap, bits))
        })))
    }
}

// The default key sizes Bouncy Castle's GeneratorUtilities gives the key-wrap algorithms, in bits
#[allow(dead_code)]
fn wrap_key_size(oid: &Asn1Oid) -> Option<u32> {
    const SIZES: &[(&str, u32)] = &[
        ("2.16.840.1.101.3.4.1.5", 128),
        ("2.16.840.1.101.3.4.1.8", 128),
        ("2.16.840.1.101.3.4.1.25", 192),
        ("2.16.840.1.101.3.4.1.28", 192),
        ("2.16.840.1.101.3.4.1.45", 256),
        ("2.16.840.1.101.3.4.1.48", 256),
        ("1.2.410.200046.1.1.40", 128),
        ("1.2.410.200046.1.1.43", 128),
        ("1.2.410.200046.1.1.41", 192),
        ("1.2.410.200046.1.1.44", 192),
        ("1.2.410.200046.1.1.42", 256),
        ("1.2.410.200046.1.1.45", 256),
        ("1.2.392.200011.61.1.1.3.2", 128),
        ("1.2.392.200011.61.1.1.3.3", 192),
        ("1.2.392.200011.61.1.1.3.4", 256),
        ("1.2.840.113549.1.9.16.3.6", 192),
        ("1.2.840.113549.1.9.16.3.7", 128),
        ("1.2.410.200004.7.1.1.1", 128),
    ];
    SIZES
        .iter()
        .find(|(dotted, _)| dotted.parse::<Asn1Oid>().is_ok_and(|known| &known == oid))
        .map(|&(_, bits)| bits)
}

// Inits the KDF agreement with a UkmParamsOwned of a P, or with a P alone, which has no UKM, as
// Bouncy Castle takes either; None for params of another type. Both are lent to the agreement, so
// the key is not copied
#[allow(dead_code)]
fn ukm_or_key<P, A>(agreement: A, params: &dyn Params) -> Option<Result<Box<dyn Inner>, AlgoError>>
where
    P: 'static,
    A: for<'a> AgreementInit<UkmParamsRef<'a, P>> + tc_agreement::Agreement + 'static,
    A::PublicKey: Sized + 'static,
    for<'a> <A as AgreementInit<UkmParamsRef<'a, P>>>::Error: Error + Send + Sync + 'static,
    <A as tc_agreement::Agreement>::Error: Error + Send + Sync + 'static,
{
    let any = params.as_any();
    if let Some(params) = any.downcast_ref::<UkmParamsOwned<P>>() {
        let lent = UkmParamsRef::new(params.params()).with_ukm(params.ukm());
        return Some(init_with(agreement, &lent));
    }
    let key = any.downcast_ref::<P>()?;
    Some(init_with(agreement, &UkmParamsRef::new(key)))
}

#[cfg(all(
    feature = "ec-agreement",
    any(
        feature = "fp-custom",
        feature = "fp-curve",
        feature = "f2m-custom",
        feature = "f2m-curve"
    )
))]
use tc_ec_agreement::EcdhBasicAgreement;
#[cfg(all(
    feature = "ec-agreement",
    any(
        feature = "fp-custom",
        feature = "fp-curve",
        feature = "f2m-custom",
        feature = "f2m-curve"
    )
))]
use tc_ec_agreement::EcdhcBasicAgreement;
#[cfg(all(
    feature = "ec-agreement",
    any(
        feature = "fp-custom",
        feature = "fp-curve",
        feature = "f2m-custom",
        feature = "f2m-curve"
    )
))]
use tc_ec_agreement::{EcMqvBasicAgreement, MqvPrivateParams};

#[cfg(all(
    feature = "ec-agreement",
    any(
        feature = "fp-custom",
        feature = "fp-curve",
        feature = "f2m-custom",
        feature = "f2m-curve"
    )
))]
fn ecdh<C: Curve<Scalar = PaddedBigUint> + 'static>(
    params: &dyn Params,
) -> Option<Result<Box<dyn Inner>, AlgoError>> {
    init_as::<EcPrivateKey<C>, _>(EcdhBasicAgreement::<C>::new(), params)
}

#[cfg(all(
    feature = "ec-agreement",
    any(
        feature = "fp-custom",
        feature = "fp-curve",
        feature = "f2m-custom",
        feature = "f2m-curve"
    )
))]
fn ecdhc<C: Curve<Scalar = PaddedBigUint> + 'static>(
    params: &dyn Params,
) -> Option<Result<Box<dyn Inner>, AlgoError>> {
    init_as::<EcPrivateKey<C>, _>(EcdhcBasicAgreement::<C>::new(), params)
}

// Its params are a MqvPrivateParams of the static and ephemeral private keys, and the other side's
// a MqvPublicParams
#[cfg(all(
    feature = "ec-agreement",
    any(
        feature = "fp-custom",
        feature = "fp-curve",
        feature = "f2m-custom",
        feature = "f2m-curve"
    )
))]
fn ecmqv<C: Curve<Scalar = PaddedBigUint> + 'static>(
    params: &dyn Params,
) -> Option<Result<Box<dyn Inner>, AlgoError>> {
    init_as::<MqvPrivateParams<C>, _>(EcMqvBasicAgreement::<C>::new(), params)
}

#[cfg(all(
    feature = "ec-agreement",
    any(
        feature = "fp-custom",
        feature = "fp-curve",
        feature = "f2m-custom",
        feature = "f2m-curve"
    )
))]
#[allow(dead_code)]
fn ecdh_kdf<C, D>(
    params: &dyn Params,
    wrap: &AlgorithmIdentifier,
    bits: u32,
) -> Option<Result<Box<dyn Inner>, AlgoError>>
where
    C: Curve<Scalar = PaddedBigUint> + 'static,
    D: Digest + Default + 'static,
{
    let kdf = EcdhKek::new(D::default());
    let agreement = AgreementWithKdf::new(EcdhBasicAgreement::<C>::new(), kdf, wrap.clone(), bits);
    ukm_or_key::<EcPrivateKey<C>, _>(agreement, params)
}

#[cfg(all(
    feature = "ec-agreement",
    any(
        feature = "fp-custom",
        feature = "fp-curve",
        feature = "f2m-custom",
        feature = "f2m-curve"
    )
))]
#[allow(dead_code)]
fn ecdhc_kdf<C, D>(
    params: &dyn Params,
    wrap: &AlgorithmIdentifier,
    bits: u32,
) -> Option<Result<Box<dyn Inner>, AlgoError>>
where
    C: Curve<Scalar = PaddedBigUint> + 'static,
    D: Digest + Default + 'static,
{
    let kdf = EcdhKek::new(D::default());
    let agreement = AgreementWithKdf::new(EcdhcBasicAgreement::<C>::new(), kdf, wrap.clone(), bits);
    ukm_or_key::<EcPrivateKey<C>, _>(agreement, params)
}

#[cfg(all(
    feature = "ec-agreement",
    any(
        feature = "fp-custom",
        feature = "fp-curve",
        feature = "f2m-custom",
        feature = "f2m-curve"
    )
))]
#[allow(dead_code)]
fn ecmqv_kdf<C, D>(
    params: &dyn Params,
    wrap: &AlgorithmIdentifier,
    bits: u32,
) -> Option<Result<Box<dyn Inner>, AlgoError>>
where
    C: Curve<Scalar = PaddedBigUint> + 'static,
    D: Digest + Default + 'static,
{
    let kdf = EcdhKek::new(D::default());
    let agreement = AgreementWithKdf::new(EcMqvBasicAgreement::<C>::new(), kdf, wrap.clone(), bits);
    ukm_or_key::<MqvPrivateParams<C>, _>(agreement, params)
}

// One function per agreement and digest, generic over the curve alone, as ct_curves! takes them
macro_rules! with_digest {
    ($($feature:literal, $digest_feature:literal, $name:ident, $kdf:ident, $digest:ty;)*) => {
        $(
            #[cfg(all(feature = $feature, feature = $digest_feature))]
            fn $name<C: Curve<Scalar = PaddedBigUint> + 'static>(
                params: &dyn Params,
                wrap: &AlgorithmIdentifier,
                bits: u32,
            ) -> Option<Result<Box<dyn Inner>, AlgoError>> {
                $kdf::<C, $digest>(params, wrap, bits)
            }
        )*
    };
}

with_digest! {
    "ec-agreement", "sha", ecdh_sha1, ecdh_kdf, tc_sha::Sha1Digest;
    "ec-agreement", "sha", ecdh_sha224, ecdh_kdf, tc_sha::Sha224Digest;
    "ec-agreement", "sha", ecdh_sha256, ecdh_kdf, tc_sha::Sha256Digest;
    "ec-agreement", "sha", ecdh_sha384, ecdh_kdf, tc_sha::Sha384Digest;
    "ec-agreement", "sha", ecdh_sha512, ecdh_kdf, tc_sha::Sha512Digest;
    "ec-agreement", "sha", ecdhc_sha1, ecdhc_kdf, tc_sha::Sha1Digest;
    "ec-agreement", "sha", ecdhc_sha224, ecdhc_kdf, tc_sha::Sha224Digest;
    "ec-agreement", "sha", ecdhc_sha256, ecdhc_kdf, tc_sha::Sha256Digest;
    "ec-agreement", "sha", ecdhc_sha384, ecdhc_kdf, tc_sha::Sha384Digest;
    "ec-agreement", "sha", ecdhc_sha512, ecdhc_kdf, tc_sha::Sha512Digest;
    "ec-agreement", "sha", ecmqv_sha1, ecmqv_kdf, tc_sha::Sha1Digest;
    "ec-agreement", "sha", ecmqv_sha224, ecmqv_kdf, tc_sha::Sha224Digest;
    "ec-agreement", "sha", ecmqv_sha256, ecmqv_kdf, tc_sha::Sha256Digest;
    "ec-agreement", "sha", ecmqv_sha384, ecmqv_kdf, tc_sha::Sha384Digest;
    "ec-agreement", "sha", ecmqv_sha512, ecmqv_kdf, tc_sha::Sha512Digest;
}

#[cfg(test)]
mod tests {
    use rand::rngs::SysRng;
    use rand_core::UnwrapErr;
    use tc_asn1_x509::alg::AlgorithmIdentifier;
    use tc_ec_key::{EcPrivateKey, EcPublicKey};
    use tc_fp_custom::{SecP256R1FieldElement, SecPCtCurve};

    use crate::agreement::Agreement;
    use crate::params::ec_curves::by_name;
    use crate::params::generate::KeyLength;
    use crate::{AlgoBuilder, DefaultAlgoBuilder, ErrorKind, Params};

    type P256 = &'static SecPCtCurve<SecP256R1FieldElement>;
    type Pair = (EcPublicKey<P256>, EcPrivateKey<P256>);

    fn pair(curve: &str) -> (Box<dyn Params>, Box<dyn Params>) {
        (by_name(curve).unwrap().generate)(&mut UnwrapErr(SysRng)).unwrap()
    }

    fn p256() -> Pair {
        let (public, private) = pair("P-256");
        (
            public
                .as_any()
                .downcast_ref::<EcPublicKey<P256>>()
                .unwrap()
                .clone(),
            private
                .as_any()
                .downcast_ref::<EcPrivateKey<P256>>()
                .unwrap()
                .clone(),
        )
    }

    fn secret(agreement: &dyn Agreement, public_key: &dyn Params) -> Vec<u8> {
        let mut secret = vec![0; agreement.agreement_size()];
        agreement
            .calculate_agreement(public_key, &mut secret)
            .unwrap();
        secret
    }

    fn agreed(name: &str, private: &dyn Params) -> Box<dyn Agreement> {
        let algo = DefaultAlgoBuilder::default().build();
        let mut agreement = algo.agreement().get_by_name(name).unwrap();
        agreement.init(private).unwrap();
        agreement
    }

    fn aes128_wrap() -> AlgorithmIdentifier {
        AlgorithmIdentifier::new("2.16.840.1.101.3.4.1.5".parse().unwrap())
    }

    #[test]
    fn both_sides_of_ecdh_and_ecdhc_calculate_the_same_secret_of_the_field_size() {
        let (alice_public, alice_private) = p256();
        let (bob_public, bob_private) = p256();
        for name in ["ECDH", "ECDHC", "ECCDH"] {
            let alice = secret(agreed(name, &alice_private).as_ref(), &bob_public);
            let bob = secret(agreed(name, &bob_private).as_ref(), &alice_public);
            assert_eq!(alice, bob, "{name}");
            assert_eq!(alice.len(), 32, "{name}");
        }
    }

    #[test]
    fn both_sides_of_ecmqv_calculate_the_same_secret_from_static_and_ephemeral_keys() {
        use tc_ec_agreement::{MqvPrivateParams, MqvPublicParams};
        let (alice, bob) = ([p256(), p256()], [p256(), p256()]);
        let private =
            |keys: &[Pair; 2]| MqvPrivateParams::new(keys[0].1.clone(), keys[1].1.clone());
        let public = |keys: &[Pair; 2]| MqvPublicParams::new(keys[0].0.clone(), keys[1].0.clone());

        let alice_secret = secret(agreed("ECMQV", &private(&alice)).as_ref(), &public(&bob));
        let bob_secret = secret(agreed("ECMQV", &private(&bob)).as_ref(), &public(&alice));
        assert_eq!(alice_secret, bob_secret);
        assert_eq!(alice_secret.len(), 32);
    }

    #[test]
    fn a_kdf_row_needs_a_key_wrap_algorithm_and_derives_a_key_of_its_size() {
        let algo = DefaultAlgoBuilder::default().build();
        let error = algo
            .agreement()
            .get_by_name("ECDHWITHSHA256KDF")
            .err()
            .unwrap();
        assert_eq!(error.kind(), ErrorKind::UnknownAgreement);

        let (alice_public, alice_private) = p256();
        let (bob_public, bob_private) = p256();
        let ukm = vec![1, 2, 3, 4, 5, 6, 7, 8];
        let with_kdf = |private: EcPrivateKey<P256>| {
            let mut agreement = algo
                .agreement()
                .get_with_kdf_by_oid(&"1.3.132.1.11.1".parse().unwrap(), &aes128_wrap())
                .unwrap();
            agreement
                .init(&crate::params::agreement::UkmParamsOwned::new(private).with_ukm(ukm.clone()))
                .unwrap();
            agreement
        };

        let alice = secret(with_kdf(alice_private).as_ref(), &bob_public);
        let bob = secret(with_kdf(bob_private).as_ref(), &alice_public);
        assert_eq!(alice, bob);
        assert_eq!(alice.len(), 16);
    }

    // tc_cms holds the recipient's key only as &dyn Params, with the UKM from the message
    #[test]
    fn a_private_key_behind_dyn_params_with_a_ukm_reaches_the_kek_of_the_sender() {
        use tc_agreement::{Agreement as _, AgreementInit as _};
        use tc_ec_agreement::EcdhBasicAgreement;
        use tc_ecdh_kek::{AgreementWithKdf, EcdhKek, UkmParamsRef};
        use tc_sha::Sha256Digest;

        let algo = DefaultAlgoBuilder::default().build();
        let (sender_public, sender_private) = p256();
        let (recipient_public, recipient_private) = pair("P-256");
        let ukm = [0x42u8; 64];

        let mut sender = algo
            .agreement()
            .get_with_kdf_by_oid(&"1.3.132.1.11.1".parse().unwrap(), &aes128_wrap())
            .unwrap();
        sender
            .init(
                &crate::params::agreement::UkmParamsOwned::new(sender_private)
                    .with_ukm(ukm.to_vec()),
            )
            .unwrap();
        let sent = secret(sender.as_ref(), recipient_public.as_ref());

        let erased: &dyn Params = recipient_private.as_ref();
        let key = erased
            .as_any()
            .downcast_ref::<EcPrivateKey<P256>>()
            .unwrap();
        let mut recipient = AgreementWithKdf::new(
            EcdhBasicAgreement::<P256>::new(),
            EcdhKek::new(Sha256Digest::default()),
            aes128_wrap(),
            128,
        );
        recipient
            .init(&UkmParamsRef::new(key).with_ukm(&ukm))
            .unwrap();
        let mut received = vec![0; recipient.agreement_size()];
        recipient
            .calculate_agreement(&sender_public, &mut received)
            .unwrap();

        assert_eq!(received, sent);
    }

    #[test]
    fn a_kdf_row_takes_a_private_key_without_a_ukm_and_refuses_an_unknown_wrap() {
        let algo = DefaultAlgoBuilder::default().build();
        let (public, private) = p256();
        let mut agreement = algo
            .agreement()
            .get_with_kdf_by_name("DHWITHSHA1KDF", &aes128_wrap())
            .unwrap();
        agreement.init(&private).unwrap();
        assert_eq!(secret(agreement.as_ref(), &public).len(), 16);

        let unknown = AlgorithmIdentifier::new("1.2.3.4".parse().unwrap());
        let error = algo
            .agreement()
            .get_with_kdf_by_name("ECMQVWITHSHA512KDF", &unknown)
            .err()
            .unwrap();
        assert_eq!(error.kind(), ErrorKind::InvalidParams);
        let error = algo
            .agreement()
            .get_with_kdf_by_name("ECDH", &aes128_wrap())
            .err()
            .unwrap();
        assert_eq!(error.kind(), ErrorKind::UnknownAgreement);
    }

    #[test]
    fn calculating_needs_an_init_with_keys_of_the_row_and_of_one_curve() {
        let algo = DefaultAlgoBuilder::default().build();
        let (public, private) = p256();
        let mut agreement = algo.agreement().get_by_name("ECDH").unwrap();

        let mut output = [0; 32];
        let error = agreement
            .calculate_agreement(&public, &mut output)
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::NotInitialized);
        let error = agreement.init(&KeyLength::new(1)).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidParams);

        agreement.init(&private).unwrap();
        let (other_curve, _) = pair("P-384");
        let error = agreement
            .calculate_agreement(other_curve.as_ref(), &mut output)
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidParams);
        let error = agreement
            .calculate_agreement(&public, &mut [0; 31])
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::DataLength);
    }
}
