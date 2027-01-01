use std::any::Any;

use tc_algo::Params;
use tc_algo::generate::KeyPair;
use tc_asn1_pkcs::RsaPublicKey;
use tc_asn1::{Asn1BitString, Asn1Object, Decode, DecodingOptions};
use tc_asn1_x509::alg::AlgorithmIdentifier;
use tc_asn1_x509::cert::SubjectPublicKeyInfo;
use tc_x509::operator::params::{
    generate::EcKeyGenParams, generate::RsaKeyGenParams, key::RsaKey, key::RsaKeyParams,
    key::MlDsaParameters, key::MlDsaPublicKey, key::SlhDsaParameters, key::SlhDsaPublicKey,
    key::X25519PublicKey,
};
use tc_x509::{DefaultX509OperatorBuilder, X509Error, X509Operator, X509OperatorBuilder};

fn rsa_pair(oper: &dyn X509Operator) -> KeyPair {
    let mut key_gen = oper.key_pair_generator().get_by_name("RSA").unwrap();
    // Small, since generating the primes is slow
    key_gen.init(&RsaKeyGenParams::new(1024)).unwrap();
    key_gen.generate().unwrap()
}

#[test]
fn an_rsa_public_key_becomes_rsa_encryption_with_its_modulus_and_exponent() {
    let oper = DefaultX509OperatorBuilder::default().build();
    let pair = rsa_pair(oper.as_ref());

    let spki = oper.spki().encode(pair.public()).unwrap();

    let algorithm = spki.algorithm();
    assert_eq!(algorithm.algorithm().to_string(), "1.2.840.113549.1.1.1");
    assert!(algorithm.parameters().is_some());

    let (_, key) = RsaPublicKey::decode(
        spki.subject_public_key().as_bytes(),
        &DecodingOptions::default(),
    )
    .unwrap();
    assert_eq!(key.modulus().as_unsigned_bytes().unwrap().len(), 128);
    assert_eq!(
        key.public_exponent().as_unsigned_bytes().unwrap(),
        [1, 0, 1]
    );
}

#[test]
fn a_private_key_is_refused() {
    let oper = DefaultX509OperatorBuilder::default().build();
    let pair = rsa_pair(oper.as_ref());

    let error = oper.spki().encode(pair.private()).unwrap_err();
    assert!(matches!(error, X509Error::NotPublicKey));
}

struct OtherKey;

impl Params for OtherKey {
    fn as_any(&self) -> &dyn Any {
        self
    }
}

#[test]
fn a_key_no_row_knows_is_an_unknown_public_key() {
    let oper = DefaultX509OperatorBuilder::default().build();

    let error = oper.spki().encode(&OtherKey).unwrap_err();
    assert!(matches!(error, X509Error::UnknownPublicKey));
}

#[test]
fn an_rsa_spki_reads_back_as_the_public_key_it_was_made_from() {
    let oper = DefaultX509OperatorBuilder::default().build();
    let pair = rsa_pair(oper.as_ref());
    let original = pair.public().as_any().downcast_ref::<RsaKey>().unwrap();

    let spki = oper.spki().encode(pair.public()).unwrap();
    let key = oper.spki().decode(&spki).unwrap();

    let key = key.as_any().downcast_ref::<RsaKey>().unwrap();
    assert_eq!(key.modulus(), original.modulus());
    assert_eq!(key.exponent(), original.exponent());
    assert_eq!(oper.spki().encode(key).unwrap(), spki);
}

#[test]
fn an_spki_of_an_algorithm_no_row_knows_is_an_unknown_public_key() {
    let oper = DefaultX509OperatorBuilder::default().build();
    let spki = SubjectPublicKeyInfo::new(
        AlgorithmIdentifier::new("1.2.3".parse().unwrap()),
        Asn1BitString::from_bytes(&[0x30, 0x00]),
    );

    let error = oper.spki().decode(&spki).err().unwrap();
    assert!(matches!(error, X509Error::UnknownPublicKey));
}

#[test]
fn an_x25519_public_key_becomes_id_x25519_with_its_32_bytes_and_reads_back() {
    let oper = DefaultX509OperatorBuilder::default().build();
    let mut key_gen = oper.key_pair_generator().get_by_name("X25519").unwrap();
    let pair = key_gen.generate().unwrap();
    let original = pair
        .public()
        .as_any()
        .downcast_ref::<X25519PublicKey>()
        .unwrap();

    let spki = oper.spki().encode(pair.public()).unwrap();
    assert_eq!(spki.algorithm().algorithm().to_string(), "1.3.101.110");
    assert!(spki.algorithm().parameters().is_none());
    assert_eq!(spki.subject_public_key().as_bytes(), original.u());

    let key = oper.spki().decode(&spki).unwrap();
    let key = key.as_any().downcast_ref::<X25519PublicKey>().unwrap();
    assert_eq!(key.u(), original.u());
}

#[test]
fn an_x25519_spki_with_parameters_or_a_short_key_is_invalid() {
    let oper = DefaultX509OperatorBuilder::default().build();
    for spki in [
        SubjectPublicKeyInfo::new(
            AlgorithmIdentifier::with_null("1.3.101.110".parse().unwrap()),
            Asn1BitString::from_bytes(&[9; 32]),
        ),
        SubjectPublicKeyInfo::new(
            AlgorithmIdentifier::new("1.3.101.110".parse().unwrap()),
            Asn1BitString::from_bytes(&[9; 31]),
        ),
    ] {
        let error = oper.spki().decode(&spki).err().unwrap();
        assert!(matches!(error, X509Error::InvalidPublicKey));
    }
}

#[test]
fn an_ml_dsa_public_key_becomes_the_oid_of_its_set_with_the_bare_key_and_reads_back() {
    let oper = DefaultX509OperatorBuilder::default().build();
    for (set, oid) in [
        (MlDsaParameters::ML_DSA_44, "2.16.840.1.101.3.4.3.17"),
        (MlDsaParameters::ML_DSA_65, "2.16.840.1.101.3.4.3.18"),
        (MlDsaParameters::ML_DSA_87, "2.16.840.1.101.3.4.3.19"),
    ] {
        let mut key_gen = oper.key_pair_generator().get_by_name("ML-DSA").unwrap();
        key_gen.init(&set).unwrap();
        let pair = key_gen.generate().unwrap();
        let original = pair.public().as_any().downcast_ref::<MlDsaPublicKey>();

        let spki = oper.spki().encode(pair.public()).unwrap();
        assert_eq!(spki.algorithm().algorithm().to_string(), oid);
        assert!(spki.algorithm().parameters().is_none());
        let bits = spki.subject_public_key();
        assert_eq!(bits.as_bytes(), original.unwrap().encoding());
        let key = oper.spki().decode(&spki).unwrap();
        assert_eq!(key.as_any().downcast_ref::<MlDsaPublicKey>(), original);

        // The length belongs to the set, and there are no parameters
        let id = spki.algorithm().algorithm().clone();
        let short = SubjectPublicKeyInfo::new(
            AlgorithmIdentifier::new(id.clone()),
            Asn1BitString::from_bytes(&bits.as_bytes()[1..]),
        );
        let with_null = SubjectPublicKeyInfo::new(AlgorithmIdentifier::with_null(id), bits.clone());
        for wrong in [short, with_null] {
            let error = oper.spki().decode(&wrong).err().unwrap();
            assert!(matches!(error, X509Error::InvalidPublicKey), "{oid}");
        }
        let truncated = MlDsaPublicKey::from_encoding(set, vec![0; 32]);
        let error = oper.spki().encode(&truncated).unwrap_err();
        assert!(matches!(error, X509Error::InvalidPublicKey), "{oid}");
    }
}

#[test]
fn an_slh_dsa_public_key_becomes_the_oid_of_its_set_with_the_bare_key_and_reads_back() {
    let oper = DefaultX509OperatorBuilder::default().build();
    let sets = [
        SlhDsaParameters::SHA2_128S,
        SlhDsaParameters::SHA2_128F,
        SlhDsaParameters::SHA2_192S,
        SlhDsaParameters::SHA2_192F,
        SlhDsaParameters::SHA2_256S,
        SlhDsaParameters::SHA2_256F,
        SlhDsaParameters::SHAKE_128S,
        SlhDsaParameters::SHAKE_128F,
        SlhDsaParameters::SHAKE_192S,
        SlhDsaParameters::SHAKE_192F,
        SlhDsaParameters::SHAKE_256S,
        SlhDsaParameters::SHAKE_256F,
    ];
    for (set, arc) in sets.into_iter().zip(20..) {
        let bytes: Vec<u8> = (0..set.public_key_length() as u8).collect();
        let key = SlhDsaPublicKey::from_encoding(set, bytes.clone());

        let spki = oper.spki().encode(&key).unwrap();
        let id = spki.algorithm().algorithm().clone();
        assert_eq!(id.to_string(), format!("2.16.840.1.101.3.4.3.{arc}"));
        assert!(spki.algorithm().parameters().is_none());
        let bits = spki.subject_public_key();
        assert_eq!(bits.as_bytes(), bytes);
        let read = oper.spki().decode(&spki).unwrap();
        assert_eq!(read.as_any().downcast_ref::<SlhDsaPublicKey>(), Some(&key));

        // The length belongs to the set, and there are no parameters
        let short = SubjectPublicKeyInfo::new(
            AlgorithmIdentifier::new(id.clone()),
            Asn1BitString::from_bytes(&bytes[1..]),
        );
        let with_null = SubjectPublicKeyInfo::new(AlgorithmIdentifier::with_null(id), bits.clone());
        for wrong in [short, with_null] {
            let error = oper.spki().decode(&wrong).err().unwrap();
            assert!(matches!(error, X509Error::InvalidPublicKey), "{arc}");
        }
        let truncated = SlhDsaPublicKey::from_encoding(set, bytes[1..].to_vec());
        let error = oper.spki().encode(&truncated).unwrap_err();
        assert!(matches!(error, X509Error::InvalidPublicKey), "{arc}");
    }
}

fn ec_spki(oper: &dyn X509Operator, curve: &str) -> SubjectPublicKeyInfo {
    let mut key_gen = oper.key_pair_generator().get_by_name("EC").unwrap();
    key_gen.init(&EcKeyGenParams::new(curve)).unwrap();
    let pair = key_gen.generate().unwrap();
    oper.spki().encode(pair.public()).unwrap()
}

fn curve_oid(spki: &SubjectPublicKeyInfo) -> String {
    match spki.algorithm().parameters() {
        Some(Asn1Object::Oid(oid)) => oid.to_string(),
        _ => panic!("no named curve"),
    }
}

#[test]
fn an_ec_public_key_becomes_id_ec_public_key_with_its_curve_and_reads_back() {
    let oper = DefaultX509OperatorBuilder::default().build();
    let spki = ec_spki(oper.as_ref(), "P-256");

    assert_eq!(
        spki.algorithm().algorithm().to_string(),
        "1.2.840.10045.2.1"
    );
    assert_eq!(curve_oid(&spki), "1.2.840.10045.3.1.7");
    let point = spki.subject_public_key().as_bytes();
    assert_eq!((point.len(), point[0]), (65, 0x04));

    let key = oper.spki().decode(&spki).unwrap();
    assert_eq!(oper.spki().encode(key.as_ref()).unwrap(), spki);
}

#[test]
fn curves_that_share_a_type_get_their_own_oids() {
    let oper = DefaultX509OperatorBuilder::default().build();
    for (curve, oid) in [
        ("secp112r1", "1.3.132.0.6"),
        ("secp112r2", "1.3.132.0.7"),
        ("brainpoolP256r1", "1.3.36.3.3.2.8.1.1.7"),
        ("sect163k1", "1.3.132.0.1"),
        ("sect163r2", "1.3.132.0.15"),
    ] {
        let spki = ec_spki(oper.as_ref(), curve);
        assert_eq!(curve_oid(&spki), oid, "{curve}");
        let key = oper.spki().decode(&spki).unwrap();
        assert_eq!(oper.spki().encode(key.as_ref()).unwrap(), spki, "{curve}");
    }
}

#[test]
fn an_ec_spki_without_a_named_curve_or_of_an_unknown_one_is_refused() {
    let oper = DefaultX509OperatorBuilder::default().build();
    let point = ec_spki(oper.as_ref(), "P-256")
        .subject_public_key()
        .as_bytes()
        .to_vec();

    let implicit = SubjectPublicKeyInfo::new(
        AlgorithmIdentifier::with_null("1.2.840.10045.2.1".parse().unwrap()),
        Asn1BitString::from_bytes(&point),
    );
    let error = oper.spki().decode(&implicit).err().unwrap();
    assert!(matches!(error, X509Error::InvalidPublicKey));

    let unknown = SubjectPublicKeyInfo::new(
        AlgorithmIdentifier::with_parameters(
            "1.2.840.10045.2.1".parse().unwrap(),
            Asn1Object::Oid("1.2.3.4".parse().unwrap()),
        ),
        Asn1BitString::from_bytes(&point),
    );
    let error = oper.spki().decode(&unknown).err().unwrap();
    assert!(matches!(error, X509Error::UnknownPublicKey));
}
