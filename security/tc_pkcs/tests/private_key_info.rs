use std::any::Any;

use tc_algo::Params;
use tc_algo::generate::KeyPair;
use tc_asn1_pkcs::PrivateKeyInfo;
use tc_asn1::{Asn1Object, Asn1OctetString, Decode, DecodingOptions, Encode, EncodingOptions};
use tc_asn1_x509::alg::AlgorithmIdentifier;
use tc_pkcs::{DefaultPkcsOperatorBuilder, PkcsError, PkcsOperator, PkcsOperatorBuilder};
use tc_x509::operator::params::{
    generate::EcKeyGenParams, generate::RsaKeyGenParams, key::Ed448PrivateKey,
    key::Ed25519PrivateKey, key::RsaKey, key::RsaKeyParams, key::X25519PrivateKey,
};
use tc_x509::{DefaultX509OperatorBuilder, X509Operator, X509OperatorBuilder};

fn x509() -> Box<dyn X509Operator> {
    DefaultX509OperatorBuilder::default().build()
}

fn pair(name: &str, params: Option<&dyn Params>) -> KeyPair {
    let mut key_gen = x509().key_pair_generator().get_by_name(name).unwrap();
    if let Some(params) = params {
        key_gen.init(params).unwrap();
    }
    key_gen.generate().unwrap()
}

// The key read back writes the same PrivateKeyInfo
fn round_trip(oper: &dyn PkcsOperator, key: &dyn Params) -> PrivateKeyInfo {
    let info = oper.private_key_info().encode(key).unwrap();
    let back = oper.private_key_info().decode(&info).unwrap();
    assert_eq!(oper.private_key_info().encode(back.as_ref()).unwrap(), info);
    info
}

#[test]
fn an_rsa_private_key_becomes_rsa_encryption_and_reads_back_with_its_crt_values() {
    let oper = DefaultPkcsOperatorBuilder::default().build();
    // Small, since generating the primes is slow
    let pair = pair("RSA", Some(&RsaKeyGenParams::new(1024)));

    let info = round_trip(oper.as_ref(), pair.private());
    assert_eq!(
        info.algorithm().algorithm().to_string(),
        "1.2.840.113549.1.1.1"
    );
    assert_eq!(info.version(), 0);

    let key = oper.private_key_info().decode(&info).unwrap();
    let key = key.as_any().downcast_ref::<RsaKey>().unwrap();
    assert!(matches!(key, RsaKey::Crt(_)));
    let original = pair.private().as_any().downcast_ref::<RsaKey>().unwrap();
    assert_eq!(key.modulus(), original.modulus());
}

#[test]
fn a_public_key_is_refused() {
    let oper = DefaultPkcsOperatorBuilder::default().build();
    let pair = pair("RSA", Some(&RsaKeyGenParams::new(1024)));

    let error = oper.private_key_info().encode(pair.public()).unwrap_err();
    assert!(matches!(error, PkcsError::NotPrivateKey));
}

#[test]
fn an_x25519_private_key_carries_its_public_key_and_reads_back() {
    let oper = DefaultPkcsOperatorBuilder::default().build();
    let pair = pair("X25519", None);

    let info = round_trip(oper.as_ref(), pair.private());
    assert_eq!(info.algorithm().algorithm().to_string(), "1.3.101.110");
    assert!(info.algorithm().parameters().is_none());
    assert_eq!(info.version(), 1);
    let spki = x509().spki().encode(pair.public()).unwrap();
    assert_eq!(
        info.public_key().unwrap().as_bytes(),
        spki.subject_public_key().as_bytes()
    );
}

#[test]
fn an_x25519_key_is_also_read_bare_and_under_cryptlibs_oid() {
    let oper = DefaultPkcsOperatorBuilder::default().build();
    let k = [7; 32];
    for (oid, octets) in [
        ("1.3.101.110", k.to_vec()),
        (
            "1.3.6.1.4.1.3029.1.5.1",
            Asn1OctetString::new(&k)
                .encode_to_vec(&EncodingOptions::DER)
                .unwrap(),
        ),
    ] {
        let info = PrivateKeyInfo::new(
            AlgorithmIdentifier::new(oid.parse().unwrap()),
            Asn1OctetString::new(&octets),
        );
        let key = oper.private_key_info().decode(&info).unwrap();
        let key = key.as_any().downcast_ref::<X25519PrivateKey>().unwrap();
        assert_eq!(key.k(), &k, "{oid}");
    }
}

// RFC 8410 第 10.3 節的兩個例子：同一把金鑰，第二個多了屬性與公鑰
const RFC_8410_ED25519: [&str; 2] = [
    "302e020100300506032b657004220420d4ee72dbf913584ad5b6d8f1f769f8ad3afe7c28cbf1d4fbe097a88f447558\
     42",
    "3072020101300506032b657004220420d4ee72dbf913584ad5b6d8f1f769f8ad3afe7c28cbf1d4fbe097a88f447558\
     42a01f301d060a2a864886f70d01090914310f0c0d437572646c6520436861697273812100\
     19bf44096984cdfe8541bac167dc3b96c85086aa30b6b6cb0c5c38ad703166e1",
];

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn the_ed25519_keys_of_rfc_8410_read_as_the_same_key_with_the_published_public_key() {
    let oper = DefaultPkcsOperatorBuilder::default().build();
    for text in RFC_8410_ED25519 {
        let der = hex(text);
        let (used, info) = PrivateKeyInfo::decode(&der, &DecodingOptions::default()).unwrap();
        assert_eq!(used, der.len());
        let key = oper.private_key_info().decode(&info).unwrap();
        let key = key.as_any().downcast_ref::<Ed25519PrivateKey>().unwrap();
        assert_eq!(key.k()[..], hex(RFC_8410_ED25519[0])[16..]);
        assert_eq!(
            key.generate_public_key().a()[..],
            hex("19bf44096984cdfe8541bac167dc3b96c85086aa30b6b6cb0c5c38ad703166e1")
        );
    }
}

#[test]
fn an_eddsa_private_key_carries_its_public_key_and_reads_back() {
    let oper = DefaultPkcsOperatorBuilder::default().build();
    for (name, oid) in [("Ed25519", "1.3.101.112"), ("Ed448", "1.3.101.113")] {
        let pair = pair(name, None);
        let info = round_trip(oper.as_ref(), pair.private());
        assert_eq!(info.algorithm().algorithm().to_string(), oid);
        assert!(info.algorithm().parameters().is_none());
        assert_eq!(info.version(), 1);
        let spki = x509().spki().encode(pair.public()).unwrap();
        assert_eq!(
            info.public_key().unwrap().as_bytes(),
            spki.subject_public_key().as_bytes()
        );
    }
}

#[test]
fn an_eddsa_key_of_the_wrong_length_or_without_its_inner_octet_string_is_refused() {
    let oper = DefaultPkcsOperatorBuilder::default().build();
    let wrapped = |k: &[u8]| {
        Asn1OctetString::new(k)
            .encode_to_vec(&EncodingOptions::DER)
            .unwrap()
    };
    let decode = |oid: &str, octets: &[u8]| {
        oper.private_key_info().decode(&PrivateKeyInfo::new(
            AlgorithmIdentifier::new(oid.parse().unwrap()),
            Asn1OctetString::new(octets),
        ))
    };
    for (oid, len) in [("1.3.101.112", 32), ("1.3.101.113", 57)] {
        let k = vec![7; len];
        assert!(decode(oid, &wrapped(&k)).is_ok(), "{oid}");
        assert!(decode(oid, &k).is_err(), "{oid}");
        for wrong in [&k[1..], &[&k[..], &[7]].concat()] {
            let error = decode(oid, &wrapped(wrong)).err().unwrap();
            assert!(matches!(error, PkcsError::InvalidPrivateKey), "{oid}");
        }
    }
    let ed448 = decode("1.3.101.113", &wrapped(&[7; 57])).unwrap();
    let ed448 = ed448.as_any().downcast_ref::<Ed448PrivateKey>().unwrap();
    assert_eq!(ed448.k(), &[7; 57]);
}

#[test]
fn an_ec_private_key_carries_its_curve_and_public_key_and_reads_back() {
    let oper = DefaultPkcsOperatorBuilder::default().build();
    let pair = pair("EC", Some(&EcKeyGenParams::new("P-256") as &dyn Params));

    let info = round_trip(oper.as_ref(), pair.private());
    assert_eq!(
        info.algorithm().algorithm().to_string(),
        "1.2.840.10045.2.1"
    );
    assert!(matches!(
        info.algorithm().parameters(),
        Some(Asn1Object::Oid(curve)) if curve.to_string() == "1.2.840.10045.3.1.7"
    ));
}

#[test]
fn an_ec_key_without_a_named_curve_is_invalid() {
    let oper = DefaultPkcsOperatorBuilder::default().build();
    let pair = pair("EC", Some(&EcKeyGenParams::new("P-256") as &dyn Params));
    let info = oper.private_key_info().encode(pair.private()).unwrap();

    let implicit = PrivateKeyInfo::new(
        AlgorithmIdentifier::with_null("1.2.840.10045.2.1".parse().unwrap()),
        info.private_key().clone(),
    );
    let error = oper.private_key_info().decode(&implicit).err().unwrap();
    assert!(matches!(error, PkcsError::InvalidPrivateKey));
}

struct OtherKey;

impl Params for OtherKey {
    fn as_any(&self) -> &dyn Any {
        self
    }
}

#[test]
fn a_key_or_an_algorithm_no_row_knows_is_unknown() {
    let oper = DefaultPkcsOperatorBuilder::default().build();
    let error = oper.private_key_info().encode(&OtherKey).unwrap_err();
    assert!(matches!(error, PkcsError::UnknownPrivateKey));

    let info = PrivateKeyInfo::new(
        AlgorithmIdentifier::new("1.2.3".parse().unwrap()),
        Asn1OctetString::new(&[0]),
    );
    let error = oper.private_key_info().decode(&info).err().unwrap();
    assert!(matches!(error, PkcsError::UnknownPrivateKey));
}
