use std::sync::{Arc, LazyLock};

use chrono::{DateTime, Utc};
use tc_algo::Params;
use tc_algo::params::generate::{EcKeyGenParams, RsaKeyGenParams};
use tc_asn1_x509::cert::SubjectPublicKeyInfo;
use tc_asn1_x509::ext::{BasicConstraints, Extension};
use tc_pkix::TrustAnchor;
use tc_tls::{PkixCertificateVerifier, TlsCredentials, TlsCrypto};
use tc_x509::cert::{X509Certificate, X509V3CertificateGenerator};

use crate::{crypto, reset_random};

pub const HOST: &str = "server.example";

pub struct Identities {
    pub crypto: TlsCrypto,
    pub ca: X509Certificate,
    pub ca_key: Arc<dyn Params>,
    pub ed25519: TlsCredentials,
    pub p256: TlsCredentials,
    pub rsa: TlsCredentials,
    pub raw: TlsCredentials,
    pub raw_key: SubjectPublicKeyInfo,
}

fn date(seconds: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(seconds, 0).unwrap()
}

// 有效期間是固定的，每次產生的憑證才會一模一樣
pub fn issue(
    crypto: &TlsCrypto,
    signer: &Arc<dyn Params>,
    subject: &str,
    public: &dyn Params,
    extensions: Vec<Extension>,
) -> Option<X509Certificate> {
    let mut generator = X509V3CertificateGenerator::new();
    generator.set_serial_number(7.into()).ok()?;
    generator.set_issuer_by_str("CN=Test CA").ok()?;
    generator.set_subject_by_str(subject).ok()?;
    generator
        .set_validity_by_datetime(date(1_600_000_000), date(2_500_000_000))
        .ok()?;
    generator.set_subject_public_key_info(crypto.x509().spki().encode(public).ok()?);
    for extension in extensions {
        generator.add_extension(extension).ok()?;
    }
    let factory = crypto.x509().signature_factory("Ed25519", signer.clone());
    generator.generate(&*factory.ok()?).ok()
}

impl Identities {
    fn new() -> Self {
        reset_random(1);
        let crypto = crypto();
        let generators = crypto.algo().key_pair_generator();
        let ed25519 = || generators.generate_by_name("Ed25519").unwrap().into_parts();

        let (public, private) = ed25519();
        let ca_key: Arc<dyn Params> = private.into();
        let constraints = BasicConstraints::ca(None);
        let constraints = Extension::with_value(
            "2.5.29.19".parse::<tc_asn1::Asn1Oid>().unwrap(),
            true,
            &constraints,
        )
        .unwrap();
        let ca = issue(&crypto, &ca_key, "CN=Test CA", &*public, vec![constraints]).unwrap();

        let server = |(public, private): (Box<dyn Params>, Box<dyn Params>)| {
            let mut generator = X509V3CertificateGenerator::new();
            generator.add_subject_alt_name_dns(&[HOST]).unwrap();
            generator.set_serial_number(7.into()).unwrap();
            generator.set_issuer_by_str("CN=Test CA").unwrap();
            generator.set_subject_by_str("CN=server").unwrap();
            generator
                .set_validity_by_datetime(date(1_600_000_000), date(2_500_000_000))
                .unwrap();
            generator.set_subject_public_key_info(crypto.x509().spki().encode(&*public).unwrap());
            let factory = crypto.x509().signature_factory("Ed25519", ca_key.clone());
            let certificate = generator.generate(&*factory.unwrap()).unwrap();
            TlsCredentials::new(vec![certificate], private.into())
        };
        let p256 = generators.generate_by_name_with("EC", &EcKeyGenParams::new("secp256r1"));
        let rsa = generators.generate_by_name_with("RSA", &RsaKeyGenParams::new(2048));
        let (raw_public, raw_private) = ed25519();
        let raw_key = crypto.x509().spki().encode(&*raw_public).unwrap();
        Self {
            ed25519: server(ed25519()),
            p256: server(p256.unwrap().into_parts()),
            rsa: server(rsa.unwrap().into_parts()),
            raw: TlsCredentials::from_raw_public_key(raw_key.clone(), raw_private.into()),
            raw_key,
            ca,
            ca_key,
            crypto: crypto.clone(),
        }
    }

    pub fn verifier(&self) -> Arc<PkixCertificateVerifier> {
        let anchor = TrustAnchor::from_certificate(self.ca.clone());
        Arc::new(PkixCertificateVerifier::new(
            self.crypto.clone(),
            vec![anchor],
        ))
    }
}

pub static IDENTITIES: LazyLock<Identities> = LazyLock::new(Identities::new);
