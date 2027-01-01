use std::io::{self, Read, Write};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, LazyLock};
use std::thread;
use std::time::Duration;

use tc_algo::Params;
use tc_algo::generate::KeyPair;
use tc_algo::params::generate::{
    EcKeyGenParams, MlDsaParameters, RsaKeyGenParams, SlhDsaParameters,
};
use tc_asn1::Asn1OctetString;
use tc_asn1_x509::cert::SubjectPublicKeyInfo;
use tc_asn1_x509::ext::{BasicConstraints, ExtendedKeyUsage, Extension, KeyPurposeId};
use tc_asn1_x509::name::{GeneralName, GeneralNames};
use tc_pkix::TrustAnchor;
use tc_tls::protocol::AlertDescription;
use tc_tls::{
    PkixCertificateVerifier, ProtocolVersion, TlsClientParams, TlsCredentials, TlsCrypto, TlsError,
    TlsServerParams, TlsSettings, TlsStream,
};
use tc_x509::cert::{X509Certificate, X509V3CertificateGenerator};

pub const HOST: &str = "server.example";
const CLIENT: &str = "client.example";

type Tamper = Box<dyn FnMut(Vec<u8>) -> Vec<u8> + Send>;

// 記憶體裡的雙向管線；一端丟棄之後，另一端讀到結尾
pub struct Pipe {
    sender: Sender<Vec<u8>>,
    receiver: Receiver<Vec<u8>>,
    buffered: Vec<u8>,
    tamper: Option<Tamper>,
    // 竄改長度會讓兩邊互等，不能無限等下去
    pub timeout: Duration,
}

impl Pipe {
    pub fn pair() -> (Self, Self) {
        let (left, right) = (channel(), channel());
        let pipe = |sender, receiver| Self {
            sender,
            receiver,
            buffered: Vec::new(),
            tamper: None,
            timeout: Duration::from_secs(60),
        };
        (pipe(left.0, right.1), pipe(right.0, left.1))
    }

    // 每次送出之前先經過這個函式
    pub fn tamper(mut self, tamper: impl FnMut(Vec<u8>) -> Vec<u8> + Send + 'static) -> Self {
        self.set_tamper(tamper);
        self
    }

    pub fn set_tamper(&mut self, tamper: impl FnMut(Vec<u8>) -> Vec<u8> + Send + 'static) {
        self.tamper = Some(Box::new(tamper));
    }
}

impl Read for Pipe {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.buffered.is_empty() {
            match self.receiver.recv_timeout(self.timeout) {
                Ok(bytes) => self.buffered = bytes,
                Err(RecvTimeoutError::Disconnected) => return Ok(0),
                Err(RecvTimeoutError::Timeout) => return Err(io::ErrorKind::TimedOut.into()),
            }
        }
        let len = buf.len().min(self.buffered.len());
        buf[..len].copy_from_slice(&self.buffered[..len]);
        self.buffered.drain(..len);
        Ok(len)
    }
}

impl Write for Pipe {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut bytes = buf.to_vec();
        if let Some(tamper) = &mut self.tamper {
            bytes = tamper(bytes);
        }
        self.sender
            .send(bytes)
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Key {
    Ec(&'static str),
    Ed25519,
    Ed448,
    MlDsa(MlDsaParameters),
    SlhDsa(SlhDsaParameters),
    Rsa,
    #[cfg(feature = "legacy")]
    Dsa,
}

fn generate(crypto: &TlsCrypto, key: Key) -> KeyPair {
    let generators = crypto.algo().key_pair_generator();
    match key {
        Key::Ec(curve) => generators.generate_by_name_with("EC", &EcKeyGenParams::new(curve)),
        Key::Ed25519 => generators.generate_by_name("Ed25519"),
        Key::Ed448 => generators.generate_by_name("Ed448"),
        Key::MlDsa(set) => generators.generate_by_name_with("ML-DSA", &set),
        Key::SlhDsa(set) => generators.generate_by_name_with("SLH-DSA", &set),
        Key::Rsa => generators.generate_by_name_with("RSA", &RsaKeyGenParams::new(2048)),
        #[cfg(feature = "legacy")]
        Key::Dsa => generators.generate_by_name_with("DSA", &crate::legacy::dsa_domain()),
    }
    .unwrap()
}

pub struct Ca {
    pub crypto: TlsCrypto,
    pub certificate: X509Certificate,
    pub key: Arc<dyn Params>,
    signature: &'static str,
}

pub static CA: LazyLock<Ca> = LazyLock::new(Ca::new);
// 產生 RSA 金鑰很慢，共用一份
static RSA: LazyLock<TlsCredentials> =
    LazyLock::new(|| CA.issue(Key::Rsa, HOST, KeyPurposeId::SERVER_AUTH.into()));
static RSA_CLIENT: LazyLock<TlsCredentials> =
    LazyLock::new(|| CA.issue(Key::Rsa, CLIENT, KeyPurposeId::CLIENT_AUTH.into()));

impl Ca {
    pub fn new() -> Self {
        Self::with_key(Key::Ec("secp256r1"), "SHA-256withECDSA")
    }

    pub fn with_key(key: Key, signature: &'static str) -> Self {
        let crypto = TlsCrypto::default();
        let (public, private) = generate(&crypto, key).into_parts();
        let key: Arc<dyn Params> = private.into();
        let mut generator = X509V3CertificateGenerator::new();
        generator.set_issuer_by_str("CN=Test CA").unwrap();
        generator.set_subject_by_str("CN=Test CA").unwrap();
        generator.set_validity_days(30).unwrap();
        let spki = crypto.x509().spki().encode(public.as_ref()).unwrap();
        generator.set_subject_public_key_info(spki);
        generator
            .add_basic_constraints(BasicConstraints::ca(None))
            .unwrap();
        let factory = crypto
            .x509()
            .signature_factory(signature, key.clone())
            .unwrap();
        Self {
            certificate: generator.generate(factory.as_ref()).unwrap(),
            crypto,
            key,
            signature,
        }
    }

    pub fn issue(&self, key: Key, name: &str, purpose: tc_asn1::Asn1Oid) -> TlsCredentials {
        self.issue_with(key, name, purpose, None)
    }

    pub fn issue_with(
        &self,
        key: Key,
        name: &str,
        purpose: tc_asn1::Asn1Oid,
        extension: Option<Extension>,
    ) -> TlsCredentials {
        let (public, private) = generate(&self.crypto, key).into_parts();
        let certificate = self.certify(&*public, name, purpose, extension);
        TlsCredentials::new(vec![certificate], private.into())
    }

    // 一併給出私鑰，讓它簽別的東西
    pub fn issue_with_key(
        &self,
        name: &str,
        purpose: tc_asn1::Asn1Oid,
    ) -> (X509Certificate, Arc<dyn Params>) {
        let (public, private) = generate(&self.crypto, Key::Ec("secp256r1")).into_parts();
        (self.certify(&*public, name, purpose, None), private.into())
    }

    fn certify(
        &self,
        public: &dyn Params,
        name: &str,
        purpose: tc_asn1::Asn1Oid,
        extension: Option<Extension>,
    ) -> X509Certificate {
        let x509 = self.crypto.x509();
        let mut generator = X509V3CertificateGenerator::new();
        generator.set_issuer_by_str("CN=Test CA").unwrap();
        generator.set_subject_by_str(&format!("CN={name}")).unwrap();
        generator.set_validity_days(30).unwrap();
        generator.set_subject_public_key_info(x509.spki().encode(public).unwrap());
        if name.parse::<std::net::IpAddr>().is_ok() {
            let octets: Vec<u8> = name.split('.').map(|part| part.parse().unwrap()).collect();
            let name = GeneralName::IpAddress(Asn1OctetString::new(&octets));
            generator
                .add_subject_alt_name(GeneralNames::new(vec![name]).unwrap())
                .unwrap();
        } else {
            generator.add_subject_alt_name_dns(&[name]).unwrap();
        }
        let usage = ExtendedKeyUsage::new(vec![purpose]).unwrap();
        generator
            .add_extension(
                Extension::with_value(
                    "2.5.29.37".parse::<tc_asn1::Asn1Oid>().unwrap(),
                    false,
                    &usage,
                )
                .unwrap(),
            )
            .unwrap();
        if let Some(extension) = extension {
            generator.add_extension(extension).unwrap();
        }
        let factory = x509
            .signature_factory(self.signature, self.key.clone())
            .unwrap();
        generator.generate(factory.as_ref()).unwrap()
    }

    pub fn server(&self, key: Key) -> TlsCredentials {
        if key == Key::Rsa {
            return RSA.clone();
        }
        self.issue(key, HOST, KeyPurposeId::SERVER_AUTH.into())
    }

    pub fn client(&self, key: Key) -> TlsCredentials {
        if key == Key::Rsa {
            return RSA_CLIENT.clone();
        }
        self.issue(key, CLIENT, KeyPurposeId::CLIENT_AUTH.into())
    }

    pub fn verifier(&self) -> Arc<PkixCertificateVerifier> {
        Arc::new(self.pkix_verifier())
    }

    pub fn pkix_verifier(&self) -> PkixCertificateVerifier {
        let anchor = TrustAnchor::from_certificate(self.certificate.clone());
        PkixCertificateVerifier::new(self.crypto.clone(), vec![anchor])
    }
}

// 只有公鑰的身分，與對方要信任的那把公鑰
pub fn raw(key: Key) -> (TlsCredentials, SubjectPublicKeyInfo) {
    let crypto = TlsCrypto::default();
    let (public, private) = generate(&crypto, key).into_parts();
    let spki = crypto.x509().spki().encode(public.as_ref()).unwrap();
    let credentials = TlsCredentials::from_raw_public_key(spki.clone(), private.into());
    (credentials, spki)
}

pub fn client_params() -> TlsClientParams {
    TlsClientParams::new(HOST, CA.verifier())
}

pub fn server_params(key: Key) -> TlsServerParams {
    TlsServerParams::new(vec![CA.server(key)])
}

pub fn only(version: ProtocolVersion) -> TlsSettings {
    TlsSettings::default().with_versions(vec![version])
}

pub type Attempt = Result<TlsStream<Pipe>, TlsError>;

pub fn handshake_over(
    pipes: (Pipe, Pipe),
    client: &TlsClientParams,
    server: &TlsServerParams,
) -> (Attempt, Attempt) {
    let (left, right) = pipes;
    thread::scope(|scope| {
        let server = scope.spawn(|| TlsStream::accept(right, server));
        let client = TlsStream::connect(left, client);
        (client, server.join().unwrap())
    })
}

pub fn handshake(client: &TlsClientParams, server: &TlsServerParams) -> (Attempt, Attempt) {
    handshake_over(Pipe::pair(), client, server)
}

pub fn connected(
    client: &TlsClientParams,
    server: &TlsServerParams,
) -> (TlsStream<Pipe>, TlsStream<Pipe>) {
    let (client, server) = handshake(client, server);
    (client.unwrap(), server.unwrap())
}

// 兩個方向都送得到，並且正常結束
pub fn exchange(client: &mut TlsStream<Pipe>, server: &mut TlsStream<Pipe>) {
    let mut buffer = [0; 4];
    client.write_all(b"ping").unwrap();
    server.read_exact(&mut buffer).unwrap();
    assert_eq!(&buffer, b"ping");
    server.write_all(b"pong").unwrap();
    client.read_exact(&mut buffer).unwrap();
    assert_eq!(&buffer, b"pong");
    client.close().unwrap();
    assert_eq!(server.read(&mut buffer).unwrap(), 0);
    server.close().unwrap();
    assert_eq!(client.read(&mut buffer).unwrap(), 0);
}

pub fn sent_alert<T>(result: Result<T, TlsError>) -> AlertDescription {
    match result {
        Err(TlsError::FatalAlert { description, .. }) => description,
        Err(error) => panic!("unexpected error: {error:?}"),
        Ok(_) => panic!("the handshake succeeded"),
    }
}

pub fn received_alert<T>(result: Result<T, TlsError>) -> AlertDescription {
    match result {
        Err(TlsError::FatalAlertReceived(description)) => description,
        Err(error) => panic!("unexpected error: {error:?}"),
        Ok(_) => panic!("the handshake succeeded"),
    }
}
