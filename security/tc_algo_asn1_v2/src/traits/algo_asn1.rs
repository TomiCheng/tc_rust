use crate::cipher::CipherProvider;
use crate::digest::DigestProvider;
use crate::mac::MacProvider;
use crate::pkcs8::Pkcs8Provider;
use crate::signer::SignerProvider;
use crate::spki::SpkiProvider;

// The conversions between tc_algo_v2 and ASN.1, one provider per kind
pub trait AlgoAsn1: Send + Sync {
    fn spki(&self) -> &dyn SpkiProvider;

    fn pkcs8(&self) -> &dyn Pkcs8Provider;

    fn signer(&self) -> &dyn SignerProvider;

    fn digest(&self) -> &dyn DigestProvider;

    fn mac(&self) -> &dyn MacProvider;

    fn cipher(&self) -> &dyn CipherProvider;
}
