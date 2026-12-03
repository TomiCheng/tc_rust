use std::sync::Arc;

use tc_asn1_v2::{Asn1BitString, Decode, DecodingOptions, Encode, EncodingOptions};
use tc_asn1_x509_v2::alg::AlgorithmIdentifier;
use tc_x509_v2::operator::{signer::SignatureFactory, verifier::VerifierFactoryProvider};
use tc_x509_v2::{X509Operator, cert::X509Certificate};

use crate::OcspError;

pub(crate) fn der<T: Decode + Encode>(bytes: &[u8]) -> Result<T, OcspError> {
    let (used, value) =
        T::decode_der(bytes, &DecodingOptions::default()).map_err(OcspError::Asn1)?;
    if used != bytes.len() {
        return Err(OcspError::Asn1(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "trailing bytes after ASN.1 value",
        )));
    }
    if value
        .encode_to_vec(&EncodingOptions::DER)
        .map_err(OcspError::Asn1)?
        != bytes
    {
        return Err(OcspError::Malformed("noncanonical DER"));
    }
    Ok(value)
}

pub(crate) fn sign(
    value: &impl Encode,
    factory: &dyn SignatureFactory,
) -> Result<Asn1BitString, OcspError> {
    let mut calculator = factory.create_calculator()?;
    calculator.write_all(
        &value
            .encode_to_vec(&EncodingOptions::DER)
            .map_err(OcspError::Asn1)?,
    )?;
    Ok(Asn1BitString::from_bytes(&calculator.result().collect()?))
}

pub(crate) fn verify(
    value: &impl Encode,
    algorithm: &AlgorithmIdentifier,
    signature: &Asn1BitString,
    provider: &dyn VerifierFactoryProvider,
) -> Result<(), OcspError> {
    if signature.unused_bits() != 0 {
        return Err(OcspError::Malformed("signature must be octet aligned"));
    }
    let factory = provider.create_verifier_factory(algorithm)?;
    let mut calculator = factory.create_calculator()?;
    calculator.write_all(
        &value
            .encode_to_vec(&EncodingOptions::DER)
            .map_err(OcspError::Asn1)?,
    )?;
    if !calculator.result().is_verified(signature.as_bytes())? {
        return Err(OcspError::InvalidSignature);
    }
    Ok(())
}

pub(crate) fn verifier(
    x509: &dyn X509Operator,
    cert: &X509Certificate,
) -> Result<Box<dyn VerifierFactoryProvider>, OcspError> {
    let key = x509.spki().decode(cert.subject_public_key_info())?;
    Ok(x509.verifier_factory_provider(Arc::from(key)))
}
