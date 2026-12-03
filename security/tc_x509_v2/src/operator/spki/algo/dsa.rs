use tc_algo_v2::Params;
use tc_algo_v2::params::key::{DsaParameters, DsaPublicKey};
use tc_asn1_v2::{
    Asn1BitString, Asn1Integer, Asn1Object, Decode, DecodingOptions, Encode, EncodingOptions,
    NamedOid,
};
use tc_asn1_x509_v2::alg::{AlgorithmIdentifier, DsaParameter};
use tc_asn1_x509_v2::cert::SubjectPublicKeyInfo;
use tc_bigint::{ArrayEncoding, PaddedBigUint};

use crate::operator::spki::SpkiEntry;
use crate::{DefaultX509OperatorContext, X509Error};

// id-dsa of RFC 3279
const ID_DSA: NamedOid = NamedOid::new(
    &[0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x01],
    "1.2.840.10040.4.1",
    "id-dsa",
);

// The row of DSA, which knows a DsaPublicKey
pub(super) fn dsa(_context: &DefaultX509OperatorContext) -> Vec<Box<dyn SpkiEntry>> {
    vec![Box::new(Dsa)]
}

struct Dsa;

impl SpkiEntry for Dsa {
    // id-dsa with the Dss-Parms p, q and g, and y as an INTEGER in the BIT STRING, as RFC 3279 and
    // Bouncy Castle's SubjectPublicKeyInfoFactory write it
    fn encode(&self, key: &dyn Params) -> Option<Result<SubjectPublicKeyInfo, X509Error>> {
        let key = key.as_any().downcast_ref::<DsaPublicKey>()?;
        Some(spki(key))
    }

    // A key whose parameters are absent inherits them from its issuer, as RFC 3279 allows; the
    // SPKI alone does not have them, so it is InvalidPublicKey here, as Bouncy Castle's
    // PublicKeyFactory gives a key without parameters that cannot verify on its own
    fn decode(&self, spki: &SubjectPublicKeyInfo) -> Option<Result<Box<dyn Params>, X509Error>> {
        if ID_DSA != *spki.algorithm().algorithm() {
            return None;
        }
        Some(key(spki))
    }
}

fn spki(key: &DsaPublicKey) -> Result<SubjectPublicKeyInfo, X509Error> {
    let params = key.params();
    let parameter = DsaParameter::new(
        integer(params.p()),
        integer(params.q()),
        integer(params.g()),
    );
    let der = parameter
        .encode_to_vec(&EncodingOptions::DER)
        .map_err(X509Error::Asn1)?;
    let (_, object) =
        Asn1Object::decode(&der, &DecodingOptions::default()).map_err(X509Error::Asn1)?;
    let y = integer(key.y())
        .encode_to_vec(&EncodingOptions::DER)
        .map_err(X509Error::Asn1)?;
    Ok(SubjectPublicKeyInfo::new(
        AlgorithmIdentifier::with_parameters(ID_DSA.oid(), object),
        Asn1BitString::from_bytes(&y),
    ))
}

fn key(spki: &SubjectPublicKeyInfo) -> Result<Box<dyn Params>, X509Error> {
    let Some(parameters) = spki.algorithm().parameters() else {
        return Err(X509Error::InvalidPublicKey);
    };
    let der = parameters
        .encode_to_vec(&EncodingOptions::DER)
        .map_err(X509Error::Asn1)?;
    let (_, parameter) =
        DsaParameter::decode(&der, &DecodingOptions::default()).map_err(X509Error::Asn1)?;
    let bits = spki.subject_public_key();
    if bits.unused_bits() != 0 {
        return Err(X509Error::InvalidPublicKey);
    }
    let (used, y) = Asn1Integer::decode(bits.as_bytes(), &DecodingOptions::default())
        .map_err(X509Error::Asn1)?;
    if used != bits.as_bytes().len() {
        return Err(X509Error::InvalidPublicKey);
    }
    let width = parameter
        .p()
        .as_unsigned_bytes()
        .map_err(X509Error::Asn1)?
        .len();
    let params = DsaParameters::new(
        padded(parameter.p(), width)?,
        padded(parameter.q(), width)?,
        padded(parameter.g(), width)?,
    );
    Ok(Box::new(DsaPublicKey::new(padded(&y, width)?, params)))
}

fn integer(value: &PaddedBigUint) -> Asn1Integer {
    Asn1Integer::from_unsigned_bytes(&ArrayEncoding::<u8>::to_be(value))
}

fn padded(value: &Asn1Integer, width: usize) -> Result<PaddedBigUint, X509Error> {
    let bytes = value.as_unsigned_bytes().map_err(X509Error::Asn1)?;
    let mut buffer = vec![0; width.max(bytes.len())];
    let start = buffer.len() - bytes.len();
    buffer[start..].copy_from_slice(bytes);
    let Ok(value) = PaddedBigUint::from_be(&buffer[..]);
    Ok(value)
}
