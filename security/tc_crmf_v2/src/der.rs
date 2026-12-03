use tc_asn1_v2::{Decode, DecodingOptions, Encode, EncodingOptions};

use crate::CrmfError;

pub(crate) fn decode<T: Decode + Encode>(bytes: &[u8]) -> Result<T, CrmfError> {
    let (used, value) =
        T::decode_der(bytes, &DecodingOptions::default()).map_err(CrmfError::Asn1)?;
    if used != bytes.len() {
        return Err(CrmfError::Asn1(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "trailing bytes after ASN.1 value",
        )));
    }
    if value
        .encode_to_vec(&EncodingOptions::DER)
        .map_err(CrmfError::Asn1)?
        != bytes
    {
        return Err(CrmfError::Invalid("noncanonical CRMF DER"));
    }
    Ok(value)
}

pub(crate) fn convert<T: Decode + Encode>(value: &(impl Encode + ?Sized)) -> Result<T, CrmfError> {
    decode(
        &value
            .encode_to_vec(&EncodingOptions::DER)
            .map_err(CrmfError::Asn1)?,
    )
}
