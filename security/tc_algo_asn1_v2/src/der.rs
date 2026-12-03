use tc_asn1_v2::{Decode, DecodingOptions};

use crate::AlgoAsn1Error;

// The structure `bytes` hold, with nothing after it
pub(crate) fn decode_all<T: Decode>(bytes: &[u8]) -> Result<T, AlgoAsn1Error> {
    let (used, value) = T::decode(bytes, &DecodingOptions::default())?;
    if used != bytes.len() {
        return Err(AlgoAsn1Error::Asn1(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "trailing bytes after ASN.1 value",
        )));
    }
    Ok(value)
}
