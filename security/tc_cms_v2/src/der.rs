use tc_asn1_v2::{Decode, DecodingOptions, Encode, EncodingOptions};

use crate::CmsError;

// bytes 裡剛好一個結構，後面沒有東西
pub(crate) fn decode_all<T: Decode>(bytes: &[u8]) -> Result<T, CmsError> {
    let (used, value) = T::decode(bytes, &DecodingOptions::default()).map_err(CmsError::Asn1)?;
    if used != bytes.len() {
        return Err(CmsError::Asn1(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "trailing bytes after ASN.1 value",
        )));
    }
    Ok(value)
}

// 以 DER 重新編碼後照 U 解讀，例如把結構轉成 Asn1Object 或 Asn1Any
pub(crate) fn convert<T: Encode, U: Decode>(value: &T) -> Result<U, CmsError> {
    decode_all(
        &value
            .encode_to_vec(&EncodingOptions::DER)
            .map_err(CmsError::Asn1)?,
    )
}

// eContent 的 OCTET STRING，BER 分段的（constructed，0x24）也接受，各段依序串起來。
pub(crate) fn octets(any: &tc_asn1_v2::Asn1Any) -> Result<Vec<u8>, CmsError> {
    use std::io::Read;
    use tc_asn1_v2::Asn1Reader;
    use tc_asn1_v2::io::Asn1OctetReader;

    let mut reader = Asn1Reader::new(any.raw(), DecodingOptions::default());
    reader.read().map_err(CmsError::Asn1)?;
    let mut octets = Asn1OctetReader::with_reader(&mut reader);
    octets.init().map_err(CmsError::Asn1)?;
    let mut out = Vec::new();
    octets.read_to_end(&mut out).map_err(CmsError::Asn1)?;
    Ok(out)
}
