use tc_asn1_cmp_v2::{PkiBody, PkiHeader, PkiMessage};
use tc_asn1_v2::{Decode, DecodingOptions, Encode, EncodingOptions};

use crate::CmpError;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GeneralPkiMessage {
    message: PkiMessage,
}

impl From<PkiMessage> for GeneralPkiMessage {
    fn from(message: PkiMessage) -> Self {
        Self { message }
    }
}

impl GeneralPkiMessage {
    pub fn decode(bytes: &[u8]) -> Result<Self, CmpError> {
        let (used, message) =
            PkiMessage::decode_der(bytes, &DecodingOptions::default()).map_err(CmpError::Asn1)?;
        if used != bytes.len() {
            return Err(CmpError::Asn1(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "trailing bytes after ASN.1 value",
            )));
        }
        if message
            .encode_to_vec(&EncodingOptions::DER)
            .map_err(CmpError::Asn1)?
            != bytes
        {
            return Err(CmpError::Invalid("noncanonical CMP DER"));
        }
        Ok(message.into())
    }

    pub fn encode(&self) -> Result<Vec<u8>, CmpError> {
        self.message
            .encode_to_vec(&EncodingOptions::DER)
            .map_err(CmpError::Asn1)
    }

    pub fn header(&self) -> &PkiHeader {
        self.message.header()
    }

    pub fn body(&self) -> &PkiBody {
        self.message.body()
    }

    pub fn has_protection(&self) -> bool {
        self.message.protection().is_some()
    }

    pub fn to_asn1(&self) -> &PkiMessage {
        &self.message
    }

    pub fn into_asn1(self) -> PkiMessage {
        self.message
    }
}
