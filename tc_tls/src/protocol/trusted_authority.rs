use std::io::{self, Read, Write};

use tc_asn1::{Decode, DecodingOptions, Encode, EncodingOptions};
use tc_asn1_x500::Name;

use super::IdentifierType;
use crate::{TlsRead, TlsWrite};

/// One trusted CA identifier in the trusted_ca_keys extension (RFC 6066, Section 6).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TrustedAuthority {
    PreAgreed,
    KeySha1Hash([u8; 20]),
    X509Name(Name),
    CertSha1Hash([u8; 20]),
}

impl TrustedAuthority {
    /// Returns the wire identifier type associated with this entry.
    ///
    /// 常數時間。
    pub const fn identifier_type(&self) -> IdentifierType {
        match self {
            Self::PreAgreed => IdentifierType::PreAgreed,
            Self::KeySha1Hash(_) => IdentifierType::KeySha1Hash,
            Self::X509Name(_) => IdentifierType::X509Name,
            Self::CertSha1Hash(_) => IdentifierType::CertSha1Hash,
        }
    }
}

impl TlsWrite for TrustedAuthority {
    fn encode<W: Write>(&self, writer: &mut W) -> io::Result<()> {
        match self {
            Self::PreAgreed => self.identifier_type().encode(writer),
            Self::KeySha1Hash(hash) | Self::CertSha1Hash(hash) => {
                self.identifier_type().encode(writer)?;
                writer.write_all(hash)
            }
            Self::X509Name(name) => {
                let length =
                    u16::try_from(name.encoded_len(&EncodingOptions::DER)).map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "X.509 name exceeds 65535 bytes",
                        )
                    })?;
                let der = name
                    .encode_to_vec(&EncodingOptions::DER)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
                self.identifier_type().encode(writer)?;
                writer.write_all(&length.to_be_bytes())?;
                writer.write_all(&der)
            }
        }
    }
}

impl TlsRead for TrustedAuthority {
    fn decode<R: Read>(reader: &mut R) -> io::Result<Self> {
        let identifier_type = IdentifierType::decode(reader)?;
        match identifier_type {
            IdentifierType::PreAgreed => Ok(Self::PreAgreed),
            IdentifierType::KeySha1Hash | IdentifierType::CertSha1Hash => {
                let mut hash = [0; 20];
                reader.read_exact(&mut hash)?;
                if identifier_type == IdentifierType::KeySha1Hash {
                    Ok(Self::KeySha1Hash(hash))
                } else {
                    Ok(Self::CertSha1Hash(hash))
                }
            }
            IdentifierType::X509Name => {
                let mut length = [0; 2];
                reader.read_exact(&mut length)?;
                let mut der = vec![0; usize::from(u16::from_be_bytes(length))];
                reader.read_exact(&mut der)?;
                let (used, name) = Name::decode_der(&der, &DecodingOptions::default())
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
                if used != der.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "trailing bytes in X.509 name",
                    ));
                }
                Ok(Self::X509Name(name))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_each_identifier_type() -> io::Result<()> {
        for (authority, expected) in [
            (TrustedAuthority::PreAgreed, vec![0]),
            (
                TrustedAuthority::KeySha1Hash([0xAA; 20]),
                [&[1][..], &[0xAA; 20]].concat(),
            ),
            (
                TrustedAuthority::X509Name(Name::new(Vec::new())),
                vec![2, 0, 2, 0x30, 0],
            ),
            (
                TrustedAuthority::CertSha1Hash([0xBB; 20]),
                [&[3][..], &[0xBB; 20]].concat(),
            ),
        ] {
            let mut bytes = Vec::new();
            authority.encode(&mut bytes)?;
            assert_eq!(bytes, expected);
            bytes.push(0xFF);
            let mut input = bytes.as_slice();
            assert_eq!(TrustedAuthority::decode(&mut input)?, authority);
            assert_eq!(input, &[0xFF]);
        }
        Ok(())
    }

    #[test]
    fn rejects_non_der_or_trailing_bytes_in_x509_names() {
        for mut input in [&[2, 0, 3, 0x30, 0x81, 0][..], &[2, 0, 3, 0x30, 0, 0][..]] {
            assert_eq!(
                TrustedAuthority::decode(&mut input).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }
}
