use std::sync::Arc;

use tc_asn1::{Asn1OctetString, Decode, DecodingOptions, Encode, EncodingOptions};
use tc_bigint::{ArrayEncoding, PaddedBigUint};
use tc_dsa::{DsaDigestSigner, DsaEncoding, DsaEncodingError, RandomDsaKCalculator};
use tc_dstu4145::Dstu4145Signer;
use tc_ec_key::{EcPrivateKey, EcPublicKey};
use tc_f2m_curve::F2mCtCurve;
use tc_gost3411::Gost3411Digest;

use super::row::{Row, keyed};
use crate::signer::SignerEntry;
use crate::{AlgoError, DefaultAlgoContext, ErrorKind};

type Curve = &'static F2mCtCurve;
type Rand = fn() -> Box<dyn rand_core::CryptoRng>;

// The rows of DSTU 4145 over GOST R 34.11-94, with the names, aliases and OIDs of Bouncy Castle's
// Signature.DSTU4145 and DSTU4145LE in Java, as Bouncy Castle C# has none: the signature is s ‖ r in
// an OCTET STRING, big-endian, or with all its bytes reversed. Each takes an EcPrivateKey to sign and
// an EcPublicKey to verify, on a curve of the DSTU 4145 key pair generator, and draws e at random
pub(super) fn dstu4145(context: &DefaultAlgoContext) -> Vec<Box<dyn SignerEntry>> {
    let rand: Rand = context.rand();
    let rows: [(&str, &[&str], &str, bool); 2] = [
        (
            "DSTU4145",
            &[
                "DSTU-4145",
                "DSTU-4145-2002",
                "GOST3411WITHDSTU4145",
                "GOST3411/DSTU4145",
            ],
            "1.2.804.2.1.1.1.1.3.1.1.1.1",
            false,
        ),
        (
            "DSTU4145LE",
            &["GOST3411WITHDSTU4145LE", "GOST3411/DSTU4145LE"],
            "1.2.804.2.1.1.1.1.3.1.1",
            true,
        ),
    ];
    rows.into_iter()
        .map(
            |(name, aliases, oid, little_endian)| -> Box<dyn SignerEntry> {
                Box::new(Row::new(
                    name.to_string(),
                    aliases.iter().map(|alias| alias.to_string()).collect(),
                    &[oid],
                    Arc::new(move |params| {
                        let signer = || {
                            DsaDigestSigner::with_encoding(
                                Dstu4145Signer::<Curve, _>::new(RandomDsaKCalculator::new(rand())),
                                Gost3411Digest::with_s_box(s_box()),
                                Dstu4145Encoding { little_endian },
                            )
                        };
                        let params = params.as_any();
                        if let Some(key) = params.downcast_ref::<EcPrivateKey<Curve>>() {
                            return keyed(signer(), key);
                        }
                        let key = params
                            .downcast_ref::<EcPublicKey<Curve>>()
                            .ok_or(AlgoError::new(ErrorKind::InvalidParams))?;
                        keyed(signer(), key)
                    }),
                ))
            },
        )
        .collect()
}

// The DKE of DSTU 4145, Bouncy Castle's DSTU4145Params.DEFAULT_DKE: the S-box of GOST 28147-89 in
// nibbles, two to a byte. Bouncy Castle in Java takes it for every key it signs with, and for every
// public key but its own, which may carry another; these keys carry none
const DKE: [u8; 64] = [
    0xa9, 0xd6, 0xeb, 0x45, 0xf1, 0x3c, 0x70, 0x82, 0x80, 0xc4, 0x96, 0x7b, 0x23, 0x1f, 0x5e, 0xad,
    0xf6, 0x58, 0xeb, 0xa4, 0xc0, 0x37, 0x29, 0x1d, 0x38, 0xd9, 0x6b, 0xf0, 0x25, 0xca, 0x4e, 0x17,
    0xf8, 0xe9, 0x72, 0x0d, 0xc6, 0x15, 0xb4, 0x3a, 0x28, 0x97, 0x5f, 0x0b, 0xc1, 0xde, 0xa3, 0x64,
    0x38, 0xb5, 0x64, 0xea, 0x2c, 0x17, 0x9f, 0xd0, 0x12, 0x3e, 0x6d, 0xb8, 0xfa, 0xc5, 0x79, 0x04,
];

// Bouncy Castle's expandSbox: each byte of the DKE as two entries, the high nibble first
fn s_box() -> [u8; 128] {
    let mut s_box = [0; 128];
    for (pair, byte) in s_box.chunks_mut(2).zip(DKE) {
        pair[0] = byte >> 4;
        pair[1] = byte & 0xf;
    }
    s_box
}

// The signature of Bouncy Castle's DSTU 4145 SignatureSpi in Java: s then r, each big-endian over
// the length of n in bytes, in a DER OCTET STRING; with all the bytes reversed for the little-endian
// row. Bouncy Castle writes each value at the length of its own BigInteger.toByteArray, sign byte
// and all, and reads any even length as two halves; this writes the length of n, and reads as it does
struct Dstu4145Encoding {
    little_endian: bool,
}

impl DsaEncoding for Dstu4145Encoding {
    fn max_encoding_size(&self, order: &PaddedBigUint) -> usize {
        let content = 2 * length(order);
        let header = match content {
            ..128 => 2,
            128..256 => 3,
            _ => 4,
        };
        header + content
    }

    fn encode(
        &self,
        order: &PaddedBigUint,
        r: &PaddedBigUint,
        s: &PaddedBigUint,
        output: &mut [u8],
    ) -> Result<usize, DsaEncodingError> {
        if r >= order || s >= order {
            return Err(DsaEncodingError::ValueOutOfRange);
        }
        let half = length(order);
        let mut content = vec![0; 2 * half];
        for (part, value) in content.chunks_mut(half).zip([s, r]) {
            let bytes = ArrayEncoding::<u8>::to_be(value);
            let start = bytes.len() - half.min(bytes.len());
            part[half - (bytes.len() - start)..].copy_from_slice(&bytes[start..]);
        }
        if self.little_endian {
            content.reverse();
        }
        let encoding = Asn1OctetString::from(content)
            .encode_to_vec(&EncodingOptions::DER)
            .map_err(|_| DsaEncodingError::Malformed)?;
        output
            .get_mut(..encoding.len())
            .ok_or(DsaEncodingError::OutputTooShort)?
            .copy_from_slice(&encoding);
        Ok(encoding.len())
    }

    fn decode(
        &self,
        order: &PaddedBigUint,
        encoding: &[u8],
    ) -> Result<(PaddedBigUint, PaddedBigUint), DsaEncodingError> {
        let (read, octets) = Asn1OctetString::decode_der(encoding, &DecodingOptions::default())
            .map_err(|_| DsaEncodingError::Malformed)?;
        let mut bytes = octets.as_bytes().to_vec();
        if read != encoding.len() || bytes.is_empty() || bytes.len() % 2 != 0 {
            return Err(DsaEncodingError::Malformed);
        }
        if self.little_endian {
            bytes.reverse();
        }
        let (s, r) = bytes.split_at(bytes.len() / 2);
        let Ok(r) = PaddedBigUint::from_be(r);
        let Ok(s) = PaddedBigUint::from_be(s);
        if &r >= order || &s >= order {
            return Err(DsaEncodingError::ValueOutOfRange);
        }
        Ok((r, s))
    }
}

// The length of n in bytes
fn length(order: &PaddedBigUint) -> usize {
    let bytes = ArrayEncoding::<u8>::to_be(order);
    bytes.len() - bytes.iter().take_while(|&&byte| byte == 0).count()
}

#[cfg(test)]
mod tests {
    use tc_ec_core::Point;
    use tc_ec_key::EcPublicKey;

    use crate::params::ec_curves::DSTU4145_CURVES;
    use crate::params::generate::EcKeyGenParams;
    use crate::{AlgoBuilder, DefaultAlgoBuilder, ErrorKind};

    fn hex(text: &str) -> Vec<u8> {
        let text = format!("{text:0>44}");
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect()
    }

    // The vector of Bouncy Castle's DSTU4145Test in Java, through Signature "DSTU4145": the curve of
    // DSTU 4145 over GF(2^173) with a base point of its own, the public key of its d, and r and s
    // over "abc"
    #[test]
    fn dstu4145_verifies_the_bouncy_castle_vector_in_either_byte_order() {
        let curve = DSTU4145_CURVES[2].1().curve();
        let g = curve
            .create_point(
                &hex("BE6628EC3E67A91A4E470894FBA72B52C515F8AEE9"),
                &hex("D9DEEDF655CF5412313C11CA566CDC71F4DA57DB45C"),
            )
            .unwrap();
        let q = curve
            .create_point(
                &hex("22de541d48a75c1c3b8c7c107b2551c5093c6c096e1"),
                &hex("1e5b602efc0269d61e64d97c9193d2788fa05c4b7fd5"),
            )
            .unwrap();
        let key = EcPublicKey::<&'static tc_f2m_curve::F2mCtCurve>::new(g, &q).unwrap();
        let mut content = hex("01dd460039db3be70392d7012f2a492d3e59091ab7a6");
        content.extend(hex("00f2702989366e9569d5092b83ac17f918bf040c487a"));

        let algo = DefaultAlgoBuilder::default().build();
        let mut reversed = content.clone();
        reversed.reverse();
        for (name, content) in [("DSTU4145", content), ("DSTU4145LE", reversed)] {
            let mut signature = vec![0x04, 44];
            signature.extend(content);
            let mut verifier = algo.signer().get_by_name(name).unwrap();
            verifier.init(&key).unwrap();
            verifier.update(b"abc").unwrap();
            assert!(verifier.verify_signature(&signature).unwrap(), "{name}");
            verifier.update(b"abd").unwrap();
            assert!(!verifier.verify_signature(&signature).unwrap(), "{name}");
        }
    }

    #[test]
    fn dstu4145_verifies_what_it_signs_by_its_names_and_oids() {
        let algo = DefaultAlgoBuilder::default().build();
        let params = EcKeyGenParams::from_oid("1.2.804.2.1.1.1.1.3.1.1.2.0".parse().unwrap());
        let pair = algo
            .key_pair_generator()
            .generate_by_name_with("DSTU-4145", &params)
            .unwrap();
        for name in [
            "DSTU4145",
            "dstu-4145-2002",
            "GOST3411WITHDSTU4145",
            "DSTU4145LE",
            "GOST3411/DSTU4145LE",
        ] {
            let mut signer = algo.signer().get_by_name(name).unwrap();
            signer.init(pair.private()).unwrap();
            signer.update(b"attack at dawn").unwrap();
            let signature = signer.sign().unwrap();
            assert_eq!(signature.len(), 2 + 2 * 21, "{name}");

            let mut verifier = algo.signer().get_by_name(name).unwrap();
            verifier.init(pair.public()).unwrap();
            verifier.update(b"attack at dawn").unwrap();
            assert!(verifier.verify_signature(&signature).unwrap(), "{name}");
        }
        for oid in ["1.2.804.2.1.1.1.1.3.1.1", "1.2.804.2.1.1.1.1.3.1.1.1.1"] {
            assert!(algo.signer().get_by_oid(&oid.parse().unwrap()).is_ok());
        }
    }

    #[test]
    fn the_dstu4145_key_pair_generator_takes_only_the_curves_of_dstu4145() {
        let algo = DefaultAlgoBuilder::default().build();
        let generators = algo.key_pair_generator();
        for (oid, _) in DSTU4145_CURVES {
            let params = EcKeyGenParams::from_oid(oid.parse().unwrap());
            generators
                .generate_by_name_with("DSTU4145", &params)
                .unwrap_or_else(|error| panic!("{oid}: {error}"));
        }
        let error = generators
            .generate_by_name_with("DSTU4145", &EcKeyGenParams::new("sect163r2"))
            .err()
            .unwrap();
        assert_eq!(error.kind(), ErrorKind::InvalidParams);
        let error = generators.generate_by_name("DSTU4145").err().unwrap();
        assert_eq!(error.kind(), ErrorKind::NotInitialized);
    }
}
