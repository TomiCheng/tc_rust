//! HashSLH-DSA：Bouncy Castle 測試資料（bc-test-data 的先雜湊 .rsp）的對照向量。四個檔各涵蓋
//! 一種先雜湊（SHA-256、SHA-512、SHAKE128、SHAKE256），各六組，空的與非空的情境字串各半。同一組
//! 種子的公鑰、私鑰編碼，以及以給定 opt_rand 做的簽章都要逐位元組相同，簽章要能驗過。

use std::convert::Infallible;

use rand_core::{TryCryptoRng, TryRng};
use tc_digest::Digest;
use tc_sha::Sha256Digest;
use tc_signer::{ParamsWithContextOwned, ParamsWithContextRef, Signer, SignerInit};
use tc_slh_dsa::{HashSlhDsaSigner, SlhDsaParameters, SlhDsaPrivateKey};

/// 只吐出向量裡 opt_rand 的亂數來源。
struct OptRand(Vec<u8>);

impl TryRng for OptRand {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        unreachable!("the signer fills bytes")
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        unreachable!("the signer fills bytes")
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Infallible> {
        assert_eq!(dest.len(), self.0.len(), "opt_rand is n bytes");
        dest.copy_from_slice(&self.0);
        Ok(())
    }
}

impl TryCryptoRng for OptRand {}

fn bytes(hex: &str) -> Vec<u8> {
    if hex == "-" {
        return Vec::new();
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn sha256(data: &[u8]) -> Vec<u8> {
    let mut digest = Sha256Digest::new();
    digest.update(data);
    let mut hash = vec![0; 32];
    digest.do_final(&mut hash);
    hash
}

fn params(file: &str) -> SlhDsaParameters {
    match file {
        "sha2-128f-sha256" => SlhDsaParameters::SHA2_128F,
        "shake-128f-shake128" => SlhDsaParameters::SHAKE_128F,
        "sha2-192f-sha512" => SlhDsaParameters::SHA2_192F,
        "shake-192f-shake256" => SlhDsaParameters::SHAKE_192F,
        _ => panic!("unknown file {file}"),
    }
}

#[test]
fn keys_and_hash_slh_dsa_signatures_match_bouncy_castle() {
    let data = include_str!("data/bc_hash_slh_dsa.txt");
    let mut count = 0;
    for line in data.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<&str> = line.split(' ').collect();
        let label = format!("{} #{}", fields[0], fields[1]);
        let params = params(fields[0]);
        let n = params.n();
        let seed = bytes(fields[2]);
        let (context, message, opt_rand) = (bytes(fields[3]), bytes(fields[4]), bytes(fields[5]));

        let private_key =
            SlhDsaPrivateKey::from_seeds(params, &seed[..n], &seed[n..2 * n], &seed[2 * n..])
                .unwrap();
        let public_key = private_key.public_key().unwrap();
        assert_eq!(
            sha256(public_key.encoding()),
            bytes(fields[6]),
            "pk {label}"
        );
        assert_eq!(
            sha256(private_key.encoding()),
            bytes(fields[7]),
            "sk {label}"
        );

        let mut signer = HashSlhDsaSigner::new(params, OptRand(opt_rand));
        signer
            .init(&ParamsWithContextRef::new(&private_key, &context))
            .unwrap();
        signer.update(&message).unwrap();
        let mut signature = vec![0; signer.max_signature_size()];
        assert_eq!(
            signer.generate_signature(&mut signature),
            Ok(signature.len())
        );
        assert_eq!(sha256(&signature), bytes(fields[8]), "sig {label}");

        let mut verifier = HashSlhDsaSigner::deterministic(params);
        verifier
            .init(&ParamsWithContextOwned::new(public_key, context))
            .unwrap();
        verifier.update(&message).unwrap();
        assert_eq!(verifier.verify_signature(&signature), Ok(true), "{label}");
        count += 1;
    }
    assert_eq!(count, 24);
}
