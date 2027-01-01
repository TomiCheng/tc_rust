#![no_main]

// 對方給的憑證、公鑰與 OCSP 回應

use std::hint::black_box;

use libfuzzer_sys::fuzz_target;
use tc_algo::Params;
use tc_asn1::EncodingOptions;
use tc_asn1::{Asn1Oid, Decode, DecodingContext, DecodingOptions, Encode};
use tc_asn1_ocsp::ResponseData;
use tc_asn1_x509::cert::SubjectPublicKeyInfo;
use tc_asn1_x509::ext::Extension;
use tc_ocsp::sign_response;
use tc_tls::CertificateVerifier;
use tc_tls_fuzz::{HOST, IDENTITIES, issue, reset_random};
use tc_x509::cert::X509Certificate;

// 驗證路徑時會看的擴充
const EXTENSIONS: [&str; 15] = [
    "2.5.29.15",
    "2.5.29.17",
    "2.5.29.18",
    "2.5.29.19",
    "2.5.29.30",
    "2.5.29.31",
    "2.5.29.32",
    "2.5.29.33",
    "2.5.29.35",
    "2.5.29.36",
    "2.5.29.37",
    "2.5.29.54",
    "1.3.6.1.5.5.7.1.24",
    "1.3.6.1.5.5.7.1.1",
    "2.5.29.14",
];

fn certificate(der: &[u8]) {
    let Ok(certificate) = X509Certificate::decode(der) else {
        return;
    };
    black_box(format!(
        "{} {}",
        certificate.issuer(),
        certificate.subject()
    ));
    let encoded = certificate.encode().unwrap();
    assert_eq!(X509Certificate::decode(&encoded).unwrap(), certificate);
    if let Some(extensions) = certificate.extensions() {
        let mut context = DecodingContext::new(DecodingOptions::default());
        let _ = extensions.get_key_usage(&mut context);
        let _ = extensions.get_subject_alt_name(&mut context);
        let _ = extensions.get_extended_key_usage(&mut context);
    }
    public_key(certificate.subject_public_key_info());
    let _ = IDENTITIES
        .verifier()
        .verify_server_certificate(&[certificate], HOST, None);
}

fn public_key(spki: &SubjectPublicKeyInfo) {
    let _ = IDENTITIES.crypto.x509().spki().decode(spki);
}

// 一張中繼憑證與一張終端憑證，簽章都是真的，擴充的內容由輸入決定
fn extensions(mut input: &[u8]) {
    let identities = &*IDENTITIES;
    let mut lists = [Vec::new(), Vec::new()];
    while let [header, len, rest @ ..] = input {
        let (value, rest) = rest.split_at(rest.len().min((*len).into()));
        input = rest;
        let oid: Asn1Oid = EXTENSIONS[usize::from(header & 0x3F) % EXTENSIONS.len()]
            .parse()
            .unwrap();
        let extension = Extension::new(oid, header & 0x40 != 0, value);
        lists[usize::from(header >> 7)].push(extension);
    }
    let [leaf, ca] = lists;
    let public = |spki| identities.crypto.x509().spki().decode(spki).unwrap();
    let key = public(identities.ca.subject_public_key_info());
    // 中繼憑證用同一把金鑰，所以名稱也一樣，是自己簽發的
    let sign = |subject: &str, key: &dyn Params, list| {
        issue(&identities.crypto, &identities.ca_key, subject, key, list)
    };
    let (Some(leaf), Some(ca)) = (sign("CN=leaf", &*key, leaf), sign("CN=Test CA", &*key, ca))
    else {
        return;
    };
    let verifier = identities.verifier();
    let _ = verifier.verify_client_certificate(&[leaf.clone(), ca.clone()]);
    let _ = verifier.verify_server_certificate(&[leaf, ca], HOST, None);
}

fn ocsp(input: &[u8]) {
    let verifier = IDENTITIES.verifier();
    let chain = IDENTITIES.ed25519.chain();
    let _ = verifier.verify_server_certificate(chain, HOST, Some(input));
    // 內容任意，但簽章是真的
    let Ok((_, data)) = ResponseData::decode_der(input, &DecodingOptions::default()) else {
        return;
    };
    let signer = IDENTITIES.ca_key.clone();
    let factory = IDENTITIES
        .crypto
        .x509()
        .signature_factory("Ed25519", signer);
    let Ok(response) = sign_response(data, &*factory.unwrap(), Vec::new()) else {
        return;
    };
    if let Ok(response) = response.encode_to_vec(&EncodingOptions::DER) {
        let _ = verifier.verify_server_certificate(chain, HOST, Some(&response));
    }
}

fuzz_target!(|input: &[u8]| {
    let Some((mode, rest)) = input.split_first() else {
        return;
    };
    let _ = &*IDENTITIES;
    reset_random(10);
    match mode % 4 {
        0 => certificate(rest),
        1 => extensions(rest),
        2 => ocsp(rest),
        _ => {
            if let Ok((_, spki)) =
                SubjectPublicKeyInfo::decode_der(rest, &DecodingOptions::default())
            {
                public_key(&spki);
            }
        }
    }
});
