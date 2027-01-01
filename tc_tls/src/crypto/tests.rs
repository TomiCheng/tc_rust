// RFC 8448 第 3 節的握手記錄與 Bouncy Castle 的 BcTlsCryptoTest、PrfTest

use super::key_schedule::expand_label;
use super::prf::prf;
use super::*;
use crate::protocol::{AlertDescription, ContentType, NamedGroup, SignatureScheme};
use crate::{CipherSuite, ProtocolVersion, TlsError, TlsRead};

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .map(|byte| (byte as char).to_digit(16).unwrap() as u8)
        .collect();
    let (pairs, rest) = digits.as_chunks::<2>();
    assert!(rest.is_empty());
    pairs.iter().map(|[high, low]| high << 4 | low).collect()
}

const CLIENT_HELLO: &str = "\
    010000c00303cb34ecb1e78163ba1c38c6dacb196a6dffa21a8d9912ec18a2ef6283024dece7000006130113\
    031302010000910000000b0009000006736572766572ff01000100000a00140012001d001700180019010001\
    0101020103010400230000003300260024001d002099381de560e4bd43d23d8e435a7dbafeb3c06e51c13cae\
    4d5413691e529aaf2c002b0003020304000d0020001e04030503060302030804080508060401050106010201\
    0402050206020202002d00020101001c00024001";
const SERVER_HELLO: &str = "\
    020000560303a6af06a4121860dc5e6e60249cd34c95930c8ac5cb1434dac155772ed3e2692800130100002e\
    00330024001d0020c9828876112095fe66762bdbf7c672e156d6cc253b833df1dd69b1b04e751f0f002b0002\
    0304";
const ENCRYPTED_EXTENSIONS: &str =
    "080000240022000a00140012001d00170018001901000101010201030104001c0002400100000000";
const CERTIFICATE: &str = "\
    0b0001b9000001b50001b0308201ac30820115a003020102020102300d06092a864886f70d01010b0500300e\
    310c300a06035504031303727361301e170d3136303733303031323335395a170d3236303733303031323335\
    395a300e310c300a0603550403130372736130819f300d06092a864886f70d010101050003818d0030818902\
    818100b4bb498f8279303d980836399b36c6988c0c68de55e1bdb826d3901a2461eafd2de49a91d015abbc9a\
    95137ace6c1af19eaa6af98c7ced43120998e187a80ee0ccb0524b1b018c3e0b63264d449a6d38e22a5fda43\
    0846748030530ef0461c8ca9d9efbfae8ea6d1d03e2bd193eff0ab9a8002c47428a6d35a8d88d79f7f1e3f02\
    03010001a31a301830090603551d1304023000300b0603551d0f0404030205a0300d06092a864886f70d0101\
    0b05000381810085aad2a0e5b9276b908c65f73a7267170618a54c5f8a7b337d2df7a594365417f2eae8f8a5\
    8c8f8172f9319cf36b7fd6c55b80f21a03015156726096fd335e5e67f2dbf102702e608ccae6bec1fc63a42a\
    99be5c3eb7107c3c54e9b9eb2bd5203b1c3b84e0a8b2f759409ba3eac9d91d402dcc0cc8f8961229ac9187b4\
    2b4de10000";
const CERTIFICATE_VERIFY: &str = "\
    0f000084080400805a747c5d88fa9bd2e55ab085a61015b7211f824cd484145ab3ff52f1fda8477b0b7abc90\
    db78e2d33a5c141a078653fa6bef780c5ea248eeaaa785c4f394cab6d30bbe8d4859ee511f602957b15411ac\
    027671459e46445c9ea58c181e818e95b8c3fb0bf3278409d3be152a3da5043e063dda65cdf5aea20d53dfac\
    d42f74f3";
const SERVER_FINISHED: &str =
    "140000209b9b141d906337fbd2cbdce71df4deda4ab42c309572cb7fffee5454b78f0718";
const CLIENT_FINISHED: &str =
    "14000020a8ec436d677634ae525ac1fcebe11a039ec17694fac6e98527b642f2edd5ce61";

const HASH: TlsHash = TlsHash::Sha256;

fn transcript(messages: &[&str]) -> Vec<u8> {
    let bytes: Vec<u8> = messages.iter().flat_map(|message| hex(message)).collect();
    HASH.digest(&TlsCrypto::default(), &bytes).unwrap()
}

fn handshake_schedule(crypto: &TlsCrypto) -> KeySchedule {
    let shared = hex("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d");
    KeySchedule::early(crypto, HASH, None)
        .and_then(|schedule| schedule.into_handshake(&shared))
        .unwrap()
}

#[test]
fn the_key_schedule_reproduces_the_rfc_8448_secrets() {
    let crypto = TlsCrypto::default();
    let schedule = handshake_schedule(&crypto);
    let hello = transcript(&[CLIENT_HELLO, SERVER_HELLO]);
    for (label, expected) in [
        (
            &b"c hs traffic"[..],
            "b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21",
        ),
        (
            b"s hs traffic",
            "b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38",
        ),
    ] {
        assert_eq!(*schedule.derive(label, &hello).unwrap(), hex(expected));
    }

    let schedule = schedule.into_master().unwrap();
    let finished = transcript(&[
        CLIENT_HELLO,
        SERVER_HELLO,
        ENCRYPTED_EXTENSIONS,
        CERTIFICATE,
        CERTIFICATE_VERIFY,
        SERVER_FINISHED,
    ]);
    for (label, expected) in [
        (
            &b"c ap traffic"[..],
            "9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5",
        ),
        (
            b"s ap traffic",
            "a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643",
        ),
        (
            b"exp master",
            "fe22f881176eda18eb8f44529e6792c50c9a3f89452f68d8ae311b4309d3cf50",
        ),
    ] {
        assert_eq!(*schedule.derive(label, &finished).unwrap(), hex(expected));
    }
}

#[test]
fn both_finished_messages_of_rfc_8448_are_reproduced() {
    let crypto = TlsCrypto::default();
    let schedule = handshake_schedule(&crypto);
    let hello = transcript(&[CLIENT_HELLO, SERVER_HELLO]);
    let mut messages = vec![
        CLIENT_HELLO,
        SERVER_HELLO,
        ENCRYPTED_EXTENSIONS,
        CERTIFICATE,
        CERTIFICATE_VERIFY,
    ];
    for (label, finished) in [
        (&b"s hs traffic"[..], SERVER_FINISHED),
        (b"c hs traffic", CLIENT_FINISHED),
    ] {
        let secret = schedule.derive(label, &hello).unwrap();
        let data = finished_verify_data(&crypto, HASH, &secret, &transcript(&messages)).unwrap();
        assert_eq!(*data, hex(finished)[4..]);
        messages.push(finished);
    }
}

#[test]
fn the_certificate_verify_of_rfc_8448_verifies_only_for_its_own_transcript_and_side() {
    let crypto = TlsCrypto::default();
    let message = hex(CERTIFICATE);
    // 標頭 4、context 1、清單長度 3、憑證長度 3；末尾是空的擴充
    let der = &message[11..message.len() - 2];
    let certificate = tc_x509::cert::X509Certificate::decode(der).unwrap();
    let key = certificate.subject_public_key_info();
    let signature = &hex(CERTIFICATE_VERIFY)[8..];
    let messages = [
        CLIENT_HELLO,
        SERVER_HELLO,
        ENCRYPTED_EXTENSIONS,
        CERTIFICATE,
    ];
    let check = |signer, messages: &[&str]| {
        let content = certificate_verify_content(signer, &transcript(messages));
        let scheme = SignatureScheme::RSA_PSS_RSAE_SHA256;
        verify(&crypto, scheme, key, true, &content, signature)
    };
    assert!(check(SignedBy::Server, &messages).is_ok());
    assert!(check(SignedBy::Client, &messages).is_err());
    assert!(check(SignedBy::Server, &messages[..3]).is_err());
}

#[test]
fn the_application_data_record_of_rfc_8448_is_reproduced_and_opens() {
    let crypto = TlsCrypto::default();
    let suite = find_suite(CipherSuite::TLS_AES_128_GCM_SHA256).unwrap();
    let secret = hex("9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5");
    let key = expand_label(&crypto, HASH, &secret, b"key", b"", 16).unwrap();
    assert_eq!(*key, hex("17422dda596ed5d9acd890e3c63f5051"));
    let iv = expand_label(&crypto, HASH, &secret, b"iv", b"", 12).unwrap();
    assert_eq!(*iv, hex("5b78923dee08579033e523d9"));

    let plaintext: Vec<u8> = (0..50).collect();
    let expected = hex(
        "1703030043a23f7054b62c94d0affafe8228ba55cbefacea42f914aa66bcab3f2b9819a8a5b46b39\
         5bd54a9a20441e2b62974e1f5a6292a2977014bd1e3deae63aeebb21694915e4",
    );
    let mut record = Vec::new();
    traffic_cipher(&crypto, suite, &secret)
        .unwrap()
        .seal(ContentType::APPLICATION_DATA, &plaintext, &mut record)
        .unwrap();
    assert_eq!(record, expected);

    let (header, body) = record.split_first_chunk().unwrap();
    let (content_type, opened) = traffic_cipher(&crypto, suite, &secret)
        .unwrap()
        .open(*header, body)
        .unwrap();
    assert_eq!(content_type, ContentType::APPLICATION_DATA);
    assert_eq!(*opened, plaintext);
}

#[test]
fn the_client_hello_of_rfc_8448_decodes() {
    let message = hex(CLIENT_HELLO);
    let hello = crate::ClientHello::decode(&mut &message[4..]).unwrap();
    assert_eq!(hello.cipher_suites.len(), 3);
    assert_eq!(hello.extensions.unwrap().len(), 9);
}

struct PrfVector {
    pre_master_secret: &'static str,
    server_hello_random: &'static str,
    client_hello_random: &'static str,
    server_random: &'static str,
    client_random: &'static str,
    master_secret: &'static str,
    key_block: &'static str,
}

const LW_SHA256: PrfVector = PrfVector {
    pre_master_secret: "\
        f8938ecc9edebc5030c0c6a441e213cd24e6f770a50dda07876f8d55da062bcadb386b411fd4fe43\
        13a604fce6c17fbc",
    server_hello_random: "f6c9575ed7ddd73e1f7d16eca115415812a43c2b747daaaae043abfb50053fce",
    client_hello_random: "36c129d01a3200894b9179faac589d9835d58775f9b5ea3587cb8fd0364cae8c",
    server_random: "ae6c806f8ad4d80784549dff28a4b58fd837681a51d928c3e30ee5ff14f39868",
    client_random: "62e1fd91f23f558a605f28478c58cf72637b89784d959df7e946d3f07bd1b616",
    master_secret: "\
        202c88c00f84a17a20027079604787461176455539e705be730890602c289a5001e34eeb3a043e5d\
        52a65e66125188bf",
    key_block: "\
        d06139889fffac1e3a71865f504aa5d0d2a2e89506c6f2279b670c3e1b74f531016a2530c51a3a0f\
        7e1d6590d0f0566b2f387f8d11fd4f731cdd572d2eae927f6f2f81410b25e6960be68985add6c384\
        45ad9f8c64bf8068bf9a6679485d966f1ad6f68b43495b10a683755ea2b858d70ccac7ec8b053c6b\
        d41ca299d4e51928",
};

const LW_SHA384: PrfVector = PrfVector {
    pre_master_secret: "\
        a5e2642633f5b8c81ad3fe0c2fe3a8e5ef806b06121dd10df4bb0fe857bfdcf522558e05d2682c9a\
        80c741a3aab1716f",
    server_hello_random: "cb6e0b3eb02976b6466dfa9651c2919414f1648fd3a7838d02153e5bd39535b6",
    client_hello_random: "abe4bf5527429ac8eb13574d2709e8012bd1a113c6d3b1d3aa2c3840518778ac",
    server_random: "1b1c8568344a65c30828e7483c0e353e2c68641c9551efae6927d9cd627a107c",
    client_random: "954b5fe1849c2ede177438261f099a2fcd884d001b9fe1de754364b1f6a6dd8e",
    master_secret: "\
        b4d49bfa87747fe815457bc3da15073d6ac73389e703079a3503c09e14bd559a5b3c7c601c7365f6\
        ea8c68d3d9596827",
    key_block: "\
        10fd89ef689c7ef033387b8a8f3e5e8e7c11f680f6bdd71fbac3246a73e98d45d03185dde686e6b2\
        369e4503e9dc5a6d2cee3e2bf2fa3f41d3de57dff3e197c8a9d5f74cc2d277119d894f8584b07a0a\
        5822f0bd68b3433ec6adaf5c9406c5f3ddbb71bbe17ce98f3d4d5893d3179ef369f57aad908e2bf7\
        10639100c3ce7e0c",
};

#[test]
fn the_tls12_prf_reproduces_the_bouncy_castle_vectors() {
    let crypto = TlsCrypto::default();
    for (hash, vector) in [(TlsHash::Sha256, LW_SHA256), (TlsHash::Sha384, LW_SHA384)] {
        let random = |text| <[u8; 32]>::try_from(hex(text)).unwrap();
        let master = master_secret(
            &crypto,
            hash,
            &hex(vector.pre_master_secret),
            None,
            &random(vector.client_hello_random),
            &random(vector.server_hello_random),
        )
        .unwrap();
        assert_eq!(*master, hex(vector.master_secret));

        let expected = hex(vector.key_block);
        let seed = [hex(vector.server_random), hex(vector.client_random)].concat();
        let block = prf(
            &crypto,
            hash,
            &master,
            b"key expansion",
            &seed,
            expected.len(),
        )
        .unwrap();
        assert_eq!(*block, expected);
    }
}

// 收了哪些見 cipher_suite_info/legacy.rs
const LEGACY_SUITES: usize = 214;

#[test]
fn every_suite_opens_what_it_sealed_and_rejects_any_change() {
    let crypto = TlsCrypto::default();
    let pairs: Vec<_> = (0..=u16::MAX)
        .filter_map(|id| find_suite(CipherSuite::from_be_bytes(id.to_be_bytes())))
        .collect();
    assert_eq!(
        pairs.len(),
        if cfg!(feature = "legacy") {
            22 + LEGACY_SUITES
        } else {
            22
        }
    );
    for suite in pairs {
        let cipher = || {
            if suite.is_tls13() {
                traffic_cipher(&crypto, suite, &[7; 48][..suite.hash.size()]).unwrap()
            } else {
                let protection = Protection::new(ProtocolVersion::TLS_1_2, suite, false);
                KeyBlock::derive(&crypto, protection, &[7; 48], &[1; 32], &[2; 32])
                    .unwrap()
                    .client_write
            }
        };
        let (mut writer, mut reader) = (cipher(), cipher());
        for content in [&b"first"[..], b"", b"third"] {
            let mut record = Vec::new();
            writer
                .seal(ContentType::APPLICATION_DATA, content, &mut record)
                .unwrap();
            let (header, body) = record.split_first_chunk().unwrap();
            assert_eq!(
                usize::from(u16::from_be_bytes([header[3], header[4]])),
                body.len()
            );
            let (_, opened) = reader.open(*header, body).unwrap();
            assert_eq!(*opened, content, "{:?}", suite.suite);
        }

        let mut record = Vec::new();
        cipher()
            .seal(ContentType::APPLICATION_DATA, b"data", &mut record)
            .unwrap();
        for index in 5..record.len() {
            let mut changed = record.clone();
            changed[index] ^= 1;
            let (header, body) = changed.split_first_chunk().unwrap();
            assert!(cipher().open(*header, body).is_err());
        }
        for len in 5..record.len() {
            let (header, body) = record[..len].split_first_chunk().unwrap();
            assert!(cipher().open(*header, body).is_err());
        }
        // 序號進了 nonce 或 AAD，同一筆記錄不能重放
        let (header, body) = record.split_first_chunk().unwrap();
        let mut reader = cipher();
        assert!(reader.open(*header, body).is_ok());
        assert!(reader.open(*header, body).is_err());
    }
}

#[test]
fn a_session_ticket_of_rfc_8448_resumes_with_the_recorded_binder() {
    let crypto = TlsCrypto::default();
    let schedule = handshake_schedule(&crypto).into_master().unwrap();
    let finished = transcript(&[
        CLIENT_HELLO,
        SERVER_HELLO,
        ENCRYPTED_EXTENSIONS,
        CERTIFICATE,
        CERTIFICATE_VERIFY,
        SERVER_FINISHED,
        CLIENT_FINISHED,
    ]);
    let secret = schedule.derive(b"res master", &finished).unwrap();
    let psk = resumption_psk(&crypto, HASH, &secret, &[0, 0]).unwrap();
    assert_eq!(
        *psk,
        hex("4ecd0eb6ec3b4d87f5d6028f922ca4c5851a277fd41311c9e62d2c9492e1c4f3")
    );
    // 第 4 節：截到 binder 之前的 ClientHello 的 hash 與它的 binder
    let hash = hex("63224b2e4573f2d3454ca84b9d009a04f6be9e05711a8396473aefa01e924a14");
    assert_eq!(
        *psk_binder(&crypto, HASH, &psk, false, &hash).unwrap(),
        hex("3add4fb2d8fdf822a0ca3cf7678ef5e88dae990141c5924d57bb6fa31b9e5f9d")
    );
}

// 群組、用戶端公鑰、伺服器回應與共享秘密的長度，以及 ML-KEM 的公鑰從哪裡開始
const KEM_GROUPS: [(NamedGroup, usize, usize, usize, usize); 6] = [
    (NamedGroup::MLKEM512, 800, 768, 32, 0),
    (NamedGroup::MLKEM768, 1184, 1088, 32, 0),
    (NamedGroup::MLKEM1024, 1568, 1568, 32, 0),
    (NamedGroup::SECP256R1_MLKEM768, 1249, 1153, 64, 65),
    (NamedGroup::X25519_MLKEM768, 1216, 1120, 64, 0),
    (NamedGroup::SECP384R1_MLKEM1024, 1665, 1665, 80, 97),
];

fn is_illegal<T>(result: Result<T, TlsError>) -> bool {
    matches!(
        result.err(),
        Some(TlsError::FatalAlert { description, .. })
            if description == AlertDescription::ILLEGAL_PARAMETER
    )
}

#[test]
fn post_quantum_key_shares_have_the_lengths_of_their_drafts_and_agree() {
    let crypto = TlsCrypto::default();
    for (group, public, response, secret, _) in KEM_GROUPS {
        let key = EphemeralKey::generate(&crypto, group).unwrap();
        assert_eq!(key.public().len(), public, "{group}");
        let (answer, ours) = respond(&crypto, group, key.public()).unwrap();
        assert_eq!(answer.len(), response, "{group}");
        assert_eq!(ours.len(), secret, "{group}");
        assert_eq!(*key.agree(&crypto, &answer).unwrap(), *ours, "{group}");
    }
}

#[test]
fn a_post_quantum_key_share_of_the_wrong_length_or_out_of_range_is_illegal() {
    let crypto = TlsCrypto::default();
    for (group, public, response, _, start) in KEM_GROUPS {
        let generate = || EphemeralKey::generate(&crypto, group).unwrap();
        let key = generate();
        let (answer, _) = respond(&crypto, group, key.public()).unwrap();
        for len in [0, 1, 31, start, public - 1] {
            assert!(is_illegal(respond(&crypto, group, &key.public()[..len])));
        }
        for len in [0, 1, 31, start, response - 1] {
            assert!(is_illegal(generate().agree(&crypto, &answer[..len])));
        }
        let longer = [key.public(), &[0]].concat();
        assert!(is_illegal(respond(&crypto, group, &longer)));
        let longer = [&answer[..], &[0]].concat();
        assert!(is_illegal(generate().agree(&crypto, &longer)));

        // 係數 0xFFF 不小於 q，不是合法的封裝金鑰
        let mut public = key.public().to_vec();
        public[start..start + 3].fill(0xFF);
        assert!(is_illegal(respond(&crypto, group, &public)), "{group}");
    }
}

#[test]
fn both_halves_of_a_hybrid_group_reach_the_secret() {
    let crypto = TlsCrypto::default();
    let group = NamedGroup::X25519_MLKEM768;
    let key = EphemeralKey::generate(&crypto, group).unwrap();
    let (mut answer, ours) = respond(&crypto, group, key.public()).unwrap();
    // 改了 ML-KEM 的密文：前 32 個位元組變成無關的值，X25519 的部分不變
    answer[0] ^= 1;
    let theirs = key.agree(&crypto, &answer).unwrap();
    assert_ne!(theirs[..32], ours[..32]);
    assert_eq!(theirs[32..], ours[32..]);

    // 低階點讓 X25519 的秘密是零，即使 ML-KEM 的部分有效也要拒絕
    let key = EphemeralKey::generate(&crypto, group).unwrap();
    let mut public = key.public().to_vec();
    public[1184..].fill(0);
    assert!(is_illegal(respond(&crypto, group, &public)));
}
