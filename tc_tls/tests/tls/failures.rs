use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use tc_asn1_x509::ext::KeyPurposeId;
use tc_tls::protocol::{
    AlertDescription, NamedGroup, ProtocolName, ProtocolNameList, SignatureScheme,
};
use tc_tls::{
    CipherSuite, PreSharedKey, ProtocolVersion, TlsClientParams, TlsCredentials, TlsError,
    TlsServerParams, TlsSettings, TlsStream,
};

use crate::support::{
    CA, Ca, HOST, Key, Pipe, client_params, connected, handshake, handshake_over, only,
    received_alert, sent_alert, server_params,
};

type A = AlertDescription;
const P256: Key = Key::Ec("secp256r1");
const VERSIONS: [ProtocolVersion; 2] = [ProtocolVersion::TLS_1_3, ProtocolVersion::TLS_1_2];

#[test]
fn an_untrusted_or_unfitting_server_certificate_is_refused() {
    let stranger = Ca::new().server(P256);
    let wrong_name = CA.issue(P256, "other.example", KeyPurposeId::SERVER_AUTH.into());
    let wrong_use = CA.issue(P256, HOST, KeyPurposeId::CLIENT_AUTH.into());
    for (credentials, alert) in [
        (stranger, A::CERTIFICATE_UNKNOWN),
        (wrong_name, A::BAD_CERTIFICATE),
        (wrong_use, A::UNSUPPORTED_CERTIFICATE),
    ] {
        for version in VERSIONS {
            let server =
                TlsServerParams::new(vec![credentials.clone()]).with_settings(only(version));
            let (client, server) = handshake(&client_params(), &server);
            assert_eq!(sent_alert(client), alert);
            assert_eq!(received_alert(server), alert);
        }
    }
}

#[test]
fn a_certificate_without_its_private_key_does_not_authenticate() {
    for version in VERSIONS {
        // 真的憑證配上別人的私鑰
        let chain = CA.server(P256).chain().to_vec();
        let (_, private) = CA
            .crypto
            .algo()
            .key_pair_generator()
            .generate_by_name_with(
                "EC",
                &tc_algo::params::generate::EcKeyGenParams::new("secp256r1"),
            )
            .unwrap()
            .into_parts();
        let server = TlsServerParams::new(vec![TlsCredentials::new(chain, private.into())])
            .with_settings(only(version));
        let (client, server) = handshake(&client_params(), &server);
        assert_eq!(sent_alert(client), A::DECRYPT_ERROR);
        assert_eq!(received_alert(server), A::DECRYPT_ERROR);
    }
}

#[test]
fn a_required_client_certificate_must_be_present_and_trusted() {
    for (version, missing) in [
        (ProtocolVersion::TLS_1_3, A::CERTIFICATE_REQUIRED),
        (ProtocolVersion::TLS_1_2, A::HANDSHAKE_FAILURE),
    ] {
        let server = server_params(P256)
            .with_settings(only(version))
            .with_required_client_certificate(CA.verifier());
        let stranger = client_params().with_credentials(Ca::new().client(P256));
        for (client, alert) in [
            (client_params(), missing),
            (stranger, A::CERTIFICATE_UNKNOWN),
        ] {
            let (client, server) = handshake(&client, &server);
            assert_eq!(sent_alert(server), alert);
            match client {
                Err(error) => assert_eq!(received_alert::<()>(Err(error)), alert),
                // TLS 1.3 的用戶端先完成握手，讀取時才知道被拒絕
                Ok(mut client) => {
                    let error = client.read(&mut [0]).unwrap_err();
                    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
                }
            }
        }
    }
}

#[test]
fn peers_with_nothing_in_common_part_with_a_precise_alert() {
    let default = TlsSettings::default;
    let alpn = |name| default().with_protocols(ProtocolNameList::new(vec![name]).unwrap());
    let suites = |suite| only(ProtocolVersion::TLS_1_3).with_cipher_suites(vec![suite]);
    for (client, server, alert) in [
        (
            only(ProtocolVersion::TLS_1_2),
            only(ProtocolVersion::TLS_1_3),
            A::PROTOCOL_VERSION,
        ),
        (
            only(ProtocolVersion::TLS_1_3),
            only(ProtocolVersion::TLS_1_2),
            A::PROTOCOL_VERSION,
        ),
        (
            suites(CipherSuite::TLS_AES_128_GCM_SHA256),
            suites(CipherSuite::TLS_AES_256_GCM_SHA384),
            A::HANDSHAKE_FAILURE,
        ),
        (
            default().with_groups(vec![NamedGroup::X25519]),
            default().with_groups(vec![NamedGroup::X448]),
            A::HANDSHAKE_FAILURE,
        ),
        (
            default().with_signature_schemes(vec![SignatureScheme::ED448]),
            default(),
            A::HANDSHAKE_FAILURE,
        ),
        (
            alpn(ProtocolName::HTTP_1_1),
            alpn(ProtocolName::HTTP_2_TLS),
            A::NO_APPLICATION_PROTOCOL,
        ),
    ] {
        let (client, server) = handshake(
            &client_params().with_settings(client),
            &server_params(P256).with_settings(server),
        );
        assert_eq!(sent_alert(server), alert);
        assert_eq!(received_alert(client), alert);
    }
}

#[test]
fn invalid_settings_are_reported_before_anything_is_sent() {
    let default = TlsSettings::default;
    for settings in [
        default().with_versions(Vec::new()),
        default().with_versions(vec![ProtocolVersion::TLS_1_1]),
        default().with_cipher_suites(Vec::new()),
        default().with_cipher_suites(vec![CipherSuite::TLS_AES_128_GCM_SHA256]),
        default().with_groups(Vec::new()),
        default().with_groups(vec![NamedGroup::from_be_bytes([0xFF, 0xFF])]),
        default().with_signature_schemes(Vec::new()),
    ] {
        let (left, mut right) = Pipe::pair();
        let result = TlsStream::connect(left, &client_params().with_settings(settings));
        let Err(TlsError::Io(error)) = result else {
            panic!("the settings were accepted");
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(right.read(&mut [0]).unwrap(), 0);
    }

    let (_left, right) = Pipe::pair();
    let result = TlsStream::accept(right, &TlsServerParams::new(Vec::new()));
    assert!(matches!(result, Err(TlsError::Io(_))));
    let (left, _) = Pipe::pair();
    let params = TlsClientParams::new("名稱.example", CA.verifier());
    assert!(matches!(
        TlsStream::connect(left, &params),
        Err(TlsError::Io(_))
    ));
}

#[test]
fn an_attacker_who_strips_tls13_from_the_client_hello_is_noticed() {
    // 把 supported_versions 的類型改成沒人認得的，伺服器就只看得到 TLS 1.2
    let (left, right) = Pipe::pair();
    let mut done = false;
    let left = left.tamper(move |mut bytes| {
        if !std::mem::replace(&mut done, true) {
            let pattern = [0, 43, 0, 5, 4, 3, 4, 3, 3];
            let start = bytes
                .windows(pattern.len())
                .position(|window| window == pattern)
                .unwrap();
            bytes[start] = 0x7F;
        }
        bytes
    });
    let (client, server) = handshake_over((left, right), &client_params(), &server_params(P256));
    assert_eq!(sent_alert(client), A::ILLEGAL_PARAMETER);
    assert_eq!(received_alert(server), A::ILLEGAL_PARAMETER);
}

// 翻轉一方送出的第 index 個位元組；回傳兩邊是否都完成握手，並且第一筆資料也送到
fn survives_a_flipped_byte(
    params: &(TlsClientParams, TlsServerParams),
    from_client: bool,
    index: usize,
) -> bool {
    let (mut left, mut right) = Pipe::pair();
    left.timeout = Duration::from_secs(1);
    right.timeout = Duration::from_secs(1);
    let mut position = 0;
    let flip = move |mut bytes: Vec<u8>| {
        if let Some(byte) = index
            .checked_sub(position)
            .and_then(|index| bytes.get_mut(index))
        {
            *byte ^= 0x01;
        }
        position += bytes.len();
        bytes
    };
    let pipes = if from_client {
        (left.tamper(flip), right)
    } else {
        (left, right.tamper(flip))
    };
    let (client, server) = params;
    let (left, right) = pipes;
    thread::scope(|scope| {
        let server = scope.spawn(move || {
            let mut stream = TlsStream::accept(right, server).ok()?;
            stream.write_all(b"ok").ok()?;
            let mut buffer = [0; 2];
            stream.read_exact(&mut buffer).ok()
        });
        let client = (|| {
            let mut stream = TlsStream::connect(left, client).ok()?;
            stream.write_all(b"ok").ok()?;
            let mut buffer = [0; 2];
            stream.read_exact(&mut buffer).ok()
        })();
        client.is_some() && server.join().unwrap().is_some()
    })
}

// 翻轉握手中的每個位元組；步伐讓測試在合理時間內跑完，開頭的則全部都試
fn check_flipped_bytes(params: (TlsClientParams, TlsServerParams), from_client: bool) {
    // 先記下沒有竄改時送出的量
    let sent = Arc::new(Mutex::new(Vec::new()));
    let (left, right) = Pipe::pair();
    let copy = sent.clone();
    let record = move |bytes: Vec<u8>| {
        copy.lock().unwrap().extend_from_slice(&bytes);
        bytes
    };
    let pipes = if from_client {
        (left.tamper(record), right)
    } else {
        (left, right.tamper(record))
    };
    let (client, server) = handshake_over(pipes, &params.0, &params.1);
    assert!(client.is_ok() && server.is_ok());
    let sent = sent.lock().unwrap().clone();

    // 記錄標頭的次版本號依規定忽略；其餘每個位置都不能放過
    let mut minor_versions = Vec::new();
    let mut start = 0;
    while start < sent.len() {
        minor_versions.push(start + 2);
        start += 5 + usize::from(u16::from_be_bytes([sent[start + 3], sent[start + 4]]));
    }
    let indices: Vec<usize> = (0..sent.len())
        .filter(|index| *index < 48 || index % 7 == 0)
        .filter(|index| !minor_versions.contains(index))
        .collect();
    let params = &params;
    thread::scope(|scope| {
        for part in indices.chunks(indices.len().div_ceil(8)) {
            scope.spawn(move || {
                for &index in part {
                    assert!(
                        !survives_a_flipped_byte(params, from_client, index),
                        "from_client={from_client} byte {index}"
                    );
                }
            });
        }
    });
}

fn with_certificates(version: ProtocolVersion) -> (TlsClientParams, TlsServerParams) {
    (
        client_params().with_settings(only(version)),
        server_params(Key::Ed25519).with_settings(only(version)),
    )
}

fn with_pre_shared_key(version: ProtocolVersion) -> (TlsClientParams, TlsServerParams) {
    let keys = vec![PreSharedKey::new("name", [7; 32])];
    (
        TlsClientParams::with_pre_shared_keys_only(HOST, keys.clone()).with_settings(only(version)),
        TlsServerParams::new(Vec::new())
            .with_pre_shared_keys(Arc::new(keys))
            .with_settings(only(version)),
    )
}

#[test]
fn no_flipped_byte_from_the_client_goes_unnoticed_in_tls13() {
    check_flipped_bytes(with_certificates(ProtocolVersion::TLS_1_3), true);
}

#[test]
fn no_flipped_byte_from_the_client_goes_unnoticed_in_tls13_with_a_pre_shared_key() {
    check_flipped_bytes(with_pre_shared_key(ProtocolVersion::TLS_1_3), true);
}

#[test]
fn no_flipped_byte_from_the_server_goes_unnoticed_in_tls13() {
    check_flipped_bytes(with_certificates(ProtocolVersion::TLS_1_3), false);
}

#[test]
fn no_flipped_byte_from_the_server_goes_unnoticed_in_tls13_with_a_pre_shared_key() {
    check_flipped_bytes(with_pre_shared_key(ProtocolVersion::TLS_1_3), false);
}

#[test]
fn no_flipped_byte_from_the_client_goes_unnoticed_in_tls12() {
    check_flipped_bytes(with_certificates(ProtocolVersion::TLS_1_2), true);
}

#[test]
fn no_flipped_byte_from_the_client_goes_unnoticed_in_tls12_with_a_pre_shared_key() {
    check_flipped_bytes(with_pre_shared_key(ProtocolVersion::TLS_1_2), true);
}

#[test]
fn no_flipped_byte_from_the_server_goes_unnoticed_in_tls12() {
    check_flipped_bytes(with_certificates(ProtocolVersion::TLS_1_2), false);
}

#[test]
fn no_flipped_byte_from_the_server_goes_unnoticed_in_tls12_with_a_pre_shared_key() {
    check_flipped_bytes(with_pre_shared_key(ProtocolVersion::TLS_1_2), false);
}

#[test]
fn a_tampered_or_replayed_record_ends_the_connection() {
    for version in VERSIONS {
        for replay in [false, true] {
            let (mut client, mut server) = connected(
                &client_params().with_settings(only(version)),
                &server_params(P256),
            );
            client.get_mut().set_tamper(move |mut bytes| {
                if replay {
                    bytes.repeat(2)
                } else {
                    *bytes.last_mut().unwrap() ^= 1;
                    bytes
                }
            });
            client.write_all(b"data").unwrap();
            let mut buffer = [0; 4];
            if replay {
                server.read_exact(&mut buffer).unwrap();
            }
            let error = server.read(&mut buffer).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            // 之後就不能再用了，對方也收到警示
            assert!(server.read(&mut buffer).is_err());
            assert!(server.write(b"more").is_err());
            let error = client.read(&mut buffer).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
            assert!(error.to_string().contains("bad_record_mac"), "{error}");
        }
    }
}

#[test]
fn a_connection_cut_without_close_notify_is_not_a_clean_end() {
    for version in VERSIONS {
        let (mut client, server) = connected(
            &client_params().with_settings(only(version)),
            &server_params(P256),
        );
        drop(server);
        let error = client.read(&mut [0]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }
}

#[test]
fn garbage_from_either_side_never_completes_a_handshake() {
    for garbage in [
        &b"GET / HTTP/1.1\r\n\r\n"[..],
        &[0; 64],
        &[22, 3, 1, 0, 0],
        &[22, 3, 1, 0xFF, 0xFF],
        &[22, 3, 1, 0, 4, 1, 0xFF, 0xFF, 0xFF],
        &[23, 3, 3, 0, 1, 0],
        &[20, 3, 3, 0, 1, 1],
        &[21, 3, 3, 0, 2, 2, 40],
        &[],
    ] {
        let (mut left, right) = Pipe::pair();
        left.write_all(garbage).unwrap();
        drop(left);
        assert!(TlsStream::accept(right, &server_params(P256)).is_err());

        let (left, mut right) = Pipe::pair();
        right.write_all(garbage).unwrap();
        drop(right);
        assert!(TlsStream::connect(left, &client_params()).is_err());
    }
}
