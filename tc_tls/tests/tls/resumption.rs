use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Duration;

use tc_tls::protocol::{AlertDescription, NamedGroup, ProtocolName, ProtocolNameList};
use tc_tls::{
    PreSharedKey, ProtocolVersion, TlsClientParams, TlsClientSessions, TlsServerParams,
    TlsServerSessions, TlsSettings, TlsStream,
};

use crate::support::{
    CA, Ca, HOST, Key, Pipe, client_params, connected, exchange, handshake, handshake_over, only,
    received_alert, sent_alert, server_params,
};

const P256: Key = Key::Ec("secp256r1");
const VERSIONS: [ProtocolVersion; 2] = [ProtocolVersion::TLS_1_3, ProtocolVersion::TLS_1_2];
const HOUR: Duration = Duration::from_secs(3600);

fn client_sessions() -> Arc<TlsClientSessions> {
    Arc::new(TlsClientSessions::new(8))
}

fn server_sessions() -> Arc<TlsServerSessions> {
    Arc::new(TlsServerSessions::new(8, HOUR))
}

// 完成一條連線，包含伺服器的寫入，ticket 隨它送到；回傳是否為恢復
fn converse(client: &TlsClientParams, server: &TlsServerParams) -> bool {
    let (mut client, mut server) = connected(client, server);
    assert_eq!(client.is_resumed(), server.is_resumed());
    exchange(&mut client, &mut server);
    client.is_resumed()
}

fn key(identity: &str) -> PreSharedKey {
    PreSharedKey::new(identity, [0x5A; 32])
}

fn psk_client(keys: Vec<PreSharedKey>) -> TlsClientParams {
    TlsClientParams::with_pre_shared_keys_only(HOST, keys)
}

fn psk_server(keys: Vec<PreSharedKey>) -> TlsServerParams {
    TlsServerParams::new(Vec::new()).with_pre_shared_keys(Arc::new(keys))
}

#[test]
fn a_session_resumes_again_and_again_with_the_same_peers_but_new_keys() {
    for version in VERSIONS {
        let identity = CA.client(P256);
        let client = client_params()
            .with_settings(only(version))
            .with_credentials(identity.clone())
            .with_sessions(client_sessions());
        let server = server_params(P256)
            .with_required_client_certificate(CA.verifier())
            .with_sessions(server_sessions());
        let mut materials = Vec::new();
        for round in 0..4 {
            let (mut client, mut server) = connected(&client, &server);
            assert_eq!(client.is_resumed(), round > 0, "{version:?} {round}");
            assert_eq!(server.is_resumed(), round > 0);
            assert_eq!(client.peer_certificates().len(), 1);
            assert_eq!(server.peer_certificates(), identity.chain());
            assert_eq!(server.server_name(), Some(HOST));
            // TLS 1.3 恢復時仍然交換金鑰
            assert_eq!(
                client.named_group().is_none(),
                round > 0 && version == ProtocolVersion::TLS_1_2
            );
            let material = client.export_keying_material("test", None, 32).unwrap();
            assert_eq!(
                *material,
                *server.export_keying_material("test", None, 32).unwrap()
            );
            assert!(!materials.contains(&material.to_vec()));
            materials.push(material.to_vec());
            exchange(&mut client, &mut server);
        }
    }
}

#[test]
fn nothing_resumes_unless_both_sides_keep_sessions() {
    for version in VERSIONS {
        let settings = only(version);
        let client = client_params().with_settings(settings);
        let remembering = client.clone().with_sessions(client_sessions());
        let server = server_params(P256);
        let keeping = server.clone().with_sessions(server_sessions());
        for (client, server) in [(&client, &keeping), (&remembering, &server)] {
            assert!(!converse(client, server));
            assert!(!converse(client, server));
        }
    }
}

#[test]
fn the_application_protocol_is_negotiated_again_when_resuming() {
    for version in VERSIONS {
        let settings = |name: &[u8]| {
            only(version).with_protocols(
                ProtocolNameList::new(vec![ProtocolName::from_bytes(name).unwrap()]).unwrap(),
            )
        };
        let client = client_params().with_sessions(client_sessions());
        let server = server_params(P256).with_sessions(server_sessions());
        for (round, name) in [&b"h2"[..], b"http/1.1"].into_iter().enumerate() {
            let (mut client, mut server) = connected(
                &client.clone().with_settings(settings(name)),
                &server.clone().with_settings(settings(name)),
            );
            assert_eq!(client.is_resumed(), round > 0);
            assert_eq!(client.application_protocol().unwrap().as_bytes(), name);
            assert_eq!(server.application_protocol().unwrap().as_bytes(), name);
            exchange(&mut client, &mut server);
        }
    }
}

#[test]
fn a_tls13_ticket_is_used_only_once() {
    let client = client_params().with_sessions(client_sessions());
    let server = server_params(P256).with_sessions(server_sessions());
    assert!(!converse(&client, &server));
    // 伺服器還沒寫東西，用戶端就沒收到新的 ticket
    let (stream, _server) = connected(&client, &server);
    assert!(stream.is_resumed());
    assert!(!converse(&client, &server));
}

#[test]
fn a_session_is_not_offered_to_another_name_or_under_another_client_identity() {
    for version in VERSIONS {
        let sessions = client_sessions();
        let identified = |key| {
            client_params()
                .with_settings(only(version))
                .with_sessions(sessions.clone())
                .with_credentials(CA.client(key))
        };
        let first = identified(P256);
        let second = identified(Key::Ed25519);
        let server = server_params(P256)
            .with_optional_client_certificate(CA.verifier())
            .with_sessions(server_sessions());
        assert!(!converse(&first, &server));
        assert!(!converse(&second, &server));
        assert!(converse(&first, &server));
        assert!(converse(&second, &server));
    }
}

#[test]
fn a_server_certificate_that_lost_its_trust_cannot_be_used_through_resumption() {
    for version in VERSIONS {
        let sessions = client_sessions();
        let client = client_params()
            .with_settings(only(version))
            .with_sessions(sessions.clone());
        let server = server_params(P256).with_sessions(server_sessions());
        assert!(!converse(&client, &server));

        let distrusting = TlsClientParams::new(HOST, Ca::new().verifier())
            .with_settings(only(version))
            .with_sessions(sessions);
        let (client, _) = handshake(&distrusting, &server);
        assert_eq!(sent_alert(client), AlertDescription::CERTIFICATE_UNKNOWN);
    }
}

#[test]
fn a_server_that_became_stricter_does_not_accept_old_sessions() {
    for version in VERSIONS {
        let sessions = server_sessions();
        let server = server_params(P256).with_sessions(sessions.clone());
        let client = client_params()
            .with_settings(only(version))
            .with_sessions(client_sessions());
        // 原本匿名的 session，現在要用戶端憑證
        assert!(!converse(&client, &server));
        let strict = server.with_required_client_certificate(CA.verifier());
        let (_, refused) = handshake(&client, &strict);
        assert!(refused.is_err());

        // 原本以憑證驗證的 session，現在不信任那個簽發者
        let identified = client_params()
            .with_settings(only(version))
            .with_sessions(client_sessions())
            .with_credentials(CA.client(P256));
        assert!(!converse(&identified, &strict));
        let distrusting = server_params(P256)
            .with_sessions(sessions)
            .with_required_client_certificate(Ca::new().verifier());
        let (_, refused) = handshake(&identified, &distrusting);
        assert_eq!(sent_alert(refused), AlertDescription::CERTIFICATE_UNKNOWN);
    }
}

#[test]
fn expired_evicted_and_cleared_sessions_fall_back_to_a_full_handshake() {
    for version in VERSIONS {
        let client = || {
            client_params()
                .with_settings(only(version))
                .with_sessions(client_sessions())
        };
        let server =
            |sessions: &Arc<TlsServerSessions>| server_params(P256).with_sessions(sessions.clone());

        let expired = Arc::new(TlsServerSessions::new(8, Duration::ZERO));
        let (first, server_expired) = (client(), server(&expired));
        assert!(!converse(&first, &server_expired));
        assert!(!converse(&first, &server_expired));

        let small = Arc::new(TlsServerSessions::new(1, HOUR));
        let (first, second, server_small) = (client(), client(), server(&small));
        assert!(!converse(&first, &server_small));
        assert!(!converse(&second, &server_small));
        assert!(!converse(&first, &server_small));

        let sessions = server_sessions();
        let (first, server_cleared) = (client(), server(&sessions));
        assert!(!converse(&first, &server_cleared));
        sessions.clear();
        assert!(!converse(&first, &server_cleared));
        assert!(converse(&first, &server_cleared));
    }
}

#[test]
fn a_tls12_session_is_forgotten_after_a_fatal_alert() {
    let client = client_params()
        .with_settings(only(ProtocolVersion::TLS_1_2))
        .with_sessions(client_sessions());
    let server = server_params(P256).with_sessions(server_sessions());
    let (mut stream, mut peer) = connected(&client, &server);
    stream.get_mut().set_tamper(|mut bytes| {
        *bytes.last_mut().unwrap() ^= 1;
        bytes
    });
    stream.write_all(b"data").unwrap();
    assert!(peer.read(&mut [0; 4]).is_err());
    assert!(stream.read(&mut [0; 4]).is_err());
    assert!(!converse(&client, &server));
}

#[test]
fn a_ticket_and_a_pre_shared_key_survive_hello_retry_request() {
    let client_settings =
        TlsSettings::default().with_groups(vec![NamedGroup::X25519, NamedGroup::SECP384R1]);
    let server_settings = TlsSettings::default().with_groups(vec![NamedGroup::SECP384R1]);
    let client = client_params()
        .with_settings(client_settings.clone())
        .with_sessions(client_sessions());
    let server = server_params(P256)
        .with_settings(server_settings.clone())
        .with_sessions(server_sessions());
    assert!(!converse(&client, &server));
    assert!(converse(&client, &server));

    // 第一把配不上選定的 suite 時會被拿掉，第二把的位置跟著改變
    let keys = vec![key("large").with_sha384(), key("small")];
    let (mut client, mut server) = connected(
        &psk_client(keys.clone()).with_settings(client_settings),
        &psk_server(vec![keys[1].clone()]).with_settings(server_settings),
    );
    assert_eq!(server.psk_identity(), Some(&b"small"[..]));
    exchange(&mut client, &mut server);
}

#[test]
fn a_pre_shared_key_authenticates_without_certificates_and_its_sessions_resume() {
    for version in VERSIONS {
        let client = psk_client(vec![key("device-7")])
            .with_settings(only(version))
            .with_sessions(client_sessions());
        let sessions = server_sessions();
        let server =
            psk_server(vec![key("device-1"), key("device-7")]).with_sessions(sessions.clone());
        for round in 0..3 {
            let (mut client, mut server) = connected(&client, &server);
            assert_eq!(client.is_resumed(), round > 0);
            assert_eq!(client.psk_identity(), Some(&b"device-7"[..]));
            assert_eq!(server.psk_identity(), Some(&b"device-7"[..]));
            assert!(client.peer_certificates().is_empty());
            exchange(&mut client, &mut server);
        }

        // 撤掉金鑰之後，連同它建立的 session 都不能用
        let revoked = psk_server(vec![key("device-1")]).with_sessions(sessions);
        let (_, refused) = handshake(&client, &revoked);
        assert!(refused.is_err());
    }
}

#[test]
fn a_wrong_key_is_refused_and_tls12_does_not_reveal_which_identities_exist() {
    for (version, wrong, unknown) in [
        (
            ProtocolVersion::TLS_1_3,
            AlertDescription::DECRYPT_ERROR,
            AlertDescription::HANDSHAKE_FAILURE,
        ),
        (
            ProtocolVersion::TLS_1_2,
            AlertDescription::BAD_RECORD_MAC,
            AlertDescription::BAD_RECORD_MAC,
        ),
    ] {
        let server = psk_server(vec![key("known")]);
        for (offered, alert) in [
            (PreSharedKey::new("known", [1; 32]), wrong),
            (key("unknown"), unknown),
        ] {
            let client = psk_client(vec![offered]).with_settings(only(version));
            let (client, server) = handshake(&client, &server);
            assert_eq!(sent_alert(server), alert);
            assert_eq!(received_alert(client), alert);
        }
    }
}

#[test]
fn certificates_and_pre_shared_keys_can_be_offered_together() {
    let both = server_params(P256).with_pre_shared_keys(Arc::new(vec![key("known")]));
    // 認得就用 PSK，不認得就用憑證
    for (identity, expected) in [("known", Some(&b"known"[..])), ("unknown", None)] {
        let client = client_params().with_pre_shared_keys(vec![key(identity)]);
        let (client, server) = connected(&client, &both);
        assert_eq!(client.psk_identity(), expected);
        assert_eq!(server.psk_identity(), expected);
        assert_eq!(client.peer_certificates().is_empty(), expected.is_some());
    }

    // 只信任 PSK 的用戶端不接受伺服器改用憑證
    for version in VERSIONS {
        let client = psk_client(vec![key("unknown")]).with_settings(only(version));
        let (client, _) = handshake(&client, &server_params(P256));
        assert!(client.is_err());
    }
}

#[test]
fn a_pre_shared_key_does_not_replace_a_required_client_certificate() {
    for version in VERSIONS {
        let server = server_params(P256)
            .with_pre_shared_keys(Arc::new(vec![key("known")]))
            .with_required_client_certificate(CA.verifier());
        let client = client_params()
            .with_settings(only(version))
            .with_pre_shared_keys(vec![key("known")])
            .with_credentials(CA.client(P256));
        let (client, server) = connected(&client, &server);
        assert_eq!(client.psk_identity(), None);
        assert_eq!(server.peer_certificates().len(), 1);
    }
}

#[test]
fn the_hash_of_a_pre_shared_key_decides_the_tls13_cipher_suite() {
    for (key, suite) in [
        (key("small"), [0x13, 0x01]),
        (key("large").with_sha384(), [0x13, 0x02]),
    ] {
        let (client, _) = connected(&psk_client(vec![key.clone()]), &psk_server(vec![key]));
        assert_eq!(client.cipher_suite().to_be_bytes(), suite);
    }
}

#[test]
fn a_changed_binder_is_refused() {
    let (left, right) = Pipe::pair();
    let mut done = false;
    let left = left.tamper(move |mut bytes| {
        if !std::mem::replace(&mut done, true) {
            *bytes.last_mut().unwrap() ^= 1;
        }
        bytes
    });
    let keys = vec![key("known")];
    let (_, server) = handshake_over((left, right), &psk_client(keys.clone()), &psk_server(keys));
    assert_eq!(sent_alert(server), AlertDescription::DECRYPT_ERROR);
}

#[test]
fn unusable_pre_shared_keys_are_reported_before_anything_is_sent() {
    for keys in [
        Vec::new(),
        vec![PreSharedKey::new("", [1; 32])],
        vec![PreSharedKey::new("name", [])],
        vec![PreSharedKey::new("name", vec![0; 1 << 16])],
    ] {
        let (left, mut right) = Pipe::pair();
        assert!(TlsStream::connect(left, &psk_client(keys)).is_err());
        assert_eq!(right.read(&mut [0]).unwrap(), 0);
    }
}

#[test]
fn a_pre_shared_key_is_not_printed() {
    let text = format!("{:?}", PreSharedKey::new("name", [0x5A; 32]));
    assert!(!text.contains("90"), "{text}");
    assert!(!text.to_lowercase().contains("5a"), "{text}");
}
