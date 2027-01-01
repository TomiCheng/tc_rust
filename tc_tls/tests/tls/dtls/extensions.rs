use tc_tls::protocol::SrtpProtectionProfile;
use tc_tls::{ChannelBinding, RawPublicKeyVerifier};

use super::*;
use crate::support::raw;

type P = SrtpProtectionProfile;
const TLS12_CID: u8 = 25;
// 類型、版本、epoch 與序號
const ID_START: usize = 11;

fn resumable(settings: [TlsSettings; 2]) -> (TlsClientParams, TlsServerParams) {
    let [client, server] = settings;
    let sessions = TlsServerSessions::new(4, Duration::from_secs(60));
    (
        client_params()
            .with_settings(client)
            .with_sessions(Arc::new(TlsClientSessions::new(1))),
        server_params(P256)
            .with_settings(server)
            .with_sessions(Arc::new(sessions)),
    )
}

#[test]
fn srtp_profiles_are_negotiated_by_the_preference_of_the_server() {
    let with = |profiles: &[P]| quick().with_srtp_protection_profiles(profiles.to_vec());
    let (gcm, cm) = (P::SRTP_AEAD_AES_128_GCM, P::SRTP_AES128_CM_HMAC_SHA1_80);
    for (client, server, expected) in [
        (with(&[cm, gcm]), with(&[gcm, cm]), Some(gcm)),
        (with(&[cm]), with(&[gcm, cm]), Some(cm)),
        // 沒有共同的，連線還是成立
        (with(&[cm]), with(&[gcm]), None),
        (with(&[cm]), quick(), None),
        (quick(), with(&[cm]), None),
    ] {
        let (client, server) = resumable([client, server]);
        for resumed in [false, true] {
            let (mut left, mut right) = connect(&client, &server);
            assert_eq!(left.is_resumed(), resumed);
            assert_eq!(left.srtp_protection_profile(), expected);
            assert_eq!(right.srtp_protection_profile(), expected);
            let keys = |transport: &DtlsTransport<Link>| {
                let label = "EXTRACTOR-dtls_srtp";
                transport.export_keying_material(label, None, 60).unwrap()
            };
            assert_eq!(*keys(&left), *keys(&right));
            converse(&mut left, &mut right);
        }
    }
}

#[test]
fn the_dtls_settings_do_not_disturb_tls() {
    let settings = TlsSettings::default()
        .with_srtp_protection_profiles(vec![P::SRTP_AEAD_AES_128_GCM])
        .with_dtls_connection_id(8);
    for version in [ProtocolVersion::TLS_1_3, ProtocolVersion::TLS_1_2] {
        let client = settings.clone().with_versions(vec![version]);
        let (mut left, mut right) = connected(
            &client_params().with_settings(client),
            &server_params(P256).with_settings(settings.clone()),
        );
        exchange(&mut left, &mut right);
    }
}

#[test]
fn raw_public_keys_and_channel_bindings_work_over_datagrams() {
    let (server_identity, server_key) = raw(P256);
    let (client_identity, client_key) = raw(Key::Ed25519);
    let trusting = |key: &_| Arc::new(RawPublicKeyVerifier::new(vec![Clone::clone(key)]));
    let (mut left, mut right) = connect(
        &TlsClientParams::new(HOST, trusting(&server_key)).with_credentials(client_identity),
        &TlsServerParams::new(vec![server_identity])
            .with_required_client_certificate(trusting(&client_key)),
    );
    assert_eq!(left.peer_raw_public_key(), Some(&server_key));
    assert_eq!(right.peer_raw_public_key(), Some(&client_key));
    for (kind, len) in [
        (ChannelBinding::TlsExporter, Some(32)),
        (ChannelBinding::TlsUnique, Some(12)),
        (ChannelBinding::TlsServerEndPoint, None),
    ] {
        let value = left.channel_binding(kind).unwrap();
        assert_eq!(value, right.channel_binding(kind).unwrap());
        assert_eq!(value.map(|value| value.len()), len);
    }
    converse(&mut left, &mut right);
}

// 送出去的加密記錄都要帶著對方的編號，沒有編號就是一般的格式
fn check_sent(from: &DtlsTransport<Link>, to: &DtlsTransport<Link>) {
    let sent = from.get_ref().sent.lock().unwrap();
    let last = sent.last().unwrap();
    match to.connection_id() {
        Some(id) => {
            assert_eq!(last[0], TLS12_CID);
            assert_eq!(&last[ID_START..ID_START + id.len()], id);
        }
        None => assert_eq!(last[0], APPLICATION_DATA),
    }
}

#[test]
fn records_carry_the_connection_id_that_their_receiver_asked_for() {
    for suite in [
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    ] {
        let settings = quick().with_cipher_suites(vec![suite]);
        let with = |len: Option<u8>| match len {
            Some(len) => settings.clone().with_dtls_connection_id(len),
            None => settings.clone(),
        };
        for (client_len, server_len) in [
            (Some(0), Some(8)),
            (Some(5), Some(0)),
            (Some(32), Some(1)),
            (Some(0), Some(0)),
            // 只有一邊支援就沒有
            (Some(8), None),
            (None, Some(8)),
        ] {
            let negotiated = client_len.is_some() && server_len.is_some();
            let expected = |len: Option<u8>| {
                let len = len.filter(|&len| negotiated && len > 0);
                len.map(usize::from)
            };
            let (client, server) = resumable([with(client_len), with(server_len)]);
            let mut ids = Vec::new();
            for resumed in [false, true] {
                let (mut left, mut right) = connect(&client, &server);
                assert_eq!(left.is_resumed(), resumed);
                assert_eq!(left.connection_id().map(<[u8]>::len), expected(client_len));
                assert_eq!(right.connection_id().map(<[u8]>::len), expected(server_len));
                converse(&mut left, &mut right);
                check_sent(&left, &right);
                check_sent(&right, &left);
                ids.extend(right.connection_id().map(<[u8]>::to_vec));

                // 最長的一份恰好放得下
                let data = vec![7; left.max_send_len()];
                left.send(&data).unwrap();
                assert_eq!(
                    left.get_ref().sent.lock().unwrap().last().unwrap().len(),
                    1200
                );
                assert_eq!(receive(&mut right), data);
            }
            // 每條連線都不同；一個位元組的可能碰巧相同
            if server_len == Some(8) && negotiated {
                assert_ne!(ids[0], ids[1]);
            }
        }
    }
}

#[test]
fn connection_ids_survive_loss_and_address_verification() {
    let settings = quick().with_dtls_connection_id(6);
    let (client, server) = mutual(&settings);
    for index in 0..8 {
        let links = Link::pair();
        let links = (links.0.losing(index), links.1.losing(index));
        let (left, right) = echo(links, &client, &server);
        assert!(left.connection_id().is_some() && right.connection_id().is_some());
    }
    let (left, right) = Link::pair();
    thread::scope(|scope| {
        let server = scope.spawn(|| {
            let verifier = DtlsVerifier::new(&CA.crypto).unwrap();
            let mut link = right;
            let request = verified(&verifier, &mut link, |_, _| {});
            DtlsTransport::accept_verified(link, &server, request).unwrap()
        });
        let mut client = DtlsTransport::connect(left, &client).unwrap();
        let mut server = server.join().unwrap();
        converse(&mut client, &mut server);
        check_sent(&client, &server);
    });
}

#[test]
fn records_with_a_wrong_or_missing_connection_id_are_dropped() {
    let settings = [
        quick().with_dtls_connection_id(0),
        quick().with_dtls_connection_id(4),
    ];
    let (client, server) = resumable(settings);
    let (mut client, mut server) = connect(&client, &server);
    // 攔下真的那一份，先送改過的
    client.get_mut().network = Box::new(|_| Vec::new());
    client.send(b"genuine").unwrap();
    let genuine = client
        .get_ref()
        .sent
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .clone();
    for index in 0..genuine.len() {
        let mut forged = genuine.clone();
        forged[index] ^= 1;
        client.get_mut().sender.send(forged).unwrap();
    }
    let mut without = genuine.clone();
    without.drain(ID_START..ID_START + 4);
    without[0] = APPLICATION_DATA;
    client.get_mut().sender.send(without).unwrap();
    let error = server.receive(&mut [0; 100], SHORT).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);

    // 真的只收一次
    for datagram in [genuine.clone(), genuine] {
        client.get_mut().sender.send(datagram).unwrap();
    }
    assert_eq!(receive(&mut server), b"genuine");
    let error = server.receive(&mut [0; 100], SHORT).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}

#[test]
fn a_connection_id_beyond_the_limit_is_a_mistake_in_the_settings() {
    let settings = quick().with_dtls_connection_id(33);
    let (client, server) = resumable([settings.clone(), settings]);
    let (left, right) = Link::pair();
    for result in [
        DtlsTransport::connect(left, &client),
        DtlsTransport::accept(right, &server),
    ] {
        let Err(TlsError::Io(error)) = result else {
            panic!("the settings were accepted");
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
}
