use tc_tls::protocol::SrtpProtectionProfile;

use super::*;
use crate::legacy::{Name, everything, settings};

const OLD: ProtocolVersion = ProtocolVersion::DTLS_1_0;
const SUITES: [CipherSuite; 7] = [
    CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
    CipherSuite::TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA,
    CipherSuite::TLS_RSA_WITH_AES_256_CBC_SHA,
    CipherSuite::TLS_PSK_WITH_AES_128_CBC_SHA256,
    CipherSuite::TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA,
    CipherSuite::TLS_ECDH_ANON_WITH_AES_128_CBC_SHA,
    CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384,
];

#[test]
fn legacy_cipher_suites_work_over_datagrams_in_both_versions() {
    for suite in SUITES {
        for version in [OLD, DTLS] {
            if version == OLD && Name::of(suite).0.ends_with("SHA384") {
                continue;
            }
            let (client, server) = everything(&settings(&[version], &[suite]));
            let (mut client, mut server) = connect(&client, &server);
            assert_eq!(client.protocol_version(), version);
            assert_eq!(server.protocol_version(), version);
            assert_eq!(client.cipher_suite(), suite);
            converse(&mut client, &mut server);

            // 填補讓長度一格一格增加，說好的上限仍然要放得下
            let data = vec![7; client.max_send_len()];
            client.send(&data).unwrap();
            assert!(receive(&mut server) == data);
            assert!(client.send(&vec![7; data.len() + 1]).is_err());
        }
    }
}

#[test]
fn the_newest_common_version_wins_over_datagrams() {
    let suites = [
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        SUITES[0],
    ];
    for (client, server, expected) in [
        (&[OLD, DTLS][..], &[DTLS, OLD][..], Some(DTLS)),
        (&[OLD, DTLS], &[OLD], Some(OLD)),
        (&[OLD], &[DTLS, OLD], Some(OLD)),
        (&[OLD], &[DTLS], None),
        (&[DTLS], &[OLD], None),
    ] {
        let suites_of = |versions: &[ProtocolVersion]| match versions {
            [OLD] => &suites[1..],
            _ => &suites[..],
        };
        let (client, _) = everything(&settings(client, suites_of(client)));
        let (_, server) = everything(&settings(server, suites_of(server)));
        let (client, server) = handshake(Link::pair(), &client, &server);
        match expected {
            Some(version) => {
                let (mut client, mut server) = (client.unwrap(), server.unwrap());
                assert_eq!(client.protocol_version(), version);
                converse(&mut client, &mut server);
            }
            None => {
                // 用戶端說的只是上限，伺服器選了更舊的就由用戶端拒絕
                let (refuses, hears) = match &server {
                    Err(TlsError::FatalAlert { .. }) => (server, client),
                    _ => (client, server),
                };
                assert_eq!(sent_alert(refuses), AlertDescription::PROTOCOL_VERSION);
                assert_eq!(received_alert(hears), AlertDescription::PROTOCOL_VERSION);
            }
        }
    }
}

#[test]
fn losing_any_one_datagram_only_delays_an_old_handshake() {
    for index in 0..4 {
        let settings = settings(&[OLD], &SUITES[..1]).with_dtls_resend_timeout(RESEND);
        let (client, server) = everything(&settings);
        for losing_client in [true, false] {
            let (left, right) = Link::pair();
            let links = if losing_client {
                (left.losing(index), right)
            } else {
                (left, right.losing(index))
            };
            echo(links, &client, &server);
        }
    }
}

#[test]
fn old_sessions_resume_and_connection_ids_wait_for_dtls12() {
    for (version, suite) in [(OLD, SUITES[0]), (DTLS, SUITES[0]), (DTLS, SUITES[6])] {
        let settings = settings(&[version], &[suite])
            .with_dtls_connection_id(4)
            .with_srtp_protection_profiles(vec![
                SrtpProtectionProfile::SRTP_AES128_CM_HMAC_SHA1_80,
            ]);
        let (client, server) = everything(&settings);
        let client = client.with_sessions(Arc::new(TlsClientSessions::new(4)));
        let server = server.with_sessions(Arc::new(TlsServerSessions::new(4, LONG.unwrap())));
        for resumed in [false, true] {
            let (mut client, mut server) = connect(&client, &server);
            assert_eq!(client.is_resumed(), resumed);
            assert!(client.srtp_protection_profile().is_some());
            assert_eq!(client.connection_id().is_some(), version == DTLS);
            assert_eq!(server.connection_id().is_some(), version == DTLS);
            converse(&mut client, &mut server);
            let data = vec![7; client.max_send_len()];
            client.send(&data).unwrap();
            assert!(receive(&mut server) == data);
        }
    }
}
