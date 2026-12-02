use alloc::vec;
use alloc::vec::Vec;
use std::io::{self, Read, Write};

use tc_asn1::io::{Asn1OctetReader, Asn1Read, Asn1Reader, Asn1Writer};
use tc_asn1::{
    Asn1Any, Asn1Boolean, Asn1Ia5String, Asn1Integer, Asn1OctetString, Asn1SetOf, Decode,
    DecodingOptions, Encode, EncodingOptions, tag,
};
use tc_asn1_x509::alg::AlgorithmIdentifier;

use super::*;
use crate::content::{
    AuthEnvelopedData, AuthenticatedData, CompressedData, ContentInfo, ContentType,
    EncryptedContentInfo, EnvelopedData, OriginatorInfo, RevocationInfoChoice, SignedData,
};
use crate::fixtures::{alg, attribute, by_issuer, crl, other_certificate, recipients, sha256};
use crate::tsd::{MetaData, TimeStampAndCrl, TimeStampTokenEvidence, TimeStampedData};

// 以現有結構型別產生 DER 夾具，與串流 writer 的 BER 一起驗證。
fn compare_both<T: Decode + Encode>(
    fixture: &T,
    write: impl FnOnce(&mut Asn1Writer<Vec<u8>>),
    mut check: impl FnMut(&mut Asn1Reader<&[u8]>, T),
) {
    let mut output = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
    write(&mut output);
    let ber = output.finish().unwrap();
    let der = fixture.encode_to_vec(&EncodingOptions::DER).unwrap();
    let options = DecodingOptions::default();
    for (wire, canonical) in [(&ber, false), (&der, true)] {
        let (used, decoded) = if canonical {
            T::decode_der(wire, &options).unwrap()
        } else {
            T::decode(wire, &options).unwrap()
        };
        assert_eq!(used, wire.len());
        let mut cursor = Asn1Reader::new(wire.as_slice(), options.clone());
        check(&mut cursor, decoded);
        assert!(cursor.read_header().unwrap().is_none());
    }
}

fn read_all(mut reader: impl Read) -> Vec<u8> {
    let mut bytes = Vec::new();
    reader.read_to_end(&mut bytes).unwrap();
    bytes
}

fn encap(bytes: &[u8]) -> ContentInfo {
    ContentInfo::new(ContentType::DATA.oid())
        .with_content(Asn1Any::primitive(tag::OCTET_STRING, bytes))
}

fn encrypted(bytes: &[u8]) -> EncryptedContentInfo {
    EncryptedContentInfo::new(ContentType::DATA.oid(), alg("2.16.840.1.101.3.4.1.2"))
        .with_encrypted_content(Asn1OctetString::new(bytes))
}

fn check_encap<T: Asn1Read>(
    parser: &mut EncapsulatedContentInfoParser<'_, T>,
    expected: &ContentInfo,
    original: &[u8],
) {
    let mut cursor = Asn1Reader::new(
        expected.content().unwrap().raw(),
        DecodingOptions::default(),
    );
    let octets = Asn1OctetReader::with_reader(&mut cursor).unwrap();
    assert_eq!(read_all(octets), original);
    assert_eq!(parser.content_type().unwrap(), *expected.content_type());
    assert_eq!(read_all(parser.content().unwrap().unwrap()), original);
}

fn check_encrypted<T: Asn1Read>(
    parser: &mut EncryptedContentInfoParser<'_, T>,
    expected: &EncryptedContentInfo,
    original: &[u8],
) {
    assert_eq!(expected.encrypted_content().unwrap().as_bytes(), original);
    assert_eq!(parser.content_type().unwrap(), *expected.content_type());
    assert_eq!(
        parser.content_encryption_algorithm().unwrap(),
        *expected.content_encryption_algorithm(),
    );
    assert_eq!(
        read_all(parser.encrypted_content().unwrap().unwrap()),
        original
    );
}

fn write_encap<T: tc_asn1::io::Asn1Write>(
    mut writer: EncapsulatedContentInfoWriter<'_, T>,
    bytes: &[u8],
) {
    writer.write_content_type(&ContentType::DATA.oid()).unwrap();
    let mut content = writer.content().unwrap();
    content.write_all(bytes).unwrap();
    content.finish().unwrap();
    writer.finish().unwrap();
}

fn write_encrypted<T: tc_asn1::io::Asn1Write>(
    mut writer: EncryptedContentInfoWriter<'_, T>,
    fixture: &EncryptedContentInfo,
    bytes: &[u8],
) {
    writer.write_content_type(fixture.content_type()).unwrap();
    writer
        .write_content_encryption_algorithm(fixture.content_encryption_algorithm())
        .unwrap();
    let mut content = writer.encrypted_content().unwrap();
    content.write_all(bytes).unwrap();
    content.finish().unwrap();
    writer.finish().unwrap();
}

#[test]
fn content_info_and_encapsulated_content_read_both_ber_and_der() {
    for size in [0, 1, 8209] {
        let bytes = vec![0x42; size];
        let fixture = encap(&bytes);
        compare_both(
            &fixture,
            |output| {
                let mut wrapper = ContentInfoWriter::new(output).unwrap();
                wrapper.write_content_type(fixture.content_type()).unwrap();
                let mut content =
                    tc_asn1::io::Asn1OctetWriter::with_writer(wrapper.content().unwrap()).unwrap();
                content.write_all(&bytes).unwrap();
                content.finish().unwrap();
                wrapper.finish().unwrap();
            },
            |cursor, decoded| {
                let mut parser = ContentInfoParser::new(cursor).unwrap();
                assert_eq!(parser.content_type(), decoded.content_type());
                assert!(parser.content().unwrap());
                let octets = Asn1OctetReader::with_reader(parser.reader().unwrap()).unwrap();
                assert_eq!(read_all(octets), bytes);
                parser.finish().unwrap();
            },
        );
        compare_both(
            &fixture,
            |output| write_encap(EncapsulatedContentInfoWriter::new(output).unwrap(), &bytes),
            |cursor, expected| {
                let mut parser = EncapsulatedContentInfoParser::new(cursor).unwrap();
                check_encap(&mut parser, &expected, &bytes);
                parser.finish().unwrap();
            },
        );
    }
}

#[test]
fn signed_data_streams_content_and_reads_certificates_crls_and_signers_one_at_a_time() {
    for size in [0, 1, 8209] {
        let bytes = vec![0x33; size];
        let fixture = SignedData::new(vec![sha256()], encap(&bytes), vec![by_issuer()])
            .with_certificates(vec![other_certificate()])
            .with_crls(vec![RevocationInfoChoice::from(crl())]);
        compare_both(
            &fixture,
            |output| {
                let mut writer = SignedDataWriter::new(output).unwrap();
                writer.write_version(&fixture.version()).unwrap();
                writer
                    .write_digest_algorithms(&Asn1SetOf::new(fixture.digest_algorithms().to_vec()))
                    .unwrap();
                write_encap(writer.encap_content_info().unwrap(), &bytes);
                writer
                    .write_certificates(fixture.certificates().unwrap())
                    .unwrap();
                writer.write_crls(fixture.crls().unwrap()).unwrap();
                writer.write_signer_infos(fixture.signer_infos()).unwrap();
                writer.finish().unwrap();
            },
            |cursor, decoded| {
                let mut parser = SignedDataParser::new(cursor).unwrap();
                assert_eq!(parser.version().unwrap(), decoded.version());
                assert_eq!(
                    parser.digest_algorithms().unwrap().members(),
                    decoded.digest_algorithms()
                );
                check_encap(
                    parser.encap_content_info().unwrap(),
                    decoded.encap_content_info(),
                    &bytes,
                );
                assert!(parser.certificates_present().unwrap());
                assert_eq!(
                    parser.next_certificate().unwrap().as_ref(),
                    decoded.certificates().unwrap().first()
                );
                assert!(parser.next_certificate().unwrap().is_none());
                assert!(parser.crls_present().unwrap());
                assert_eq!(
                    parser.next_crl().unwrap().as_ref(),
                    decoded.crls().unwrap().first()
                );
                assert!(parser.next_crl().unwrap().is_none());
                assert_eq!(
                    parser.next_signer_info().unwrap().as_ref(),
                    decoded.signer_infos().first()
                );
                assert!(parser.next_signer_info().unwrap().is_none());
                parser.finish().unwrap();
            },
        );
    }
}

#[test]
fn encrypted_content_and_enveloped_data_stream_ciphertext_under_the_implicit_tag() {
    for size in [0, 1, 8209] {
        let bytes = vec![0xc1; size];
        let info = encrypted(&bytes);
        compare_both(
            &info,
            |output| {
                write_encrypted(
                    EncryptedContentInfoWriter::new(output).unwrap(),
                    &info,
                    &bytes,
                )
            },
            |cursor, expected| {
                let mut parser = EncryptedContentInfoParser::new(cursor).unwrap();
                check_encrypted(&mut parser, &expected, &bytes);
                parser.finish().unwrap();
            },
        );
        let fixture = EnvelopedData::new(recipients(), info.clone())
            .with_originator_info(OriginatorInfo::new())
            .with_unprotected_attrs(vec![attribute()]);
        compare_both(
            &fixture,
            |output| {
                let mut writer = EnvelopedDataWriter::new(output).unwrap();
                writer.write_version(&fixture.version()).unwrap();
                writer
                    .write_originator_info(fixture.originator_info().unwrap())
                    .unwrap();
                writer
                    .write_recipient_infos(fixture.recipient_infos())
                    .unwrap();
                write_encrypted(writer.encrypted_content_info().unwrap(), &info, &bytes);
                writer
                    .write_unprotected_attrs(&Asn1SetOf::new(
                        fixture.unprotected_attrs().unwrap().to_vec(),
                    ))
                    .unwrap();
                writer.finish().unwrap();
            },
            |cursor, expected| {
                let mut parser = EnvelopedDataParser::new(cursor).unwrap();
                assert_eq!(parser.version().unwrap(), expected.version());
                assert_eq!(
                    parser.originator_info().unwrap().as_ref(),
                    expected.originator_info()
                );
                for recipient in expected.recipient_infos() {
                    assert_eq!(
                        parser.next_recipient_info().unwrap().as_ref(),
                        Some(recipient)
                    );
                }
                assert!(parser.next_recipient_info().unwrap().is_none());
                check_encrypted(
                    parser.encrypted_content_info().unwrap(),
                    expected.encrypted_content_info(),
                    &bytes,
                );
                assert_eq!(
                    parser.unprotected_attrs().unwrap().unwrap().members(),
                    expected.unprotected_attrs().unwrap()
                );
                parser.finish().unwrap();
            },
        );
    }
}

#[test]
fn authenticated_enveloped_data_returns_ciphertext_before_the_authentication_fields() {
    for size in [0, 1, 8209] {
        let bytes = vec![0xac; size];
        let info = encrypted(&bytes);
        let fixture = AuthEnvelopedData::new(
            recipients(),
            info.clone(),
            Asn1OctetString::new(&[0x7a; 16]),
        )
        .with_originator_info(OriginatorInfo::new())
        .with_auth_attrs(vec![attribute()])
        .with_unauth_attrs(vec![attribute()]);
        compare_both(
            &fixture,
            |output| {
                let mut writer = AuthEnvelopedDataWriter::new(output).unwrap();
                writer.write_version(&fixture.version()).unwrap();
                writer
                    .write_originator_info(fixture.originator_info().unwrap())
                    .unwrap();
                writer
                    .write_recipient_infos(fixture.recipient_infos())
                    .unwrap();
                write_encrypted(writer.auth_encrypted_content_info().unwrap(), &info, &bytes);
                writer
                    .write_auth_attrs(&Asn1SetOf::new(fixture.auth_attrs().unwrap().to_vec()))
                    .unwrap();
                writer.write_mac(fixture.mac()).unwrap();
                writer
                    .write_unauth_attrs(&Asn1SetOf::new(fixture.unauth_attrs().unwrap().to_vec()))
                    .unwrap();
                writer.finish().unwrap();
            },
            |cursor, expected| {
                let mut parser = AuthEnvelopedDataParser::new(cursor).unwrap();
                assert_eq!(parser.version().unwrap(), expected.version());
                assert_eq!(
                    parser.originator_info().unwrap().as_ref(),
                    expected.originator_info()
                );
                for recipient in expected.recipient_infos() {
                    assert_eq!(
                        parser.next_recipient_info().unwrap().as_ref(),
                        Some(recipient)
                    );
                }
                check_encrypted(
                    parser.auth_encrypted_content_info().unwrap(),
                    expected.auth_encrypted_content_info(),
                    &bytes,
                );
                assert_eq!(
                    parser.auth_attrs().unwrap().unwrap().members(),
                    expected.auth_attrs().unwrap()
                );
                assert_eq!(parser.mac().unwrap(), *expected.mac());
                assert_eq!(
                    parser.unauth_attrs().unwrap().unwrap().members(),
                    expected.unauth_attrs().unwrap()
                );
                parser.finish().unwrap();
            },
        );
    }
}

#[test]
fn authenticated_data_preserves_implicit_fields_and_the_mac_after_content() {
    for size in [0, 1, 8209] {
        let bytes = vec![0xc2; size];
        let fixture = AuthenticatedData::new(
            recipients(),
            alg("1.2.840.113549.2.9"),
            encap(&bytes),
            Asn1OctetString::new(&[0x7b; 16]),
        )
        .with_originator_info(OriginatorInfo::new())
        .with_digest_algorithm(sha256())
        .with_auth_attrs(vec![attribute()])
        .with_unauth_attrs(vec![attribute()]);
        compare_both(
            &fixture,
            |output| {
                let mut writer = AuthenticatedDataWriter::new(output).unwrap();
                writer.write_version(&fixture.version()).unwrap();
                writer
                    .write_originator_info(fixture.originator_info().unwrap())
                    .unwrap();
                writer
                    .write_recipient_infos(fixture.recipient_infos())
                    .unwrap();
                writer.write_mac_algorithm(fixture.mac_algorithm()).unwrap();
                writer
                    .write_digest_algorithm(fixture.digest_algorithm().unwrap())
                    .unwrap();
                write_encap(writer.encap_content_info().unwrap(), &bytes);
                writer
                    .write_auth_attrs(&Asn1SetOf::new(fixture.auth_attrs().unwrap().to_vec()))
                    .unwrap();
                writer.write_mac(fixture.mac()).unwrap();
                writer
                    .write_unauth_attrs(&Asn1SetOf::new(fixture.unauth_attrs().unwrap().to_vec()))
                    .unwrap();
                writer.finish().unwrap();
            },
            |cursor, expected| {
                let mut parser = AuthenticatedDataParser::new(cursor).unwrap();
                assert_eq!(parser.version().unwrap(), expected.version());
                assert_eq!(
                    parser.originator_info().unwrap().as_ref(),
                    expected.originator_info()
                );
                for recipient in expected.recipient_infos() {
                    assert_eq!(
                        parser.next_recipient_info().unwrap().as_ref(),
                        Some(recipient)
                    );
                }
                assert_eq!(parser.mac_algorithm().unwrap(), *expected.mac_algorithm());
                assert_eq!(
                    parser.digest_algorithm().unwrap().as_ref(),
                    expected.digest_algorithm()
                );
                check_encap(
                    parser.encap_content_info().unwrap(),
                    expected.encap_content_info(),
                    &bytes,
                );
                assert_eq!(
                    parser.auth_attrs().unwrap().unwrap().members(),
                    expected.auth_attrs().unwrap()
                );
                assert_eq!(parser.mac().unwrap(), *expected.mac());
                assert_eq!(
                    parser.unauth_attrs().unwrap().unwrap().members(),
                    expected.unauth_attrs().unwrap()
                );
                parser.finish().unwrap();
            },
        );
    }
}

#[test]
fn compressed_data_streams_the_encapsulated_octets() {
    for size in [0, 1, 8209] {
        let bytes = vec![0x9c; size];
        let fixture = CompressedData::new(
            AlgorithmIdentifier::new(CompressedData::ZLIB_COMPRESS.oid()),
            encap(&bytes),
        );
        compare_both(
            &fixture,
            |output| {
                let mut writer = CompressedDataWriter::new(output).unwrap();
                writer.write_version(&fixture.version()).unwrap();
                writer
                    .write_compression_algorithm(fixture.compression_algorithm())
                    .unwrap();
                write_encap(writer.encap_content_info().unwrap(), &bytes);
                writer.finish().unwrap();
            },
            |cursor, expected| {
                let mut parser = CompressedDataParser::new(cursor).unwrap();
                assert_eq!(parser.version().unwrap(), expected.version());
                assert_eq!(
                    parser.compression_algorithm().unwrap(),
                    *expected.compression_algorithm()
                );
                check_encap(
                    parser.encap_content_info().unwrap(),
                    expected.encap_content_info(),
                    &bytes,
                );
                parser.finish().unwrap();
            },
        );
    }
}

#[test]
fn timestamped_data_reads_evidence_after_detached_or_partially_read_content() {
    for size in [None, Some(0), Some(1), Some(8209)] {
        let bytes = size.map(|size| vec![0x42; size]);
        let token = ContentInfo::new(ContentType::SIGNED_DATA.oid());
        let evidence = TimeStampTokenEvidence::new(vec![TimeStampAndCrl::new(token)]).unwrap();
        let mut fixture = TimeStampedData::new(evidence.into())
            .with_data_uri(Asn1Ia5String::new("https://example.com/a").unwrap())
            .with_meta_data(MetaData::new(Asn1Boolean::from(true)));
        if let Some(bytes) = &bytes {
            fixture = fixture.with_content(Asn1OctetString::new(bytes));
        }
        compare_both(
            &fixture,
            |output| {
                let mut writer = TimeStampedDataWriter::new(output).unwrap();
                writer.write_version(&fixture.version()).unwrap();
                writer.write_data_uri(fixture.data_uri().unwrap()).unwrap();
                writer
                    .write_meta_data(fixture.meta_data().unwrap())
                    .unwrap();
                if let Some(bytes) = &bytes {
                    let mut part = writer.content().unwrap();
                    part.write_all(bytes).unwrap();
                    part.finish().unwrap();
                }
                writer
                    .write_temporal_evidence(fixture.temporal_evidence())
                    .unwrap();
                writer.finish().unwrap();
            },
            |cursor, expected| {
                let mut parser = TimeStampedDataParser::new(cursor).unwrap();
                assert_eq!(parser.version().unwrap(), expected.version());
                assert_eq!(parser.data_uri().unwrap().as_ref(), expected.data_uri());
                assert_eq!(parser.meta_data().unwrap().as_ref(), expected.meta_data());
                let part = parser.content().unwrap();
                assert_eq!(part.is_some(), bytes.is_some());
                if let (Some(part), Some(bytes)) = (part, &bytes) {
                    let mut first = [0; 1];
                    assert_eq!(
                        part.read(&mut first).unwrap(),
                        usize::from(!bytes.is_empty())
                    );
                    if let Some(expected) = bytes.first() {
                        assert_eq!(&first[0], expected);
                    }
                    assert_eq!(expected.content().unwrap().as_bytes(), bytes);
                }
                assert_eq!(
                    parser.temporal_evidence().unwrap(),
                    *expected.temporal_evidence()
                );
                parser.finish().unwrap();
            },
        );
    }
}

#[test]
fn skipping_a_partially_read_nested_content_and_recipient_set_keeps_the_parent_at_its_fields() {
    let bytes = vec![0xe4; 8209];
    let info = encrypted(&bytes);
    let alg = Asn1SetOf::new(vec![attribute()]);
    let mut output = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
    let mut writer = EnvelopedDataWriter::new(&mut output).unwrap();
    writer.write_version(&Asn1Integer::from(0)).unwrap();
    writer.write_recipient_infos(&recipients()).unwrap();
    write_encrypted(writer.encrypted_content_info().unwrap(), &info, &bytes);
    writer.write_unprotected_attrs(&alg).unwrap();
    writer.finish().unwrap();
    let encoded = output.finish().unwrap();

    let mut input = Asn1Reader::new(encoded.as_slice(), DecodingOptions::default());
    let mut parser = EnvelopedDataParser::new(&mut input).unwrap();
    assert!(parser.next_recipient_info().unwrap().is_some());
    let part = parser
        .encrypted_content_info()
        .unwrap()
        .encrypted_content()
        .unwrap()
        .unwrap();
    part.read_exact(&mut [0; 1]).unwrap();
    assert_eq!(parser.unprotected_attrs().unwrap(), Some(alg));
    assert_eq!(
        parser.version().unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    parser.finish().unwrap();
}

#[test]
fn a_stream_writer_rejects_canonical_encoding_and_unfinished_children() {
    for encoding in [EncodingOptions::CER, EncodingOptions::DER] {
        let mut output = Asn1Writer::new(Vec::new(), encoding);
        assert_eq!(
            SignedDataWriter::new(&mut output).err().unwrap().kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(output.finish().unwrap().is_empty());
    }

    let mut output = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
    let mut writer = EncryptedContentInfoWriter::new(&mut output).unwrap();
    assert_eq!(
        writer
            .write_content_encryption_algorithm(&alg("2.16.840.1.101.3.4.1.2"))
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    writer.write_content_type(&ContentType::DATA.oid()).unwrap();
    writer
        .write_content_encryption_algorithm(&alg("2.16.840.1.101.3.4.1.2"))
        .unwrap();
    {
        let mut content = writer.encrypted_content().unwrap();
        content.write_all(b"unfinished").unwrap();
    }
    assert_eq!(
        writer.finish().unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
}

#[test]
fn a_set_parser_obeys_the_configured_child_limit() {
    let info = encrypted(b"");
    let mut out = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
    let mut writer = EnvelopedDataWriter::new(&mut out).unwrap();
    writer.write_version(&Asn1Integer::from(0)).unwrap();
    let repeated = vec![crate::fixtures::key_trans().into(); 7];
    writer.write_recipient_infos(&repeated).unwrap();
    write_encrypted(writer.encrypted_content_info().unwrap(), &info, b"");
    writer.finish().unwrap();
    let wire = out.finish().unwrap();
    let defaults = DecodingOptions::default();
    let opts = DecodingOptions::new(defaults.depth(), defaults.max_content_len(), 6);
    let mut input = Asn1Reader::new(wire.as_slice(), opts);
    let mut parser = EnvelopedDataParser::new(&mut input).unwrap();
    for _ in 0..6 {
        assert!(parser.next_recipient_info().unwrap().is_some());
    }
    let error = parser.next_recipient_info().unwrap_err();
    assert_eq!(
        error
            .get_ref()
            .and_then(|cause| cause.downcast_ref::<tc_asn1::Asn1Error>()),
        Some(&tc_asn1::Asn1Error::ChildrenExceeded),
    );
}
