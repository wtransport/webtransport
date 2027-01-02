//! Unit tests for the `crate::certificate` module.

use std::io::ErrorKind;

use rcgen::{
    CertificateParams, ExtendedKeyUsagePurpose, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
    SanType,
};
use rstest::rstest;
use rustls::client;
use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::aws_lc_rs;
use rustls::crypto::hash::HashAlgorithm;
use rustls::internal::msgs::codec::{Codec, Reader};
use rustls::pki_types::alg_id::{ECDSA_P384, ECDSA_SHA384};
use rustls::pki_types::{CertificateDer, ServerName, SignatureVerificationAlgorithm, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::{CertificateError, DigitallySignedStruct, Error as RustlsError, RootCertStore};
use time::{Duration, OffsetDateTime};

use super::*;
use crate::constants::SHA256_DIGEST_SIZE;

#[test]
fn test_build_certificate_parameters_ip_address_host_success() {
    let host = "127.0.0.1";

    let result = build_certificate_parameters(
        host,
        false,
        OffsetDateTime::UNIX_EPOCH,
        OffsetDateTime::UNIX_EPOCH,
    );

    assert!(result.is_ok(), "should succeed");

    let Ok(parameters) = result else { return };

    assert!(matches!(
        parameters.subject_alt_names.first(),
        Some(SanType::IpAddress(_))
    ));
}

#[rstest]
#[case(ExtendedKeyUsagePurpose::ClientAuth, true)]
#[case(ExtendedKeyUsagePurpose::ServerAuth, false)]
fn test_build_certificate_parameters_key_usages_success(
    #[case] expected_extended_key_usage: ExtendedKeyUsagePurpose,
    #[case] is_client: bool,
) {
    let host = "example.com";

    let result = build_certificate_parameters(
        host,
        is_client,
        OffsetDateTime::UNIX_EPOCH,
        OffsetDateTime::UNIX_EPOCH,
    );

    assert!(result.is_ok(), "should succeed");

    let Ok(parameters) = result else { return };

    assert_eq!(parameters.key_usages, [KeyUsagePurpose::DigitalSignature]);
    assert_eq!(
        parameters.extended_key_usages,
        [expected_extended_key_usage]
    );
}

#[test]
fn test_build_certificate_parameters_logic_defaults_success() {
    let host = "example.com";
    let not_before = OffsetDateTime::UNIX_EPOCH;
    let not_after = not_before + Duration::days(30);

    let result = build_certificate_parameters(host, false, not_before, not_after);

    assert!(result.is_ok(), "should succeed");

    let Ok(parameters) = result else { return };

    assert_eq!(parameters.subject_alt_names.len(), 1);
    assert_eq!(parameters.not_before, not_before);
    assert_eq!(parameters.not_after, not_after);
}

#[test]
fn test_build_certificate_parameters_utf8_host_rejection_failure() {
    let host = "测试.com";

    let result = build_certificate_parameters(
        host,
        false,
        OffsetDateTime::UNIX_EPOCH,
        OffsetDateTime::UNIX_EPOCH,
    );

    assert!(result.is_err(), "should fail");

    if let Err(e) = result {
        assert_eq!(e.kind(), ErrorKind::InvalidInput);
    }
}

#[test]
fn test_generate_certificate_fails_with_validity_overflow() {
    let host = "test-node";

    let result = generate_certificate(host, false, u32::MAX);

    let Err(e) = result else {
        assert_eq!("err", "ok");
        unreachable!()
    };
    assert_eq!(e.kind(), ErrorKind::InvalidInput);
}

#[test]
fn test_generate_certificate_returns_der_values() {
    let host = "test-node";

    let result = generate_certificate(host, false, 1);

    let Ok((ca_certificate, certificate, private_key)) = result else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    assert!(
        ParsedCertificate::try_from(&CertificateDer::from(ca_certificate)).is_ok(),
        "should succeed"
    );
    assert!(
        ParsedCertificate::try_from(&CertificateDer::from(certificate)).is_ok(),
        "should succeed"
    );
    assert!(
        KeyPair::try_from(private_key.as_slice())
            .is_ok_and(|key_pair| key_pair.algorithm() == &PKCS_ECDSA_P256_SHA256)
    );
}

#[test]
fn test_generate_certificate_signed_by_p384_certificate_authority() {
    let host = "p384-node";
    let provider = aws_lc_rs::default_provider();
    let algorithms: Vec<&dyn SignatureVerificationAlgorithm> = provider
        .signature_verification_algorithms
        .all
        .iter()
        .copied()
        .filter(|algorithm| {
            algorithm.public_key_alg_id() == ECDSA_P384
                && algorithm.signature_alg_id() == ECDSA_SHA384
        })
        .collect();

    let Ok((ca_certificate, certificate, _)) = generate_certificate(host, false, 1) else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates([CertificateDer::from(ca_certificate)]);
    let certificate = CertificateDer::from(certificate);
    let Ok(certificate) = ParsedCertificate::try_from(&certificate) else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    let result = client::verify_server_cert_signed_by_trust_anchor(
        &certificate,
        &roots,
        &[],
        UnixTime::now(),
        &algorithms,
    );

    assert!(result.is_ok(), "should succeed");
}

#[test]
fn test_no_certificate_verification_accepts_any_certificate() {
    let provider = aws_lc_rs::default_provider();
    let verifier = NoCertificateVerification::new(&provider);
    let certificate = CertificateDer::from(vec![0x30, 0x03, 0x02, 0x01, 0x00]);
    let Ok(server_name) = ServerName::try_from("localhost") else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let now = UnixTime::now();

    let schemes = verifier.supported_verify_schemes();
    let result = verifier.verify_server_cert(&certificate, &[], &server_name, &[], now);

    assert_eq!(
        schemes,
        provider
            .signature_verification_algorithms
            .supported_schemes()
    );
    assert!(result.is_ok(), "should succeed");
}

#[test]
fn test_no_certificate_verification_rejects_invalid_signature() {
    let provider = aws_lc_rs::default_provider();
    let verifier = NoCertificateVerification::new(&provider);
    let Ok(key_pair) = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256) else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(parameters) = CertificateParams::new(vec!["localhost".to_owned()]) else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(certificate) = parameters.self_signed(&key_pair) else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(dss) = DigitallySignedStruct::read(&mut Reader::init(&[0x04, 0x03, 0x00, 0x00])) else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    let tls12_result = verifier.verify_tls12_signature(b"message", certificate.der(), &dss);
    let tls13_result = verifier.verify_tls13_signature(b"message", certificate.der(), &dss);

    assert!(matches!(
        tls12_result,
        Err(RustlsError::InvalidCertificate(
            CertificateError::BadSignature
        ))
    ));
    assert!(matches!(
        tls13_result,
        Err(RustlsError::InvalidCertificate(
            CertificateError::BadSignature
        ))
    ));
}

#[test]
fn test_server_certificate_hash_verification_accepts_listed_hash() {
    let provider = aws_lc_rs::default_provider();
    let certificate = CertificateDer::from(b"abc".to_vec());
    let certificate_hash = [
        0xBA, 0x78, 0x16, 0xBF, 0x8F, 0x01, 0xCF, 0xEA, 0x41, 0x41, 0x40, 0xDE, 0x5D, 0xAE, 0x22,
        0x23, 0xB0, 0x03, 0x61, 0xA3, 0x96, 0x17, 0x7A, 0x9C, 0xB4, 0x10, 0xFF, 0x61, 0xF2, 0x00,
        0x15, 0xAD,
    ];
    let Ok(verifier) = ServerCertificateHashVerification::new(
        vec![[0; SHA256_DIGEST_SIZE], certificate_hash],
        &provider,
    ) else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(server_name) = ServerName::try_from("localhost") else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let now = UnixTime::now();

    let schemes = verifier.supported_verify_schemes();
    let result = verifier.verify_server_cert(&certificate, &[], &server_name, &[], now);

    assert_eq!(
        schemes,
        provider
            .signature_verification_algorithms
            .supported_schemes()
    );
    assert!(result.is_ok(), "should succeed");
}

#[test]
fn test_server_certificate_hash_verification_debug_lists_hashes() {
    let provider = aws_lc_rs::default_provider();
    let Ok(verifier) =
        ServerCertificateHashVerification::new(vec![[0; SHA256_DIGEST_SIZE]], &provider)
    else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    let debug_output = format!("{verifier:?}");

    assert!(debug_output.contains("ServerCertificateHashVerification"));
    assert!(debug_output.contains("server_certificate_hashes: [[0, 0"));
}

#[test]
fn test_server_certificate_hash_verification_new_fails_without_sha256() {
    let mut provider = aws_lc_rs::default_provider();
    provider.cipher_suites.retain(|cipher_suite| {
        cipher_suite.tls13().is_some_and(|cipher_suite| {
            cipher_suite.common.hash_provider.algorithm() != HashAlgorithm::SHA256
        })
    });

    let result = ServerCertificateHashVerification::new(Vec::new(), &provider);

    assert!(matches!(result, Err(e) if e.kind() == ErrorKind::Unsupported));
}

#[test]
fn test_server_certificate_hash_verification_rejects_invalid_signature() {
    let provider = aws_lc_rs::default_provider();
    let Ok(verifier) = ServerCertificateHashVerification::new(Vec::new(), &provider) else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(key_pair) = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256) else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(parameters) = CertificateParams::new(vec!["localhost".to_owned()]) else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(certificate) = parameters.self_signed(&key_pair) else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(dss) = DigitallySignedStruct::read(&mut Reader::init(&[0x04, 0x03, 0x00, 0x00])) else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    let tls12_result = verifier.verify_tls12_signature(b"message", certificate.der(), &dss);
    let tls13_result = verifier.verify_tls13_signature(b"message", certificate.der(), &dss);

    assert!(matches!(
        tls12_result,
        Err(RustlsError::InvalidCertificate(
            CertificateError::BadSignature
        ))
    ));
    assert!(matches!(
        tls13_result,
        Err(RustlsError::InvalidCertificate(
            CertificateError::BadSignature
        ))
    ));
}

#[test]
fn test_server_certificate_hash_verification_rejects_unlisted_hash() {
    let provider = aws_lc_rs::default_provider();
    let Ok(verifier) =
        ServerCertificateHashVerification::new(vec![[0; SHA256_DIGEST_SIZE]], &provider)
    else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let certificate = CertificateDer::from(b"abc".to_vec());
    let Ok(server_name) = ServerName::try_from("localhost") else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let now = UnixTime::now();

    let result = verifier.verify_server_cert(&certificate, &[], &server_name, &[], now);

    assert!(matches!(
        result,
        Err(RustlsError::InvalidCertificate(
            CertificateError::UnknownIssuer
        ))
    ));
}
