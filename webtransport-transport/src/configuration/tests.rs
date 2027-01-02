//! Unit tests for the `crate::configuration` module.

use std::time::Duration;

use rstest::rstest;
use webtransport_protocol::constants::{
    H3_MIN_STREAM_DATA_UNI_LIMIT, H3_MIN_UNIDIRECTIONAL_STREAM_COUNT, QUIC_VARINT_LIMIT,
    WT_SESSION_CONNECT_STREAM_COUNT, WT_STREAMS_LIMIT,
};

use super::*;
use crate::constants::{
    QUIC_MIN_UDP_PAYLOAD_SIZE_LIMIT, QUIC_UDP_PAYLOAD_SIZE_LIMIT, SHA256_DIGEST_SIZE,
    UDP_IPV4_PAYLOAD_SIZE_LIMIT,
};

fn mock_certificate() -> (Vec<u8>, Vec<u8>) {
    let Ok((_, certificate, private_key)) =
        crate::certificate::generate_certificate("localhost", false, 1)
    else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    (certificate, private_key)
}

#[test]
fn test_client_configuration_default_values() {
    let configuration = ClientConfiguration::default();

    assert!(configuration.client_certificate.is_none());
    assert_eq!(
        configuration.connection_attempt_delay,
        Duration::from_millis(250)
    );
    assert_eq!(
        configuration.keep_alive_interval,
        Some(Duration::from_secs(30))
    );
    assert_eq!(
        configuration.server_certificate_verification,
        ServerCertificateVerification::NativeRoots
    );
}

#[test]
fn test_configuration_default_values() {
    let configuration = Configuration::default();

    assert_eq!(
        configuration.congestion_control_algorithm,
        CongestionControlAlgorithm::Cubic
    );
    assert_eq!(configuration.connection_receive_window, 16 * 1024 * 1024);
    assert_eq!(configuration.connection_send_window, 16 * 1024 * 1024);
    assert_eq!(configuration.datagram_send_buffer_size, 128 * 1024);
    assert_eq!(configuration.initial_rtt, Duration::from_millis(333));
    assert_eq!(configuration.max_connections, 100);
    assert_eq!(configuration.max_idle_timeout, Duration::from_secs(60));
    assert_eq!(configuration.max_send_udp_payload_size, 1452);
    assert_eq!(configuration.max_streams_bidi, 100);
    assert_eq!(configuration.max_streams_uni, 100);
    assert_eq!(configuration.max_udp_payload_size, 1472);
    assert_eq!(configuration.stream_receive_window, 1024 * 1024);
}

#[test]
fn test_server_configuration_new_accepts_certificate() {
    let (certificate, private_key) = mock_certificate();

    let result = ServerConfiguration::new(vec![certificate], private_key);

    assert!(matches!(
        result,
        Ok(configuration) if configuration.client_certificate_verification
            == ClientCertificateVerification::Disabled
    ));
}

#[rstest]
#[case::empty_certificates(false, true)]
#[case::invalid_private_key(true, false)]
fn test_server_configuration_new_rejects_invalid(
    #[case] has_certificate: bool,
    #[case] has_private_key: bool,
) {
    let (certificate, private_key) = mock_certificate();
    let certificates = if has_certificate {
        vec![certificate]
    } else {
        Vec::new()
    };
    let private_key = if has_private_key {
        private_key
    } else {
        Vec::new()
    };

    let result = ServerConfiguration::new(certificates, private_key);

    assert!(matches!(result, Err(error) if error.name() == "server_certificate"));
}

#[test]
fn test_set_client_certificate_accepts_certificate() {
    let (certificate, private_key) = mock_certificate();
    let mut configuration = ClientConfiguration::default();

    let result = configuration.set_client_certificate(vec![certificate], private_key);

    assert_eq!(result, Ok(()));
    assert!(configuration.client_certificate.is_some());
}

#[rstest]
#[case::empty_certificates(false, true)]
#[case::invalid_private_key(true, false)]
fn test_set_client_certificate_rejects_invalid(
    #[case] has_certificate: bool,
    #[case] has_private_key: bool,
) {
    let (certificate, private_key) = mock_certificate();
    let certificates = if has_certificate {
        vec![certificate]
    } else {
        Vec::new()
    };
    let private_key = if has_private_key {
        private_key
    } else {
        Vec::new()
    };
    let mut configuration = ClientConfiguration::default();

    let result = configuration.set_client_certificate(certificates, private_key);

    assert!(matches!(result, Err(error) if error.name() == "client_certificate"));
    assert!(configuration.client_certificate.is_none());
}

#[rstest]
#[case::disabled(ClientCertificateVerification::Disabled)]
#[case::optional(ClientCertificateVerification::Optional(vec![vec![0]]))]
#[case::required(ClientCertificateVerification::Required(vec![vec![0]]))]
fn test_set_client_certificate_verification_stores_value(
    #[case] client_certificate_verification: ClientCertificateVerification,
) {
    let (certificate, private_key) = mock_certificate();
    let Ok(mut configuration) = ServerConfiguration::new(vec![certificate], private_key) else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    configuration.set_client_certificate_verification(client_certificate_verification.clone());

    assert_eq!(
        configuration.client_certificate_verification,
        client_certificate_verification
    );
}

#[rstest]
#[case(CongestionControlAlgorithm::Bbr)]
#[case(CongestionControlAlgorithm::Cubic)]
#[case(CongestionControlAlgorithm::Reno)]
fn test_set_congestion_control_algorithm_stores_value(
    #[case] congestion_control_algorithm: CongestionControlAlgorithm,
) {
    let mut configuration = Configuration::default();

    configuration.set_congestion_control_algorithm(congestion_control_algorithm);

    assert_eq!(
        configuration.congestion_control_algorithm,
        congestion_control_algorithm
    );
}

#[rstest]
#[case::above_maximum(Duration::from_millis(2001), false)]
#[case::below_minimum(Duration::from_millis(99), false)]
#[case::maximum(Duration::from_secs(2), true)]
#[case::minimum(Duration::from_millis(100), true)]
fn test_set_connection_attempt_delay_range(
    #[case] connection_attempt_delay: Duration,
    #[case] is_valid: bool,
) {
    let mut configuration = ClientConfiguration::default();

    let result = configuration.set_connection_attempt_delay(connection_attempt_delay);

    assert_eq!(result.is_ok(), is_valid);
    assert_eq!(
        configuration.connection_attempt_delay == connection_attempt_delay,
        is_valid
    );
}

#[rstest]
#[case::above_maximum(QUIC_VARINT_LIMIT + 1, false)]
#[case::maximum(QUIC_VARINT_LIMIT, true)]
#[case::minimum(1, true)]
#[case::zero(0, false)]
fn test_set_connection_receive_window_range(
    #[case] connection_receive_window: u64,
    #[case] is_valid: bool,
) {
    let mut configuration = Configuration::default();

    let result = configuration.set_connection_receive_window(connection_receive_window);

    assert_eq!(result.is_ok(), is_valid);
    assert_eq!(
        configuration.connection_receive_window == connection_receive_window,
        is_valid
    );
}

#[rstest]
#[case::maximum(Duration::MAX, true)]
#[case::minimum(Duration::from_nanos(1), true)]
#[case::zero(Duration::ZERO, false)]
fn test_set_initial_rtt_range(#[case] initial_rtt: Duration, #[case] is_valid: bool) {
    let mut configuration = Configuration::default();

    let result = configuration.set_initial_rtt(initial_rtt);

    assert_eq!(result.is_ok(), is_valid);
    assert_eq!(configuration.initial_rtt == initial_rtt, is_valid);
}

#[rstest]
#[case::minimum(Some(Duration::from_nanos(1)), true)]
#[case::none(None, true)]
#[case::zero(Some(Duration::ZERO), false)]
fn test_set_keep_alive_interval_range(
    #[case] keep_alive_interval: Option<Duration>,
    #[case] is_valid: bool,
) {
    let mut configuration = ClientConfiguration::default();

    let result = configuration.set_keep_alive_interval(keep_alive_interval);

    assert_eq!(result.is_ok(), is_valid);
    assert_eq!(
        configuration.keep_alive_interval == keep_alive_interval,
        is_valid
    );
}

#[rstest]
#[case::above_maximum(Duration::from_millis(QUIC_VARINT_LIMIT + 1), false)]
#[case::maximum(Duration::from_millis(QUIC_VARINT_LIMIT), true)]
#[case::minimum(Duration::from_nanos(1), true)]
#[case::zero(Duration::ZERO, false)]
fn test_set_max_idle_timeout_range(#[case] max_idle_timeout: Duration, #[case] is_valid: bool) {
    let mut configuration = Configuration::default();

    let result = configuration.set_max_idle_timeout(max_idle_timeout);

    assert_eq!(result.is_ok(), is_valid);
    assert_eq!(configuration.max_idle_timeout == max_idle_timeout, is_valid);
}

#[rstest]
#[case::above_maximum(UDP_IPV4_PAYLOAD_SIZE_LIMIT + 1, false)]
#[case::below_minimum(QUIC_MIN_UDP_PAYLOAD_SIZE_LIMIT - 1, false)]
#[case::maximum(UDP_IPV4_PAYLOAD_SIZE_LIMIT, true)]
#[case::minimum(QUIC_MIN_UDP_PAYLOAD_SIZE_LIMIT, true)]
fn test_set_max_send_udp_payload_size_range(
    #[case] max_send_udp_payload_size: u64,
    #[case] is_valid: bool,
) {
    let mut configuration = Configuration::default();

    let result = configuration.set_max_send_udp_payload_size(max_send_udp_payload_size);

    assert_eq!(result.is_ok(), is_valid);
    assert_eq!(
        configuration.max_send_udp_payload_size == max_send_udp_payload_size,
        is_valid
    );
}

#[rstest]
#[case::above_maximum(WT_STREAMS_LIMIT + 1, false)]
#[case::below_minimum(WT_SESSION_CONNECT_STREAM_COUNT - 1, false)]
#[case::maximum(WT_STREAMS_LIMIT, true)]
#[case::minimum(WT_SESSION_CONNECT_STREAM_COUNT, true)]
fn test_set_max_streams_bidi_range(#[case] max_streams_bidi: u64, #[case] is_valid: bool) {
    let mut configuration = Configuration::default();

    let result = configuration.set_max_streams_bidi(max_streams_bidi);

    assert_eq!(result.is_ok(), is_valid);
    assert_eq!(configuration.max_streams_bidi == max_streams_bidi, is_valid);
}

#[rstest]
#[case::above_maximum(WT_STREAMS_LIMIT + 1, false)]
#[case::below_minimum(H3_MIN_UNIDIRECTIONAL_STREAM_COUNT - 1, false)]
#[case::maximum(WT_STREAMS_LIMIT, true)]
#[case::minimum(H3_MIN_UNIDIRECTIONAL_STREAM_COUNT, true)]
fn test_set_max_streams_uni_range(#[case] max_streams_uni: u64, #[case] is_valid: bool) {
    let mut configuration = Configuration::default();

    let result = configuration.set_max_streams_uni(max_streams_uni);

    assert_eq!(result.is_ok(), is_valid);
    assert_eq!(configuration.max_streams_uni == max_streams_uni, is_valid);
}

#[rstest]
#[case::above_maximum(QUIC_UDP_PAYLOAD_SIZE_LIMIT + 1, false)]
#[case::below_minimum(QUIC_MIN_UDP_PAYLOAD_SIZE_LIMIT - 1, false)]
#[case::maximum(QUIC_UDP_PAYLOAD_SIZE_LIMIT, true)]
#[case::minimum(QUIC_MIN_UDP_PAYLOAD_SIZE_LIMIT, true)]
fn test_set_max_udp_payload_size_range(#[case] max_udp_payload_size: u64, #[case] is_valid: bool) {
    let mut configuration = Configuration::default();

    let result = configuration.set_max_udp_payload_size(max_udp_payload_size);

    assert_eq!(result.is_ok(), is_valid);
    assert_eq!(
        configuration.max_udp_payload_size == max_udp_payload_size,
        is_valid
    );
}

#[rstest]
#[case::maximum(u64::MAX, true)]
#[case::minimum(1, true)]
#[case::zero(0, false)]
fn test_set_positive_count_range(#[case] value: u64, #[case] is_valid: bool) {
    let mut configuration = Configuration::default();

    let results = [
        configuration.set_connection_send_window(value),
        configuration.set_datagram_send_buffer_size(value),
        configuration.set_max_connections(value),
    ];

    assert!(results.iter().all(|result| result.is_ok() == is_valid));
    assert_eq!(configuration.connection_send_window == value, is_valid);
    assert_eq!(configuration.datagram_send_buffer_size == value, is_valid);
    assert_eq!(configuration.max_connections == value, is_valid);
}

#[rstest]
#[case::disabled(ServerCertificateVerification::Disabled)]
#[case::hashes(ServerCertificateVerification::Hashes(vec![[0; SHA256_DIGEST_SIZE]]))]
#[case::native_roots(ServerCertificateVerification::NativeRoots)]
#[case::roots(ServerCertificateVerification::Roots(vec![vec![0]]))]
fn test_set_server_certificate_verification_accepts_member(
    #[case] server_certificate_verification: ServerCertificateVerification,
) {
    let mut configuration = ClientConfiguration::default();

    let result =
        configuration.set_server_certificate_verification(server_certificate_verification.clone());

    assert_eq!(result, Ok(()));
    assert_eq!(
        configuration.server_certificate_verification,
        server_certificate_verification
    );
}

#[test]
fn test_set_server_certificate_verification_rejects_empty_hashes() {
    let mut configuration = ClientConfiguration::default();

    let result = configuration
        .set_server_certificate_verification(ServerCertificateVerification::Hashes(Vec::new()));

    assert!(matches!(result, Err(error) if error.name() == "server_certificate_verification"));
    assert_eq!(
        configuration.server_certificate_verification,
        ServerCertificateVerification::NativeRoots
    );
}

#[rstest]
#[case::above_maximum(QUIC_VARINT_LIMIT + 1, false)]
#[case::below_minimum(H3_MIN_STREAM_DATA_UNI_LIMIT - 1, false)]
#[case::maximum(QUIC_VARINT_LIMIT, true)]
#[case::minimum(H3_MIN_STREAM_DATA_UNI_LIMIT, true)]
fn test_set_stream_receive_window_range(
    #[case] stream_receive_window: u64,
    #[case] is_valid: bool,
) {
    let mut configuration = Configuration::default();

    let result = configuration.set_stream_receive_window(stream_receive_window);

    assert_eq!(result.is_ok(), is_valid);
    assert_eq!(
        configuration.stream_receive_window == stream_receive_window,
        is_valid
    );
}
