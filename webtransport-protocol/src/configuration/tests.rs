//! Unit tests for the `crate::configuration` module.

use std::time::Duration;

use rstest::rstest;

use super::*;
use crate::constants::{QUIC_VARINT_LIMIT, WT_STREAMS_LIMIT};

#[test]
fn test_configuration_default_values() {
    let configuration = Configuration::default();

    assert_eq!(configuration.close_timeout, Duration::from_secs(5));
    assert_eq!(configuration.initial_max_data, 4 * 1024 * 1024);
    assert_eq!(configuration.initial_max_streams_bidi, 10);
    assert_eq!(configuration.initial_max_streams_uni, 10);
    assert_eq!(configuration.max_capsule_size, 65536);
    assert_eq!(configuration.max_field_section_size, 65536);
    assert_eq!(configuration.max_pending_datagrams, 100);
    assert_eq!(configuration.max_pending_streams, 10);
    assert_eq!(configuration.max_sessions, 10);
    assert_eq!(configuration.pending_datagram_ttl, None);
    assert_eq!(configuration.session_receive_window, 4 * 1024 * 1024);
}

#[test]
fn test_configuration_default_values_pass_validation() {
    let default = Configuration::default();
    let mut configuration = Configuration::default();

    assert_eq!(
        configuration.set_close_timeout(default.close_timeout),
        Ok(())
    );
    assert_eq!(
        configuration.set_initial_max_data(default.initial_max_data),
        Ok(())
    );
    assert_eq!(
        configuration.set_initial_max_streams_bidi(default.initial_max_streams_bidi),
        Ok(())
    );
    assert_eq!(
        configuration.set_initial_max_streams_uni(default.initial_max_streams_uni),
        Ok(())
    );
    assert_eq!(
        configuration.set_max_capsule_size(default.max_capsule_size),
        Ok(())
    );
    assert_eq!(
        configuration.set_max_field_section_size(default.max_field_section_size),
        Ok(())
    );
    assert_eq!(
        configuration.set_max_pending_datagrams(default.max_pending_datagrams),
        Ok(())
    );
    assert_eq!(
        configuration.set_max_pending_streams(default.max_pending_streams),
        Ok(())
    );
    assert_eq!(configuration.set_max_sessions(default.max_sessions), Ok(()));
    assert_eq!(
        configuration.set_pending_datagram_ttl(default.pending_datagram_ttl),
        Ok(())
    );
    assert_eq!(
        configuration.set_session_receive_window(default.session_receive_window),
        Ok(())
    );
}

#[test]
fn test_configuration_error_display() {
    let mut configuration = Configuration::default();

    let result = configuration.set_max_sessions(0);

    assert!(matches!(
        result,
        Err(error) if error.name() == "max_sessions"
            && error.to_string() == "max_sessions validate invalid"
    ));
}

#[test]
fn test_early_event_configuration_default_values() {
    let configuration = EarlyEventConfiguration::default();

    assert_eq!(configuration.early_event_ttl(), Duration::from_secs(5));
    assert_eq!(configuration.max_connection_early_events, 1000);
    assert_eq!(configuration.max_session_early_events, 100);
}

#[rstest]
#[case::maximum(Duration::MAX, true)]
#[case::minimum(Duration::from_nanos(1), true)]
#[case::zero(Duration::ZERO, false)]
fn test_set_close_timeout_range(#[case] close_timeout: Duration, #[case] is_valid: bool) {
    let mut configuration = Configuration::default();

    let result = configuration.set_close_timeout(close_timeout);

    assert_eq!(result.is_ok(), is_valid);
    assert_eq!(configuration.close_timeout == close_timeout, is_valid);
}

#[rstest]
#[case::maximum(Duration::MAX, true)]
#[case::minimum(Duration::from_nanos(1), true)]
#[case::zero(Duration::ZERO, false)]
fn test_set_early_event_ttl_range(#[case] early_event_ttl: Duration, #[case] is_valid: bool) {
    let mut configuration = EarlyEventConfiguration::default();

    let result = configuration.set_early_event_ttl(early_event_ttl);

    assert_eq!(result.is_ok(), is_valid);
    assert_eq!(configuration.early_event_ttl() == early_event_ttl, is_valid);
}

#[rstest]
#[case::above_maximum(QUIC_VARINT_LIMIT + 1, false)]
#[case::maximum(QUIC_VARINT_LIMIT, true)]
#[case::zero(0, true)]
fn test_set_initial_max_data_range(#[case] initial_max_data: u64, #[case] is_valid: bool) {
    let mut configuration = Configuration::default();

    let result = configuration.set_initial_max_data(initial_max_data);

    assert_eq!(result.is_ok(), is_valid);
    assert_eq!(configuration.initial_max_data == initial_max_data, is_valid);
}

#[rstest]
#[case::above_maximum(WT_STREAMS_LIMIT + 1, false)]
#[case::maximum(WT_STREAMS_LIMIT, true)]
#[case::zero(0, true)]
fn test_set_initial_max_streams_range(#[case] initial_max_streams: u64, #[case] is_valid: bool) {
    let mut configuration = Configuration::default();

    let result_bidi = configuration.set_initial_max_streams_bidi(initial_max_streams);
    let result_uni = configuration.set_initial_max_streams_uni(initial_max_streams);

    assert_eq!(result_bidi.is_ok(), is_valid);
    assert_eq!(result_uni.is_ok(), is_valid);
    assert_eq!(
        configuration.initial_max_streams_bidi == initial_max_streams,
        is_valid
    );
    assert_eq!(
        configuration.initial_max_streams_uni == initial_max_streams,
        is_valid
    );
}

#[rstest]
#[case::above_maximum(H3_FIELD_SECTION_SIZE_LIMIT + 1, false)]
#[case::maximum(H3_FIELD_SECTION_SIZE_LIMIT, true)]
#[case::minimum(1, true)]
#[case::zero(0, false)]
fn test_set_max_field_section_size_range(
    #[case] max_field_section_size: u64,
    #[case] is_valid: bool,
) {
    let mut configuration = Configuration::default();

    let result = configuration.set_max_field_section_size(max_field_section_size);

    assert_eq!(result.is_ok(), is_valid);
    assert_eq!(
        configuration.max_field_section_size == max_field_section_size,
        is_valid
    );
}

#[rstest]
#[case::none(None, true)]
#[case::some(Some(Duration::from_nanos(1)), true)]
#[case::zero(Some(Duration::ZERO), false)]
fn test_set_pending_datagram_ttl_range(
    #[case] pending_datagram_ttl: Option<Duration>,
    #[case] is_valid: bool,
) {
    let mut configuration = Configuration {
        pending_datagram_ttl: Some(Duration::from_secs(1)),
        ..Configuration::default()
    };

    let result = configuration.set_pending_datagram_ttl(pending_datagram_ttl);

    assert_eq!(result.is_ok(), is_valid);
    assert_eq!(
        configuration.pending_datagram_ttl == pending_datagram_ttl,
        is_valid
    );
}

#[rstest]
#[case::maximum(u64::MAX, true)]
#[case::minimum(1, true)]
#[case::zero(0, false)]
fn test_set_positive_count_range(#[case] value: u64, #[case] is_valid: bool) {
    let mut configuration = Configuration::default();
    let mut early_event_configuration = EarlyEventConfiguration::default();

    let results = [
        configuration.set_max_capsule_size(value),
        configuration.set_max_pending_datagrams(value),
        configuration.set_max_pending_streams(value),
        configuration.set_max_sessions(value),
        early_event_configuration.set_max_connection_early_events(value),
        early_event_configuration.set_max_session_early_events(value),
    ];

    assert!(results.iter().all(|result| result.is_ok() == is_valid));
    assert_eq!(configuration.max_capsule_size == value, is_valid);
    assert_eq!(configuration.max_pending_datagrams == value, is_valid);
    assert_eq!(configuration.max_pending_streams == value, is_valid);
    assert_eq!(configuration.max_sessions == value, is_valid);
    assert_eq!(
        early_event_configuration.max_connection_early_events == value,
        is_valid
    );
    assert_eq!(
        early_event_configuration.max_session_early_events == value,
        is_valid
    );
}

#[rstest]
#[case::above_maximum(QUIC_VARINT_LIMIT + 1, false)]
#[case::maximum(QUIC_VARINT_LIMIT, true)]
#[case::minimum(1, true)]
#[case::zero(0, false)]
fn test_set_session_receive_window_range(
    #[case] session_receive_window: u64,
    #[case] is_valid: bool,
) {
    let mut configuration = Configuration::default();

    let result = configuration.set_session_receive_window(session_receive_window);

    assert_eq!(result.is_ok(), is_valid);
    assert_eq!(
        configuration.session_receive_window == session_receive_window,
        is_valid
    );
}
