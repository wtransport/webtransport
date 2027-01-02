//! Unit tests for the `crate::types` module.

use std::error::Error;
use std::sync::Arc;

use bytes::Bytes;

use super::*;

#[test]
fn test_command_error_display_and_source_success() {
    let connection_error = Arc::new(ConnectionError {
        h3_error_code: None,
        quic_error_code: None,
        reason: None,
        termination: ConnectionTermination::IdleTimeout,
    });
    let error = CommandError::ConnectionTerminated {
        error: Some(connection_error),
    };

    let display_output = error.to_string();
    let source_output = error.source().map(ToString::to_string);

    assert_eq!(display_output, "connection terminated");
    assert_eq!(source_output.as_deref(), Some("connection terminated"));
    assert!(CommandError::Invalid.source().is_none());
}

#[test]
fn test_connection_state_traits_behavior_success() {
    let state = ConnectionState::Connected;

    let state_copy = state;
    let debug_output = format!("{state:?}");

    assert_eq!(state, state_copy);
    assert_eq!(debug_output, "Connected");
}

#[test]
fn test_connection_termination_traits_behavior_success() {
    let termination = ConnectionTermination::PeerClose;

    let termination_copy = termination;
    let debug_output = format!("{termination:?}");

    assert_eq!(termination, termination_copy);
    assert_eq!(debug_output, "PeerClose");
}

#[test]
fn test_integer_types_format_as_integers() {
    let error_code = H3ErrorCode(0x10C);

    assert_eq!(format!("{error_code}"), "268");
    assert_eq!(format!("{error_code:?}"), "268");
    assert_eq!(format!("{error_code:#x}"), "0x10c");
    assert_eq!(format!("{:?}", Some(ApplicationErrorCode(5))), "Some(5)");
}

#[test]
fn test_integer_types_instantiation_and_usage_success() {
    let h3_error_code: H3ErrorCode = H3ErrorCode(404);
    let headers: Headers = vec![(Bytes::from("content-type"), Bytes::from("application/json"))];
    let command_id: CommandId = CommandId(1001);
    let session_id: SessionId = SessionId(500);
    let stream_id: StreamId = StreamId(8);

    assert_eq!(h3_error_code, H3ErrorCode(404));
    assert_eq!(headers.len(), 1);
    assert_eq!(
        headers.first().map(|(key, _)| key),
        Some(&Bytes::from("content-type"))
    );
    assert_eq!(command_id, CommandId(1001));
    assert_eq!(session_id, SessionId(500));
    assert_eq!(stream_id, StreamId(8));
}

#[test]
fn test_integer_types_new_and_value_round_trip() {
    assert_eq!(ApplicationErrorCode::new(1).value(), 1);
    assert_eq!(CommandId::new(2).value(), 2);
    assert_eq!(H3ErrorCode::new(3).value(), 3);
    assert_eq!(QuicErrorCode::new(4).value(), 4);
    assert_eq!(SessionId::new(5).value(), 5);
    assert_eq!(StreamId::new(6).value(), 6);
}

#[test]
fn test_session_state_traits_behavior_success() {
    let state = SessionState::Connected;

    let state_copy = state;
    let debug_output = format!("{state:?}");

    assert_eq!(state, state_copy);
    assert_eq!(debug_output, "Connected");
}

#[test]
fn test_stream_direction_traits_behavior_success() {
    let direction = StreamDirection::Bidirectional;

    let direction_copy = direction;
    let debug_output = format!("{direction:?}");

    assert_eq!(direction, direction_copy);
    assert_eq!(debug_output, "Bidirectional");
}

#[test]
fn test_stream_id_from_session_id_success() {
    let stream_id = StreamId::from(SessionId(8));

    assert_eq!(stream_id, StreamId(8));
}

#[test]
fn test_stream_receive_state_traits_behavior_success() {
    let state = StreamReceiveState::ResetRead;

    let state_copy = state;
    let debug_output = format!("{state:?}");

    assert_eq!(state, state_copy);
    assert_eq!(debug_output, "ResetRead");
}

#[test]
fn test_stream_send_state_traits_behavior_success() {
    let state = StreamSendState::ResetSent;

    let state_copy = state;
    let debug_output = format!("{state:?}");

    assert_eq!(state, state_copy);
    assert_eq!(debug_output, "ResetSent");
}
