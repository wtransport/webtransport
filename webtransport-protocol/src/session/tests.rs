//! Unit tests for the `crate::session` module.

use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};
use rstest::{fixture, rstest};

use super::*;
use crate::constants::{
    ERR_H3_GREASE, ERR_H3_MESSAGE_ERROR, ERR_H3_NO_ERROR, ERR_H3_REQUEST_CANCELLED,
    ERR_WT_ALPN_ERROR, ERR_WT_BUFFERED_STREAM_REJECTED, ERR_WT_FLOW_CONTROL_ERROR,
    ERR_WT_SESSION_GONE, QUIC_VARINT_LIMIT, WT_CLOSE_REASON_SIZE_LIMIT, WT_PROTOCOL,
    WT_STREAMS_LIMIT,
};
use crate::events::{
    Effect, H3Effect, QuicEffect, SessionEvent, StreamEvent, TlsEffect, UserEffect,
};
use crate::types::{
    ApplicationErrorCode, CommandError, CommandId, CommandResult, ConnectionError,
    ConnectionTermination, H3Capsule, H3ErrorCode, Headers, SessionError, SessionId, SessionState,
    StreamDirection, StreamId,
};
use crate::utilities;

fn instant(seconds: f64) -> Instant {
    static ORIGIN: LazyLock<Instant> = LazyLock::new(Instant::now);

    *ORIGIN + Duration::from_secs_f64(seconds)
}

#[fixture]
fn fixture_client_session(
    fixture_headers: Headers,
    fixture_wt_available_protocols: Vec<String>,
) -> Session {
    Session::new(
        SessionId(100),
        "/test".to_owned(),
        fixture_headers,
        Some(fixture_wt_available_protocols),
        true,
        SessionParameters {
            flow_control_negotiated: true,
            initial_max_data: 4 * 1024 * 1024,
            initial_max_streams_bidi: 10,
            initial_max_streams_uni: 10,
            max_pending_datagrams: 100,
            max_pending_streams: 10,
            peer_max_data: 4 * 1024 * 1024,
            peer_max_streams_bidi: 10,
            peer_max_streams_uni: 10,
            pending_datagram_ttl: None,
            receive_window: 4 * 1024 * 1024,
        },
        instant(0.0),
    )
}

#[fixture]
fn fixture_connection_error() -> Arc<ConnectionError> {
    Arc::new(ConnectionError {
        h3_error_code: None,
        quic_error_code: None,
        reason: None,
        termination: ConnectionTermination::IdleTimeout,
    })
}

#[fixture]
fn fixture_headers() -> Headers {
    vec![]
}

#[fixture]
fn fixture_server_session(
    fixture_headers: Headers,
    fixture_wt_available_protocols: Vec<String>,
) -> Session {
    Session::new(
        SessionId(100),
        "/test".to_owned(),
        fixture_headers,
        Some(fixture_wt_available_protocols),
        false,
        SessionParameters {
            flow_control_negotiated: true,
            initial_max_data: 4 * 1024 * 1024,
            initial_max_streams_bidi: 10,
            initial_max_streams_uni: 10,
            max_pending_datagrams: 100,
            max_pending_streams: 10,
            peer_max_data: 4 * 1024 * 1024,
            peer_max_streams_bidi: 10,
            peer_max_streams_uni: 10,
            pending_datagram_ttl: None,
            receive_window: 4 * 1024 * 1024,
        },
        instant(0.0),
    )
}

#[fixture]
fn fixture_session_error() -> Arc<SessionError> {
    Arc::new(SessionError {
        error_code: Some(ApplicationErrorCode(42)),
        reason: Some("bye".to_owned()),
        response_headers: None,
        status_code: None,
    })
}

#[fixture]
fn fixture_wt_available_protocols() -> Vec<String> {
    vec!["h3".to_owned()]
}

#[rstest]
fn test_abort_after_stop_sending(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session.receive_stop_sending(
        StreamId(100),
        ERR_H3_REQUEST_CANCELLED,
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.abort(ERR_H3_MESSAGE_ERROR, &mut h3_effects);

    assert!(fixture_server_session.error.is_some());
    assert_eq!(fixture_server_session.state, SessionState::Closed);
    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::ResetRequestStream {
                error_code: ERR_H3_MESSAGE_ERROR,
                stream_id: StreamId(100),
            },
            H3Effect::StopRequestStream {
                error_code: ERR_H3_MESSAGE_ERROR,
                stream_id: StreamId(100),
            },
        ]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Closed { error, .. },
                ..
            }),
        ] if error.error_code.is_none() && error.reason.is_none()
    ));
}

#[rstest]
fn test_abort_already_closed(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Closed;
    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.abort(H3ErrorCode(0), &mut h3_effects);
    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_abort_clears_pending_queues(mut fixture_server_session: Session) {
    fixture_server_session.receive_datagram(
        Bytes::from_static(b"datagram"),
        instant(1.0),
        instant(1.0),
    );
    fixture_server_session.receive_stream(StreamId(4), instant(1.0), &mut Vec::new());

    fixture_server_session.abort(H3ErrorCode(0), &mut Vec::new());

    assert!(fixture_server_session.pending_datagrams.is_empty());
    assert!(fixture_server_session.pending_streams.is_empty());
}

#[rstest]
fn test_abort_discards_pending_stream_events(mut fixture_server_session: Session) {
    fixture_server_session.receive_stream(StreamId(4), instant(1.0), &mut Vec::new());

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.abort(ERR_H3_REQUEST_CANCELLED, &mut h3_effects);

    assert!(!fixture_server_session.has_stream(StreamId(4)));
    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::ResetRequestStream {
                error_code: ERR_H3_REQUEST_CANCELLED,
                stream_id: StreamId(100),
            },
            H3Effect::StopRequestStream {
                error_code: ERR_H3_REQUEST_CANCELLED,
                stream_id: StreamId(100),
            },
        ]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::ResetStream {
                error_code: ERR_WT_BUFFERED_STREAM_REJECTED,
                stream_id: StreamId(4),
            }),
            Effect::Quic(QuicEffect::StopStream {
                error_code: ERR_WT_BUFFERED_STREAM_REJECTED,
                stream_id: StreamId(4),
            }),
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Closed { error, .. },
                ..
            }),
        ] if error.error_code.is_none() && error.reason.is_none()
    ));
}

#[rstest]
fn test_abort_fails_pending_read_datagram_commands(mut fixture_server_session: Session) {
    fixture_server_session.read_datagram(CommandId(600), instant(1.0));

    let effects = fixture_server_session.abort(H3ErrorCode(0), &mut Vec::new());

    assert!(effects.iter().any(|effect| {
        matches!(
            effect,
            Effect::User(UserEffect::FailCommand {
                command_id: CommandId(600),
                error: CommandError::SessionTerminated { error: Some(error) },
                reason,
            }) if error.error_code.is_none() && reason == "wt_session abort"
        )
    }));
    assert!(
        fixture_server_session
            .pending_read_datagram_command_ids
            .is_empty()
    );
}

#[rstest]
fn test_abort_when_closing(
    mut fixture_server_session: Session,
    fixture_session_error: Arc<SessionError>,
) {
    fixture_server_session.state = SessionState::Closing;
    fixture_server_session.error = Some(fixture_session_error);

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.abort(ERR_H3_REQUEST_CANCELLED, &mut h3_effects);

    assert_eq!(fixture_server_session.state, SessionState::Closed);
    assert!(matches!(
        fixture_server_session.error.as_deref(),
        Some(SessionError {
            error_code: Some(ApplicationErrorCode(42)),
            ..
        })
    ));
    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::ResetRequestStream {
                error_code: ERR_H3_REQUEST_CANCELLED,
                stream_id: StreamId(100),
            },
            H3Effect::StopRequestStream {
                error_code: ERR_H3_REQUEST_CANCELLED,
                stream_id: StreamId(100),
            },
        ]
    ));
    assert!(effects.is_empty());
}

#[rstest]
fn test_accept_session_after_peer_session_gone_closes_session(mut fixture_server_session: Session) {
    fixture_server_session.receive_stream(StreamId(0), instant(1.0), &mut Vec::new());
    fixture_server_session.receive_stop_sending(StreamId(0), ERR_WT_SESSION_GONE, &mut Vec::new());

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.accept(
        CommandId(500),
        vec![],
        None,
        None,
        instant(1.0),
        &mut h3_effects,
    );

    assert_eq!(fixture_server_session.state, SessionState::Closing);
    assert!(fixture_server_session.error.is_none());
    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::SendHeaders { .. },
            H3Effect::ReceiveCapsule {
                stream_id: StreamId(100)
            },
            H3Effect::CloseRequestStream {
                stream_id: StreamId(100)
            },
        ]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Ready { .. },
                ..
            }),
            Effect::User(UserEffect::CompleteCommand {
                command_id: CommandId(500),
                result: CommandResult::None,
            }),
            Effect::User(UserEffect::EmitStreamEvent {
                event: StreamEvent::Opened { .. },
                stream_id: StreamId(0),
            }),
            Effect::User(UserEffect::EmitStreamEvent {
                event: StreamEvent::StopSendingReceived { error_code: None },
                stream_id: StreamId(0),
            }),
            Effect::Quic(QuicEffect::StopStream {
                error_code: ERR_WT_SESSION_GONE,
                stream_id: StreamId(0),
            }),
        ]
    ));
}

#[rstest]
fn test_accept_session_appends_headers(mut fixture_server_session: Session) {
    let headers = vec![(Bytes::from("server"), Bytes::from("pywebtransport"))];

    let mut h3_effects = Vec::new();
    fixture_server_session.accept(
        CommandId(500),
        headers,
        None,
        None,
        instant(1.0),
        &mut h3_effects,
    );

    assert!(matches!(
        h3_effects.first(),
        Some(H3Effect::SendHeaders { .. })
    ));

    if let Some(H3Effect::SendHeaders { headers, .. }) = h3_effects.first() {
        assert_eq!(
            headers,
            &vec![
                (Bytes::from(":status"), Bytes::from("200")),
                (Bytes::from("server"), Bytes::from("pywebtransport")),
            ]
        );
    }
}

#[rstest]
fn test_accept_session_client_failure(mut fixture_client_session: Session) {
    let mut h3_effects = Vec::new();
    let effects = fixture_client_session.accept(
        CommandId(500),
        vec![],
        None,
        None,
        instant(1.0),
        &mut h3_effects,
    );

    assert_eq!(fixture_client_session.state, SessionState::Connecting);

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            error: CommandError::Invalid,
            ..
        })]
    ));
    assert!(h3_effects.is_empty());

    if let [Effect::User(UserEffect::FailCommand { reason, .. })] = effects.as_slice() {
        assert_eq!(reason, "wt_session validate invalid");
    }
}

#[rstest]
fn test_accept_session_field_section_exceeding_peer_limit_failure(
    mut fixture_server_session: Session,
) {
    let peer_max_field_section_size = utilities::field_size(b":status", b"200") - 1;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.accept(
        CommandId(500),
        vec![],
        None,
        Some(peer_max_field_section_size),
        instant(1.0),
        &mut h3_effects,
    );

    assert_eq!(fixture_server_session.state, SessionState::Connecting);

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            error: CommandError::Invalid,
            ..
        })]
    ));
    assert!(h3_effects.is_empty());

    if let [Effect::User(UserEffect::FailCommand { reason, .. })] = effects.as_slice() {
        assert_eq!(reason, "h3_headers validate exceeded");
    }
}

#[rstest]
fn test_accept_session_field_section_within_peer_limit_success(
    mut fixture_server_session: Session,
) {
    let peer_max_field_section_size = utilities::field_size(b":status", b"200");

    let mut h3_effects = Vec::new();
    fixture_server_session.accept(
        CommandId(500),
        vec![],
        None,
        Some(peer_max_field_section_size),
        instant(1.0),
        &mut h3_effects,
    );

    assert_eq!(fixture_server_session.state, SessionState::Connected);

    assert!(matches!(
        h3_effects.first(),
        Some(H3Effect::SendHeaders { .. })
    ));
}

#[rstest]
fn test_accept_session_invalid_headers_failure(mut fixture_server_session: Session) {
    let headers = vec![(Bytes::from("content-length"), Bytes::from("0"))];

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.accept(
        CommandId(500),
        headers,
        None,
        None,
        instant(1.0),
        &mut h3_effects,
    );

    assert_eq!(fixture_server_session.state, SessionState::Connecting);

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            error: CommandError::Invalid,
            ..
        })]
    ));
    assert!(h3_effects.is_empty());

    if let [Effect::User(UserEffect::FailCommand { reason, .. })] = effects.as_slice() {
        assert_eq!(reason, "h3_headers validate invalid");
    }
}

#[rstest]
fn test_accept_session_replays_pending_queues(mut fixture_server_session: Session) {
    fixture_server_session.receive_datagram(
        Bytes::from_static(b"first"),
        instant(1.0),
        instant(1.0),
    );
    fixture_server_session.receive_datagram(
        Bytes::from_static(b"second"),
        instant(1.0),
        instant(1.0),
    );
    fixture_server_session.read_datagram(CommandId(600), instant(1.0));
    fixture_server_session.receive_stream(StreamId(4), instant(1.0), &mut Vec::new());
    fixture_server_session.receive_stop_sending(StreamId(4), H3ErrorCode(0), &mut Vec::new());

    let effects = fixture_server_session.accept(
        CommandId(500),
        vec![],
        None,
        None,
        instant(1.0),
        &mut Vec::new(),
    );

    assert_eq!(fixture_server_session.state, SessionState::Connected);
    assert_eq!(fixture_server_session.pending_datagrams.len(), 1);
    assert!(
        fixture_server_session
            .pending_read_datagram_command_ids
            .is_empty()
    );
    assert!(fixture_server_session.pending_streams.is_empty());

    let has_datagram_result = effects.iter().any(|effect| {
        matches!(
            effect,
            Effect::User(UserEffect::CompleteCommand {
                command_id: CommandId(600),
                result: CommandResult::Datagram(data),
            }) if data.as_ref() == b"first"
        )
    });
    let stream_events: Vec<_> = effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::User(UserEffect::EmitStreamEvent {
                event,
                stream_id: StreamId(4),
            }) => Some(event),
            _ => None,
        })
        .collect();

    assert!(has_datagram_result);
    assert!(matches!(
        stream_events.as_slice(),
        [
            StreamEvent::Opened { .. },
            StreamEvent::StopSendingReceived { .. }
        ]
    ));
}

#[rstest]
#[case::consumed(95, Some((4 * 1024 * 1024) + 95), 100)]
#[case::unconsumed(0, Some(4 * 1024 * 1024), 100)]
#[case::within_threshold(0, None, 2 * 1024 * 1024)]
fn test_accept_session_replenishes_data_credit(
    mut fixture_server_session: Session,
    #[case] data_length: usize,
    #[case] expected: Option<u64>,
    #[case] local_max_data: u64,
) {
    fixture_server_session.local_max_data = local_max_data;
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    fixture_server_session.handle_stream_created(
        StreamId(1),
        CommandId(500),
        false,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_session.read_stream(StreamId(1), CommandId(501), 100, &mut Vec::new());

    let data = Bytes::from(vec![0u8; data_length]);
    let mut h3_effects = Vec::new();
    let effects =
        fixture_server_session.receive_stream_data(StreamId(1), data, true, &mut h3_effects);

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::CompleteCommand {
            command_id: CommandId(501),
            ..
        })]
    ));

    let mut h3_effects = Vec::new();
    fixture_server_session.accept(
        CommandId(502),
        vec![],
        None,
        None,
        instant(1.0),
        &mut h3_effects,
    );

    assert_eq!(
        fixture_server_session.local_max_data,
        expected.unwrap_or(local_max_data)
    );
    assert_eq!(
        matches!(
            h3_effects.last(),
            Some(H3Effect::SendCapsule {
                capsule: H3Capsule::MaxData { .. },
                ..
            })
        ),
        expected.is_some()
    );
}

#[rstest]
#[case::bidirectional(false, 4)]
#[case::unidirectional(true, 2)]
fn test_accept_session_replenishes_streams_credit(
    mut fixture_server_session: Session,
    #[case] is_unidirectional: bool,
    #[case] stream_id: u64,
) {
    fixture_server_session.max_pending_streams = 0;

    for index in 0..5 {
        let mut h3_effects = Vec::new();
        fixture_server_session.receive_stream(
            StreamId(stream_id + index * 4),
            instant(1.0),
            &mut h3_effects,
        );

        assert!(
            !h3_effects
                .iter()
                .any(|effect| matches!(effect, H3Effect::SendCapsule { .. }))
        );
    }

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.accept(
        CommandId(500),
        vec![],
        None,
        None,
        instant(1.0),
        &mut h3_effects,
    );

    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::SendHeaders { .. },
            H3Effect::ReceiveCapsule { stream_id: StreamId(100) },
            H3Effect::SendCapsule {
                capsule: H3Capsule::MaxStreams {
                    is_unidirectional: emitted_is_unidirectional,
                    max_streams: 15,
                },
                ..
            },
        ] if *emitted_is_unidirectional == is_unidirectional
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Ready { .. },
                ..
            }),
            Effect::User(UserEffect::CompleteCommand { .. }),
        ]
    ));
}

#[rstest]
fn test_accept_session_server_success(mut fixture_server_session: Session) {
    let response_headers = vec![(Bytes::from(":status"), Bytes::from("200"))];

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.accept(
        CommandId(500),
        vec![],
        None,
        None,
        instant(1.0),
        &mut h3_effects,
    );

    assert_eq!(fixture_server_session.state, SessionState::Connected);
    assert!(fixture_server_session.ready_at.is_some());
    assert_eq!(
        fixture_server_session.response_headers,
        Some(response_headers.clone())
    );
    assert_eq!(fixture_server_session.status_code, Some(200));
    assert!(fixture_server_session.wt_protocol.is_none());

    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::SendHeaders { .. },
            H3Effect::ReceiveCapsule {
                stream_id: StreamId(100)
            },
        ]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Ready {
                    response_headers: emitted_response_headers,
                    status_code: 200,
                    ..
                },
                ..
            }),
            Effect::User(UserEffect::CompleteCommand { .. }),
        ] if *emitted_response_headers == response_headers
    ));
}

#[rstest]
fn test_accept_session_signals_data_blocked(mut fixture_server_session: Session) {
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    fixture_server_session.handle_stream_created(
        StreamId(1),
        CommandId(500),
        false,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_session.data_sent = 4 * 1024 * 1024;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.write_stream(
        StreamId(1),
        CommandId(501),
        Bytes::from_static(b"blocked"),
        false,
        &mut h3_effects,
    );

    assert!(
        fixture_server_session
            .blocked_stream_ids
            .contains(&StreamId(1))
    );
    assert!(effects.is_empty());

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.accept(
        CommandId(502),
        vec![],
        None,
        None,
        instant(1.0),
        &mut h3_effects,
    );

    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::SendHeaders { .. },
            H3Effect::ReceiveCapsule { stream_id: StreamId(100) },
            H3Effect::SendCapsule {
                capsule: H3Capsule::DataBlocked { max_data },
                ..
            },
        ] if *max_data == 4 * 1024 * 1024
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Ready { .. },
                ..
            }),
            Effect::User(UserEffect::CompleteCommand { .. }),
        ]
    ));
}

#[rstest]
#[case::bidirectional(false)]
#[case::unidirectional(true)]
fn test_accept_session_signals_streams_blocked(
    mut fixture_server_session: Session,
    #[case] is_unidirectional: bool,
) {
    for command_id in 500..510 {
        fixture_server_session.create_stream(
            CommandId(command_id),
            command_id,
            is_unidirectional,
            &mut Vec::new(),
        );
    }

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.create_stream(
        CommandId(510),
        510,
        is_unidirectional,
        &mut h3_effects,
    );

    assert!(effects.is_empty());

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.accept(
        CommandId(511),
        vec![],
        None,
        None,
        instant(1.0),
        &mut h3_effects,
    );

    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::SendHeaders { .. },
            H3Effect::ReceiveCapsule { stream_id: StreamId(100) },
            H3Effect::SendCapsule {
                capsule: H3Capsule::StreamsBlocked {
                    is_unidirectional: emitted_is_unidirectional,
                    max_streams: 10,
                },
                ..
            },
        ] if *emitted_is_unidirectional == is_unidirectional
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Ready { .. },
                ..
            }),
            Effect::User(UserEffect::CompleteCommand { .. }),
        ]
    ));
}

#[rstest]
fn test_accept_session_skips_data_blocked_after_stream_reset(mut fixture_server_session: Session) {
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    fixture_server_session.handle_stream_created(
        StreamId(1),
        CommandId(500),
        false,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_session.data_sent = 4 * 1024 * 1024;
    fixture_server_session.write_stream(
        StreamId(1),
        CommandId(501),
        Bytes::from_static(b"blocked"),
        false,
        &mut Vec::new(),
    );
    fixture_server_session.reset_stream(
        StreamId(1),
        CommandId(502),
        ApplicationErrorCode(0),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.accept(
        CommandId(503),
        vec![],
        None,
        None,
        instant(1.0),
        &mut h3_effects,
    );

    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::SendHeaders { .. },
            H3Effect::ReceiveCapsule {
                stream_id: StreamId(100)
            },
        ]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Ready { .. },
                ..
            }),
            Effect::User(UserEffect::CompleteCommand { .. }),
        ]
    ));
}

#[rstest]
#[case::closed(SessionState::Closed)]
#[case::closing(SessionState::Closing)]
fn test_accept_session_terminated_failure(
    mut fixture_client_session: Session,
    fixture_session_error: Arc<SessionError>,
    #[case] state: SessionState,
) {
    fixture_client_session.error = Some(fixture_session_error);
    fixture_client_session.state = state;

    let mut h3_effects = Vec::new();
    let effects = fixture_client_session.accept(
        CommandId(500),
        vec![],
        None,
        None,
        instant(1.0),
        &mut h3_effects,
    );

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            command_id: CommandId(500),
            error: CommandError::SessionTerminated { error: Some(error) },
            reason,
        })] if error.error_code == Some(ApplicationErrorCode(42))
            && reason == "wt_session validate failed"
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_accept_session_with_invalid_wt_protocol_failure(mut fixture_server_session: Session) {
    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.accept(
        CommandId(500),
        vec![],
        Some("bad\nproto".to_owned()),
        None,
        instant(1.0),
        &mut h3_effects,
    );

    assert_eq!(fixture_server_session.state, SessionState::Connecting);
    assert!(fixture_server_session.ready_at.is_none());

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            error: CommandError::Invalid,
            ..
        })]
    ));
    assert!(h3_effects.is_empty());

    if let [Effect::User(UserEffect::FailCommand { reason, .. })] = effects.as_slice() {
        assert_eq!(reason, "wt_protocol encode invalid");
    }
}

#[rstest]
fn test_accept_session_with_unoffered_wt_protocol_failure(mut fixture_server_session: Session) {
    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.accept(
        CommandId(500),
        vec![],
        Some("h2".to_owned()),
        None,
        instant(1.0),
        &mut h3_effects,
    );

    assert_eq!(fixture_server_session.state, SessionState::Connecting);

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            error: CommandError::Invalid,
            ..
        })]
    ));
    assert!(h3_effects.is_empty());

    if let [Effect::User(UserEffect::FailCommand { reason, .. })] = effects.as_slice() {
        assert_eq!(reason, "wt_protocol validate invalid");
    }
}

#[rstest]
fn test_accept_session_with_wt_protocol_success(mut fixture_server_session: Session) {
    let mut h3_effects = Vec::new();
    fixture_server_session.accept(
        CommandId(500),
        vec![],
        Some("h3".to_owned()),
        None,
        instant(1.0),
        &mut h3_effects,
    );

    assert_eq!(fixture_server_session.state, SessionState::Connected);
    assert_eq!(fixture_server_session.wt_protocol, Some("h3".to_owned()));

    let has_protocol_header = h3_effects.iter().any(|effect| {
        if let H3Effect::SendHeaders { headers, .. } = effect {
            headers.iter().any(|(key, value)| {
                key.as_ref() == WT_PROTOCOL && String::from_utf8_lossy(value).contains("\"h3\"")
            })
        } else {
            false
        }
    });

    assert!(has_protocol_header);
}

#[rstest]
fn test_accept_session_without_wt_available_protocols_failure(mut fixture_server_session: Session) {
    fixture_server_session.wt_available_protocols = None;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.accept(
        CommandId(500),
        vec![],
        Some("h3".to_owned()),
        None,
        instant(1.0),
        &mut h3_effects,
    );

    assert_eq!(fixture_server_session.state, SessionState::Connecting);

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            error: CommandError::Invalid,
            ..
        })]
    ));
    assert!(h3_effects.is_empty());

    if let [Effect::User(UserEffect::FailCommand { reason, .. })] = effects.as_slice() {
        assert_eq!(reason, "wt_protocol validate invalid");
    }
}

#[rstest]
#[case::connected(SessionState::Connected)]
#[case::draining(SessionState::Draining)]
fn test_accept_session_wrong_state_failure(
    mut fixture_server_session: Session,
    #[case] state: SessionState,
) {
    fixture_server_session.state = state;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.accept(
        CommandId(500),
        vec![],
        None,
        None,
        instant(1.0),
        &mut h3_effects,
    );

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            error: CommandError::Invalid,
            ..
        })]
    ));
    assert!(h3_effects.is_empty());

    if let [Effect::User(UserEffect::FailCommand { reason, .. })] = effects.as_slice() {
        assert_eq!(reason, "wt_session validate failed");
    }
}

#[rstest]
#[case::bidirectional(false)]
#[case::unidirectional(true)]
fn test_cancel_create_stream_command_fails_blocked_command(
    mut fixture_client_session: Session,
    #[case] is_unidirectional: bool,
) {
    fixture_client_session.state = SessionState::Connected;
    fixture_client_session.local_streams_bidi_opened = 10;
    fixture_client_session.local_streams_uni_opened = 10;
    fixture_client_session.create_stream(CommandId(500), 500, is_unidirectional, &mut Vec::new());
    fixture_client_session.create_stream(CommandId(501), 501, is_unidirectional, &mut Vec::new());

    let effects = fixture_client_session.cancel_create_stream_command(CommandId(500));

    let blocked_create_stream_command_ids = if is_unidirectional {
        &fixture_client_session.blocked_create_stream_command_ids_uni
    } else {
        &fixture_client_session.blocked_create_stream_command_ids_bidi
    };
    assert_eq!(blocked_create_stream_command_ids.len(), 1);
    assert_eq!(
        blocked_create_stream_command_ids.values().next(),
        Some(&CommandId(501))
    );
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            command_id: CommandId(500),
            error: CommandError::Cancelled,
            reason,
        })] if reason == "wt_stream create failed"
    ));
}

#[rstest]
fn test_cancel_create_stream_command_not_found(mut fixture_client_session: Session) {
    let effects = fixture_client_session.cancel_create_stream_command(CommandId(500));

    assert!(effects.is_empty());
}

#[rstest]
fn test_close_after_stop_sending(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session.receive_stop_sending(
        StreamId(100),
        ERR_H3_REQUEST_CANCELLED,
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.close(
        CommandId(500),
        ApplicationErrorCode(404),
        Some("not found".into()),
        &mut h3_effects,
    );

    assert_eq!(fixture_server_session.state, SessionState::Closed);
    assert!(matches!(
        fixture_server_session.error.as_deref(),
        Some(SessionError {
            error_code: None,
            reason: None,
            ..
        })
    ));
    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::ResetRequestStream {
                error_code: ERR_WT_SESSION_GONE,
                stream_id: StreamId(100),
            },
            H3Effect::StopRequestStream {
                error_code: ERR_WT_SESSION_GONE,
                stream_id: StreamId(100),
            },
        ]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Closed { error, .. },
                ..
            }),
            Effect::User(UserEffect::CompleteCommand {
                command_id: CommandId(500),
                result: CommandResult::None,
            }),
        ] if error.error_code.is_none() && error.reason.is_none()
    ));
}

#[rstest]
fn test_close_already_closed_session(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Closed;
    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.close(
        CommandId(500),
        ApplicationErrorCode(0),
        None,
        &mut h3_effects,
    );
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::CompleteCommand { .. })]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_close_clears_pending_queues(mut fixture_server_session: Session) {
    fixture_server_session.receive_datagram(
        Bytes::from_static(b"datagram"),
        instant(1.0),
        instant(1.0),
    );
    fixture_server_session.receive_stream(StreamId(4), instant(1.0), &mut Vec::new());

    fixture_server_session.close(
        CommandId(500),
        ApplicationErrorCode(0),
        None,
        &mut Vec::new(),
    );

    assert!(fixture_server_session.pending_datagrams.is_empty());
    assert!(fixture_server_session.pending_streams.is_empty());
}

#[rstest]
fn test_close_closing_session(
    mut fixture_server_session: Session,
    fixture_session_error: Arc<SessionError>,
) {
    fixture_server_session.state = SessionState::Closing;
    fixture_server_session.error = Some(fixture_session_error);
    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.close(
        CommandId(500),
        ApplicationErrorCode(0),
        None,
        &mut h3_effects,
    );
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::CompleteCommand { .. })]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_close_connecting_client_session_success(mut fixture_client_session: Session) {
    let mut h3_effects = Vec::new();
    let effects = fixture_client_session.close(
        CommandId(500),
        ApplicationErrorCode(0),
        None,
        &mut h3_effects,
    );

    assert_eq!(fixture_client_session.state, SessionState::Closing);
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::CloseRequestStream {
            stream_id: StreamId(100)
        },]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Closed { .. },
                ..
            }),
            Effect::User(UserEffect::CompleteCommand { .. }),
        ]
    ));
}

#[rstest]
fn test_close_connecting_server_session_cancels_request(mut fixture_server_session: Session) {
    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.close(
        CommandId(500),
        ApplicationErrorCode(404),
        Some("not found".into()),
        &mut h3_effects,
    );

    assert_eq!(fixture_server_session.state, SessionState::Closed);
    assert!(matches!(
        fixture_server_session.error.as_deref(),
        Some(SessionError {
            error_code: None,
            reason: None,
            ..
        })
    ));
    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::ResetRequestStream {
                error_code: ERR_H3_REQUEST_CANCELLED,
                stream_id: StreamId(100),
            },
            H3Effect::StopRequestStream {
                error_code: ERR_H3_REQUEST_CANCELLED,
                stream_id: StreamId(100),
            },
        ]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Closed { error, .. },
                ..
            }),
            Effect::User(UserEffect::CompleteCommand {
                command_id: CommandId(500),
                result: CommandResult::None,
            }),
        ] if error.error_code.is_none() && error.reason.is_none()
    ));
}

#[rstest]
fn test_close_fails_pending_read_datagram_commands(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session.read_datagram(CommandId(600), instant(1.0));

    let effects = fixture_server_session.close(
        CommandId(500),
        ApplicationErrorCode(0),
        None,
        &mut Vec::new(),
    );

    assert!(effects.iter().any(|effect| {
        matches!(
            effect,
            Effect::User(UserEffect::FailCommand {
                command_id: CommandId(600),
                error: CommandError::SessionTerminated { error: Some(error) },
                reason,
            }) if error.error_code == Some(ApplicationErrorCode(0)) && reason == "wt_session close"
        )
    }));
    assert!(
        fixture_server_session
            .pending_read_datagram_command_ids
            .is_empty()
    );
}

#[rstest]
fn test_close_session_aborts_pending_commands(mut fixture_client_session: Session) {
    fixture_client_session.state = SessionState::Connected;
    fixture_client_session.local_streams_bidi_opened = 10;
    fixture_client_session.local_streams_uni_opened = 10;

    fixture_client_session.create_stream(CommandId(501), 501, false, &mut Vec::new());
    fixture_client_session.create_stream(CommandId(502), 502, true, &mut Vec::new());

    let effects = fixture_client_session.close(
        CommandId(500),
        ApplicationErrorCode(0),
        None,
        &mut Vec::new(),
    );

    assert!(effects.iter().any(|effect| {
        matches!(
            effect,
            Effect::User(UserEffect::FailCommand {
                command_id: CommandId(501),
                error: CommandError::SessionTerminated { .. },
                reason,
            }) if reason == "wt_session close"
        )
    }));
    assert!(effects.iter().any(|effect| {
        matches!(
            effect,
            Effect::User(UserEffect::FailCommand {
                command_id: CommandId(502),
                error: CommandError::SessionTerminated { .. },
                reason,
            }) if reason == "wt_session close"
        )
    }));
}

#[rstest]
fn test_close_session_aborts_streams(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(1), 1);
    fixture_server_session.handle_stream_created(
        StreamId(1),
        CommandId(1),
        false,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(2), 2);
    fixture_server_session.handle_stream_created(
        StreamId(5),
        CommandId(2),
        false,
        instant(1.0),
        &mut Vec::new(),
    );

    let effects = fixture_server_session.close(
        CommandId(500),
        ApplicationErrorCode(0),
        None,
        &mut Vec::new(),
    );

    let aborts = effects
        .iter()
        .filter(|effect| matches!(effect, Effect::Quic(QuicEffect::ResetStream { .. })))
        .count();
    assert_eq!(aborts, 2);
    assert!(fixture_server_session.streams.is_empty());
}

#[rstest]
fn test_close_session_aborts_streams_by_direction(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(1), 1);
    fixture_server_session.handle_stream_created(
        StreamId(1),
        CommandId(1),
        false,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_session.receive_stream(StreamId(2), instant(1.0), &mut Vec::new());

    let effects = fixture_server_session.close(
        CommandId(500),
        ApplicationErrorCode(0),
        None,
        &mut Vec::new(),
    );

    let resets = effects
        .iter()
        .filter(|effect| matches!(effect, Effect::Quic(QuicEffect::ResetStream { .. })))
        .count();
    let stops = effects
        .iter()
        .filter(|effect| matches!(effect, Effect::Quic(QuicEffect::StopStream { .. })))
        .count();

    assert_eq!(resets, 1);
    assert_eq!(stops, 2);
    assert!(fixture_server_session.streams.is_empty());
}

#[rstest]
fn test_close_session_success(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    let error_code = 0;

    let mut h3_effects = Vec::new();
    fixture_server_session.close(
        CommandId(500),
        ApplicationErrorCode(error_code),
        None,
        &mut h3_effects,
    );

    assert_eq!(fixture_server_session.state, SessionState::Closing);
    assert!(matches!(
        fixture_server_session.error.as_deref(),
        Some(SessionError {
            error_code: Some(ApplicationErrorCode(0)),
            reason: Some(reason),
            ..
        }) if reason.is_empty()
    ));

    let has_clean_close = h3_effects
        .iter()
        .any(|effect| matches!(effect, H3Effect::CloseRequestStream { .. }));
    assert!(has_clean_close);
}

#[rstest]
fn test_close_session_with_error_code_capsule(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.close(
        CommandId(500),
        ApplicationErrorCode(404),
        None,
        &mut h3_effects,
    );

    assert!(matches!(
        fixture_server_session.error.as_deref(),
        Some(SessionError {
            error_code: Some(ApplicationErrorCode(404)),
            ..
        })
    ));
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::SendCapsule {
            capsule: H3Capsule::CloseSession {
                error_code: ApplicationErrorCode(404),
                reason: capsule_reason,
            },
            ..
        }] if capsule_reason.is_empty()
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Closed { error, .. },
                ..
            }),
            Effect::User(UserEffect::CompleteCommand { .. })
        ] if error.reason.as_deref() == Some("")
            && error.error_code == Some(ApplicationErrorCode(404))
    ));
}

#[rstest]
fn test_close_session_with_long_reason_truncation(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;

    let long_reason = "あ".repeat(1000);
    let mut h3_effects = Vec::new();
    fixture_server_session.close(
        CommandId(500),
        ApplicationErrorCode(404),
        Some(long_reason.into()),
        &mut h3_effects,
    );

    let limit = usize::try_from(WT_CLOSE_REASON_SIZE_LIMIT).unwrap_or(1024);

    let has_valid_capsule = h3_effects.iter().any(|effect| {
        if let H3Effect::SendCapsule {
            capsule: H3Capsule::CloseSession { reason, .. },
            end_stream,
            ..
        } = effect
        {
            let is_end = *end_stream;
            let is_length_valid = reason.len() <= limit;

            is_end && is_length_valid
        } else {
            false
        }
    });

    assert!(has_valid_capsule);
    assert!(matches!(
        fixture_server_session.error.as_deref(),
        Some(SessionError {
            reason: Some(reason),
            ..
        }) if *reason == "あ".repeat(341)
    ));
}

#[rstest]
fn test_close_session_with_reason_capsule(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;

    let mut h3_effects = Vec::new();
    fixture_server_session.close(
        CommandId(500),
        ApplicationErrorCode(0),
        Some("not found".into()),
        &mut h3_effects,
    );

    assert_eq!(fixture_server_session.state, SessionState::Closing);

    let has_close_capsule = h3_effects.iter().any(|effect| {
        matches!(
            effect,
            H3Effect::SendCapsule {
                capsule: H3Capsule::CloseSession {
                    error_code: ApplicationErrorCode(0),
                    reason,
                },
                ..
            } if reason == "not found"
        )
    });
    assert!(has_close_capsule);
}

#[rstest]
fn test_create_stream_debounce_streams_blocked_bidi_capsule(mut fixture_client_session: Session) {
    fixture_client_session.state = SessionState::Connected;
    fixture_client_session.local_streams_bidi_opened = 10;

    let mut h3_effects1 = Vec::new();
    fixture_client_session.create_stream(CommandId(500), 500, false, &mut h3_effects1);
    assert!(h3_effects1.iter().any(|effect| matches!(
        effect,
        H3Effect::SendCapsule {
            capsule: H3Capsule::StreamsBlocked {
                is_unidirectional: false,
                ..
            },
            ..
        }
    )));

    let mut h3_effects2 = Vec::new();
    fixture_client_session.create_stream(CommandId(501), 501, false, &mut h3_effects2);
    assert!(!h3_effects2.iter().any(|effect| matches!(
        effect,
        H3Effect::SendCapsule {
            capsule: H3Capsule::StreamsBlocked {
                is_unidirectional: false,
                ..
            },
            ..
        }
    )));
}

#[rstest]
fn test_create_stream_debounce_streams_blocked_uni_capsule(mut fixture_client_session: Session) {
    fixture_client_session.state = SessionState::Connected;
    fixture_client_session.local_streams_uni_opened = 10;

    let mut h3_effects1 = Vec::new();
    fixture_client_session.create_stream(CommandId(500), 500, true, &mut h3_effects1);
    assert!(h3_effects1.iter().any(|effect| matches!(
        effect,
        H3Effect::SendCapsule {
            capsule: H3Capsule::StreamsBlocked {
                is_unidirectional: true,
                ..
            },
            ..
        }
    )));

    let mut h3_effects2 = Vec::new();
    fixture_client_session.create_stream(CommandId(501), 501, true, &mut h3_effects2);
    assert!(!h3_effects2.iter().any(|effect| matches!(
        effect,
        H3Effect::SendCapsule {
            capsule: H3Capsule::StreamsBlocked {
                is_unidirectional: true,
                ..
            },
            ..
        }
    )));
}

#[rstest]
fn test_create_stream_flow_control_disabled_bypasses_limit(mut fixture_client_session: Session) {
    fixture_client_session.flow_control_negotiated = false;
    fixture_client_session.state = SessionState::Connected;
    fixture_client_session.local_streams_bidi_opened = 10;

    let mut h3_effects = Vec::new();
    let effects = fixture_client_session.create_stream(CommandId(500), 500, false, &mut h3_effects);

    assert_eq!(fixture_client_session.local_streams_bidi_opened, 11);
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::CreateWebTransportStream {
            session_id: SessionId(100),
            ..
        },]
    ));
    assert!(effects.is_empty());
}

#[rstest]
fn test_create_stream_limit_reached_client_blocking(mut fixture_client_session: Session) {
    fixture_client_session.state = SessionState::Connected;
    fixture_client_session.local_streams_bidi_opened = 10;

    let mut h3_effects = Vec::new();
    let effects = fixture_client_session.create_stream(CommandId(500), 500, false, &mut h3_effects);

    assert_eq!(
        fixture_client_session
            .blocked_create_stream_command_ids_bidi
            .len(),
        1
    );
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::SendCapsule {
            capsule: H3Capsule::StreamsBlocked {
                is_unidirectional: false,
                ..
            },
            ..
        },]
    ));
    assert!(effects.is_empty());
}

#[rstest]
fn test_create_stream_limit_reached_server_blocking(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session.local_streams_bidi_opened = 10;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.create_stream(CommandId(500), 500, false, &mut h3_effects);

    assert_eq!(
        fixture_server_session
            .blocked_create_stream_command_ids_bidi
            .len(),
        1
    );
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::SendCapsule {
            capsule: H3Capsule::StreamsBlocked {
                is_unidirectional: false,
                ..
            },
            ..
        },]
    ));
    assert!(effects.is_empty());
}

#[rstest]
fn test_create_stream_success(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.create_stream(CommandId(500), 500, false, &mut h3_effects);

    assert_eq!(fixture_server_session.local_streams_bidi_opened, 1);

    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::CreateWebTransportStream {
            session_id: SessionId(100),
            ..
        },]
    ));
    assert!(effects.is_empty());
}

#[rstest]
#[case::bidirectional(false)]
#[case::unidirectional(true)]
fn test_create_stream_when_closing_queues_command(
    mut fixture_client_session: Session,
    #[case] is_unidirectional: bool,
) {
    fixture_client_session.state = SessionState::Closing;

    let mut h3_effects = Vec::new();
    let effects = fixture_client_session.create_stream(
        CommandId(500),
        500,
        is_unidirectional,
        &mut h3_effects,
    );

    let blocked_create_stream_command_ids = if is_unidirectional {
        &fixture_client_session.blocked_create_stream_command_ids_uni
    } else {
        &fixture_client_session.blocked_create_stream_command_ids_bidi
    };
    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
    assert_eq!(
        blocked_create_stream_command_ids.values().next(),
        Some(&CommandId(500))
    );
}

#[rstest]
#[case::closed(SessionState::Closed)]
#[case::closing(SessionState::Closing)]
fn test_create_stream_wrong_state(
    mut fixture_server_session: Session,
    fixture_session_error: Arc<SessionError>,
    #[case] state: SessionState,
) {
    fixture_server_session.error = Some(fixture_session_error);
    fixture_server_session.state = state;
    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.create_stream(CommandId(500), 500, false, &mut h3_effects);
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            error: CommandError::SessionTerminated { error: Some(error) },
            ..
        })] if error.error_code == Some(ApplicationErrorCode(42))
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_create_unidirectional_stream_limit_reached_client_blocking(
    mut fixture_client_session: Session,
) {
    fixture_client_session.state = SessionState::Connected;
    fixture_client_session.local_streams_uni_opened = 10;

    let mut h3_effects = Vec::new();
    let effects = fixture_client_session.create_stream(CommandId(500), 500, true, &mut h3_effects);

    assert_eq!(
        fixture_client_session
            .blocked_create_stream_command_ids_uni
            .len(),
        1
    );
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::SendCapsule {
            capsule: H3Capsule::StreamsBlocked {
                is_unidirectional: true,
                ..
            },
            ..
        },]
    ));
    assert!(effects.is_empty());
}

#[rstest]
fn test_create_unidirectional_stream_success(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.create_stream(CommandId(500), 500, true, &mut h3_effects);

    assert_eq!(fixture_server_session.local_streams_uni_opened, 1);
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::CreateWebTransportStream {
            is_unidirectional: true,
            ..
        },]
    ));
    assert!(effects.is_empty());
}

#[rstest]
#[case::closing(SessionState::Closing)]
#[case::connected(SessionState::Connected)]
#[case::connecting(SessionState::Connecting)]
#[case::draining(SessionState::Draining)]
fn test_diagnostics_snapshot(mut fixture_server_session: Session, #[case] state: SessionState) {
    fixture_server_session.state = state;

    let effects = fixture_server_session.get_diagnostics(CommandId(500));

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::CompleteCommand {
            result: CommandResult::SessionDiagnostics(_),
            ..
        })]
    ));

    if let [
        Effect::User(UserEffect::CompleteCommand {
            result: CommandResult::SessionDiagnostics(diagnostics),
            ..
        }),
    ] = effects.as_slice()
    {
        assert_eq!(diagnostics.session_id, SessionId(100));
        assert_eq!(diagnostics.state, state);
        assert_eq!(diagnostics.data_received, 0);
        assert_eq!(
            diagnostics.wt_available_protocols,
            Some(vec!["h3".to_owned()])
        );
        assert_eq!(diagnostics.wt_protocol, None);
        assert!(!diagnostics.is_client);
        assert!(diagnostics.flow_control_negotiated);
    }
}

#[rstest]
fn test_drain_session_already_draining(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Draining;
    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.drain(Some(CommandId(500)), &mut h3_effects);

    assert_eq!(fixture_server_session.state, SessionState::Draining);
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::CompleteCommand {
            command_id: CommandId(500),
            result: CommandResult::None,
        })]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_drain_session_success(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.drain(Some(CommandId(500)), &mut h3_effects);

    assert_eq!(fixture_server_session.state, SessionState::Draining);
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::SendCapsule {
            capsule: H3Capsule::DrainSession,
            ..
        },]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Draining,
                ..
            }),
            Effect::User(UserEffect::CompleteCommand {
                command_id: CommandId(500),
                result: CommandResult::None,
            }),
        ]
    ));
}

#[rstest]
#[case::closed(SessionState::Closed)]
#[case::closing(SessionState::Closing)]
fn test_drain_session_terminated(
    mut fixture_server_session: Session,
    fixture_session_error: Arc<SessionError>,
    #[case] state: SessionState,
) {
    fixture_server_session.error = Some(fixture_session_error);
    fixture_server_session.state = state;
    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.drain(Some(CommandId(500)), &mut h3_effects);

    assert_eq!(fixture_server_session.state, state);
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            command_id: CommandId(500),
            error: CommandError::SessionTerminated { error: Some(error) },
            reason,
        })] if error.error_code == Some(ApplicationErrorCode(42))
            && reason == "wt_session validate failed"
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_drain_session_without_command(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.drain(None, &mut h3_effects);

    assert_eq!(fixture_server_session.state, SessionState::Draining);
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::SendCapsule {
            capsule: H3Capsule::DrainSession,
            ..
        },]
    ));
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::EmitSessionEvent {
            event: SessionEvent::Draining,
            ..
        }),]
    ));
}

#[rstest]
fn test_drain_session_wrong_state(mut fixture_server_session: Session) {
    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.drain(Some(CommandId(500)), &mut h3_effects);

    assert_eq!(fixture_server_session.state, SessionState::Connecting);
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            command_id: CommandId(500),
            error: CommandError::Invalid,
            reason,
        })] if reason == "wt_session validate failed"
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
#[case::closing(SessionState::Closing)]
#[case::connecting(SessionState::Connecting)]
fn test_drain_session_wrong_state_without_command(
    mut fixture_server_session: Session,
    #[case] state: SessionState,
) {
    fixture_server_session.state = state;
    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.drain(None, &mut h3_effects);

    assert_eq!(fixture_server_session.state, state);
    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_flush_blocked_create_stream_commands_follows_arrival_order(
    mut fixture_client_session: Session,
) {
    fixture_client_session.state = SessionState::Connected;
    fixture_client_session.local_streams_bidi_opened = fixture_client_session.peer_max_streams_bidi;
    fixture_client_session.create_stream(CommandId(501), 0, false, &mut Vec::new());
    fixture_client_session.create_stream(CommandId(500), 1, false, &mut Vec::new());
    fixture_client_session.peer_max_streams_bidi += 2;

    let mut h3_effects = Vec::new();
    fixture_client_session.flush_blocked_create_stream_commands(false, &mut h3_effects);

    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::CreateWebTransportStream {
                command_id: CommandId(501),
                ..
            },
            H3Effect::CreateWebTransportStream {
                command_id: CommandId(500),
                ..
            },
        ]
    ));
}

#[rstest]
fn test_flush_blocked_create_stream_commands_signals_streams_blocked(
    mut fixture_client_session: Session,
) {
    fixture_client_session.state = SessionState::Connected;
    fixture_client_session.local_streams_bidi_opened =
        fixture_client_session.peer_max_streams_bidi - 1;
    fixture_client_session
        .blocked_create_stream_command_ids_bidi
        .extend([(500, CommandId(500)), (501, CommandId(501))]);

    let mut h3_effects = Vec::new();
    fixture_client_session.flush_blocked_create_stream_commands(false, &mut h3_effects);

    assert_eq!(
        fixture_client_session
            .blocked_create_stream_command_ids_bidi
            .values()
            .next(),
        Some(&CommandId(501))
    );
    assert_eq!(
        fixture_client_session.last_streams_blocked_bidi_sent,
        Some(fixture_client_session.peer_max_streams_bidi)
    );
    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::CreateWebTransportStream {
                command_id: CommandId(500),
                is_unidirectional: false,
                ..
            },
            H3Effect::SendCapsule {
                capsule: H3Capsule::StreamsBlocked {
                    is_unidirectional: false,
                    max_streams: 10,
                },
                ..
            },
        ]
    ));
}

#[rstest]
fn test_flush_blocked_create_stream_commands_when_closing_keeps_commands(
    mut fixture_client_session: Session,
) {
    fixture_client_session.state = SessionState::Closing;
    fixture_client_session
        .blocked_create_stream_command_ids_bidi
        .insert(500, CommandId(500));

    fixture_client_session.flush_blocked_create_stream_commands(false, &mut Vec::new());

    assert_eq!(
        fixture_client_session
            .blocked_create_stream_command_ids_bidi
            .values()
            .next(),
        Some(&CommandId(500))
    );
}

#[rstest]
fn test_flush_blocked_create_stream_commands_without_flow_control(
    mut fixture_client_session: Session,
) {
    fixture_client_session.state = SessionState::Connected;
    fixture_client_session.flow_control_negotiated = false;
    fixture_client_session.local_streams_bidi_opened = fixture_client_session.peer_max_streams_bidi;
    fixture_client_session
        .blocked_create_stream_command_ids_bidi
        .insert(500, CommandId(500));

    let mut h3_effects = Vec::new();
    fixture_client_session.flush_blocked_create_stream_commands(false, &mut h3_effects);

    assert!(
        fixture_client_session
            .blocked_create_stream_command_ids_bidi
            .is_empty()
    );
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::CreateWebTransportStream {
            command_id: CommandId(500),
            is_unidirectional: false,
            ..
        },]
    ));
}

#[rstest]
fn test_flush_blocked_writes_credit_depleted_mid_loop_skips_reset_stream(
    mut fixture_server_session: Session,
) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    fixture_server_session.handle_stream_created(
        StreamId(1),
        CommandId(500),
        false,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(501), 501);
    fixture_server_session.handle_stream_created(
        StreamId(5),
        CommandId(501),
        false,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_session.data_sent = 4 * 1024 * 1024;
    fixture_server_session.write_stream(
        StreamId(1),
        CommandId(502),
        Bytes::from(vec![0u8; 10]),
        false,
        &mut Vec::new(),
    );
    fixture_server_session.write_stream(
        StreamId(5),
        CommandId(503),
        Bytes::from(vec![0u8; 10]),
        false,
        &mut Vec::new(),
    );
    fixture_server_session.reset_stream(
        StreamId(5),
        CommandId(504),
        ApplicationErrorCode(0),
        &mut Vec::new(),
    );

    fixture_server_session.peer_max_data = (4 * 1024 * 1024) + 10;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.flush_blocked_writes(&mut h3_effects);

    assert!(fixture_server_session.blocked_stream_ids.is_empty());
    assert_eq!(
        fixture_server_session.queued_blocked_stream_ids.front(),
        Some(&StreamId(5))
    );
    assert!(matches!(
        effects.as_slice(),
        [Effect::Quic(QuicEffect::SendStreamData {
            end_stream: false,
            stream_id: StreamId(1),
            ..
        })]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_flush_blocked_writes_credit_depleted_mid_loop_stops(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    fixture_server_session.handle_stream_created(
        StreamId(1),
        CommandId(500),
        false,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(501), 501);
    fixture_server_session.handle_stream_created(
        StreamId(5),
        CommandId(501),
        false,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_session.data_sent = 4 * 1024 * 1024;
    fixture_server_session.write_stream(
        StreamId(1),
        CommandId(500),
        Bytes::from(vec![0u8; 10]),
        false,
        &mut Vec::new(),
    );
    fixture_server_session.write_stream(
        StreamId(5),
        CommandId(501),
        Bytes::from(vec![0u8; 10]),
        false,
        &mut Vec::new(),
    );
    assert!(
        fixture_server_session
            .blocked_stream_ids
            .contains(&StreamId(1))
    );
    assert!(
        fixture_server_session
            .blocked_stream_ids
            .contains(&StreamId(5))
    );

    fixture_server_session.peer_max_data = (4 * 1024 * 1024) + 10;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.flush_blocked_writes(&mut h3_effects);

    assert!(
        !fixture_server_session
            .blocked_stream_ids
            .contains(&StreamId(1))
    );
    assert!(
        fixture_server_session
            .blocked_stream_ids
            .contains(&StreamId(5))
    );
    assert_eq!(
        fixture_server_session.queued_blocked_stream_ids.front(),
        Some(&StreamId(5))
    );
    assert!(matches!(
        effects.as_slice(),
        [Effect::Quic(QuicEffect::SendStreamData {
            end_stream: false,
            stream_id: StreamId(1),
            ..
        })]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_flush_blocked_writes_on_max_data_update(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    fixture_server_session.handle_stream_created(
        StreamId(1),
        CommandId(500),
        false,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_session.data_sent = 4 * 1024 * 1024;
    fixture_server_session.write_stream(
        StreamId(1),
        CommandId(500),
        Bytes::from_static(b"pending"),
        false,
        &mut Vec::new(),
    );
    assert!(
        fixture_server_session
            .blocked_stream_ids
            .contains(&StreamId(1))
    );

    let peer_max_data = (4 * 1024 * 1024) + 1000;

    let effects = fixture_server_session.receive_capsule(
        H3Capsule::MaxData {
            max_data: peer_max_data,
        },
        &mut Vec::new(),
    );

    assert!(
        effects
            .iter()
            .any(|effect| matches!(effect, Effect::Quic(QuicEffect::SendStreamData { .. })))
    );
    assert!(
        !fixture_server_session
            .blocked_stream_ids
            .contains(&StreamId(1))
    );
}

#[rstest]
fn test_flush_blocked_writes_partial_flush_awaits_completion(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    fixture_server_session.handle_stream_created(
        StreamId(1),
        CommandId(500),
        false,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_session.data_sent = 4 * 1024 * 1024;
    fixture_server_session.write_stream(
        StreamId(1),
        CommandId(500),
        Bytes::from(vec![0u8; 2000]),
        false,
        &mut Vec::new(),
    );
    assert!(
        fixture_server_session
            .blocked_stream_ids
            .contains(&StreamId(1))
    );

    fixture_server_session.peer_max_data = (4 * 1024 * 1024) + 500;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.flush_blocked_writes(&mut h3_effects);

    assert_eq!(fixture_server_session.data_sent, (4 * 1024 * 1024) + 500);
    assert!(
        !fixture_server_session
            .blocked_stream_ids
            .contains(&StreamId(1))
    );
    assert!(matches!(
        effects.as_slice(),
        [Effect::Quic(QuicEffect::SendStreamData {
            command_id: Some(CommandId(500)),
            data,
            end_stream: false,
            stream_id: StreamId(1),
        })] if data.len() == 500
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_flush_blocked_writes_skips_removed_stream(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session
        .queued_blocked_stream_ids
        .push_back(StreamId(4));
    fixture_server_session.peer_max_data = 4 * 1024 * 1024 + 1000;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.flush_blocked_writes(&mut h3_effects);

    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
    assert!(fixture_server_session.queued_blocked_stream_ids.is_empty());
}

#[rstest]
fn test_flush_blocked_writes_skips_reset_stream(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    fixture_server_session.handle_stream_created(
        StreamId(1),
        CommandId(500),
        false,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_session.data_sent = 4 * 1024 * 1024;
    fixture_server_session.write_stream(
        StreamId(1),
        CommandId(501),
        Bytes::from_static(b"pending"),
        false,
        &mut Vec::new(),
    );
    fixture_server_session.reset_stream(
        StreamId(1),
        CommandId(502),
        ApplicationErrorCode(0),
        &mut Vec::new(),
    );
    fixture_server_session.peer_max_data = (4 * 1024 * 1024) + 1000;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.flush_blocked_writes(&mut h3_effects);

    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
    assert!(fixture_server_session.has_stream(StreamId(1)));
    assert!(fixture_server_session.queued_blocked_stream_ids.is_empty());
}

#[rstest]
#[case::closed(SessionState::Closed)]
#[case::closing(SessionState::Closing)]
fn test_get_diagnostics_wrong_state(
    mut fixture_server_session: Session,
    fixture_session_error: Arc<SessionError>,
    #[case] state: SessionState,
) {
    fixture_server_session.error = Some(fixture_session_error);
    fixture_server_session.state = state;

    let effects = fixture_server_session.get_diagnostics(CommandId(500));

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            command_id: CommandId(500),
            error: CommandError::SessionTerminated { error: Some(error) },
            reason,
        })] if error.error_code == Some(ApplicationErrorCode(42))
            && reason == "wt_session validate failed"
    ));
}

#[rstest]
fn test_get_keying_material_invalid_length(mut fixture_client_session: Session) {
    fixture_client_session.state = SessionState::Connected;
    let long_label = "a".repeat(256);
    let effects =
        fixture_client_session.get_keying_material(CommandId(500), &long_label, b"context", 32);

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            error: CommandError::Invalid,
            ..
        })]
    ));

    if let [Effect::User(UserEffect::FailCommand { reason, .. })] = effects.as_slice() {
        assert_eq!(reason, "wt_exporter_context validate exceeded");
    }
}

#[rstest]
#[case::connected(SessionState::Connected)]
#[case::draining(SessionState::Draining)]
fn test_get_keying_material_success(
    mut fixture_client_session: Session,
    #[case] state: SessionState,
) {
    fixture_client_session.state = state;
    let context = b"test_context";
    let label = "test_label";
    let effects = fixture_client_session.get_keying_material(CommandId(500), label, context, 32);

    assert!(matches!(
        effects.as_slice(),
        [Effect::Tls(TlsEffect::GetKeyingMaterial {
            command_id: CommandId(500),
            length: 32,
            ..
        })]
    ));

    if let [
        Effect::Tls(TlsEffect::GetKeyingMaterial {
            context: exported_context,
            label: exported_label,
            ..
        }),
    ] = effects.as_slice()
    {
        assert_eq!(exported_label, "EXPORTER-WebTransport");

        let mut expected_context = BytesMut::new();
        expected_context.put_u64(100);
        expected_context.put_u8(u8::try_from(label.len()).unwrap_or_default());
        expected_context.put_slice(label.as_bytes());
        expected_context.put_u8(u8::try_from(context.len()).unwrap_or_default());
        expected_context.put_slice(context);

        assert_eq!(exported_context, &expected_context.freeze());
    }
}

#[rstest]
#[case::closed(SessionState::Closed)]
#[case::closing(SessionState::Closing)]
fn test_get_keying_material_terminated(
    mut fixture_client_session: Session,
    fixture_session_error: Arc<SessionError>,
    #[case] state: SessionState,
) {
    fixture_client_session.error = Some(fixture_session_error);
    fixture_client_session.state = state;
    let long_label = "a".repeat(256);
    let effects =
        fixture_client_session.get_keying_material(CommandId(500), &long_label, b"context", 32);

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            command_id: CommandId(500),
            error: CommandError::SessionTerminated { error: Some(error) },
            reason,
        })] if error.error_code == Some(ApplicationErrorCode(42))
            && reason == "wt_session validate failed"
    ));
}

#[rstest]
fn test_get_keying_material_wrong_state(mut fixture_client_session: Session) {
    fixture_client_session.state = SessionState::Connecting;
    let effects =
        fixture_client_session.get_keying_material(CommandId(500), "label", b"context", 32);

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            error: CommandError::Invalid,
            ..
        })]
    ));
}

#[rstest]
#[case::connected(SessionState::Connected)]
#[case::connecting(SessionState::Connecting)]
#[case::draining(SessionState::Draining)]
fn test_get_max_datagram_size_success(
    mut fixture_server_session: Session,
    #[case] state: SessionState,
) {
    fixture_server_session.state = state;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.get_max_datagram_size(CommandId(500), &mut h3_effects);

    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::GetMaxDatagramSize {
            command_id: CommandId(500),
            session_id: SessionId(100),
        },]
    ));
    assert!(effects.is_empty());
}

#[rstest]
#[case::closed(SessionState::Closed)]
#[case::closing(SessionState::Closing)]
fn test_get_max_datagram_size_wrong_state(
    mut fixture_server_session: Session,
    fixture_session_error: Arc<SessionError>,
    #[case] state: SessionState,
) {
    fixture_server_session.error = Some(fixture_session_error);
    fixture_server_session.state = state;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.get_max_datagram_size(CommandId(500), &mut h3_effects);

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            command_id: CommandId(500),
            error: CommandError::SessionTerminated { error: Some(error) },
            reason,
        })] if error.error_code == Some(ApplicationErrorCode(42))
            && reason == "wt_session validate failed"
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_get_stream_diagnostics_not_found(fixture_server_session: Session) {
    let effects = fixture_server_session.get_stream_diagnostics(StreamId(99), CommandId(500));
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::ReturnCommand {
            command_id: CommandId(500)
        })]
    ));
}

#[rstest]
fn test_get_stream_diagnostics_success(mut fixture_server_session: Session) {
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    fixture_server_session.handle_stream_created(
        StreamId(1),
        CommandId(500),
        false,
        instant(1.0),
        &mut Vec::new(),
    );
    let effects = fixture_server_session.get_stream_diagnostics(StreamId(1), CommandId(500));

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::CompleteCommand {
            result: CommandResult::StreamDiagnostics(_),
            ..
        })]
    ));
}

#[rstest]
#[case::connect_stream(100)]
#[case::data_stream(0)]
fn test_handle_closed_answers_held_commands(
    mut fixture_client_session: Session,
    #[case] stream_id: u64,
) {
    fixture_client_session.state = SessionState::Connected;
    fixture_client_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    fixture_client_session.handle_stream_created(
        StreamId(0),
        CommandId(500),
        false,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_client_session.read_stream(StreamId(0), CommandId(501), 1024, &mut Vec::new());
    fixture_client_session.write_stream(
        StreamId(0),
        CommandId(502),
        Bytes::from_static(b"data"),
        false,
        &mut Vec::new(),
    );
    fixture_client_session.read_datagram(CommandId(503), instant(1.0));

    let held_effects = fixture_client_session.receive_stop_sending(
        StreamId(stream_id),
        ERR_WT_SESSION_GONE,
        &mut Vec::new(),
    );
    let closed_effects = fixture_client_session.receive_capsule(
        H3Capsule::CloseSession {
            error_code: ApplicationErrorCode(404),
            reason: "reason".to_owned(),
        },
        &mut Vec::new(),
    );

    assert!(
        !held_effects
            .iter()
            .any(|effect| matches!(effect, Effect::User(UserEffect::FailCommand { .. })))
    );
    let command_ids: Vec<_> = closed_effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::User(UserEffect::FailCommand {
                command_id,
                error: CommandError::SessionTerminated { error: Some(error) },
                ..
            }) if error.error_code == Some(ApplicationErrorCode(404))
                && error.reason.as_deref() == Some("reason") =>
            {
                Some(*command_id)
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        command_ids,
        vec![CommandId(502), CommandId(501), CommandId(503)]
    );
    assert!(closed_effects.iter().any(|effect| matches!(
        effect,
        Effect::User(UserEffect::EmitStreamEvent {
            event: StreamEvent::Closed {
                receive_error: Some(CommandError::SessionTerminated { error: Some(_) }),
                send_error: Some(CommandError::SessionTerminated { error: Some(_) }),
            },
            stream_id: StreamId(0),
        })
    )));
}

#[rstest]
fn test_handle_closed_discards_pending_stream_events(mut fixture_client_session: Session) {
    fixture_client_session.receive_stream(StreamId(1), instant(1.0), &mut Vec::new());
    fixture_client_session.receive_stop_sending(StreamId(1), ERR_WT_SESSION_GONE, &mut Vec::new());
    fixture_client_session.receive_stop_sending(
        StreamId(100),
        ERR_WT_SESSION_GONE,
        &mut Vec::new(),
    );

    let effects = fixture_client_session.handle_request_stream_closed(None, &mut Vec::new());

    assert!(fixture_client_session.streams.is_empty());
    assert!(
        !effects
            .iter()
            .any(|effect| matches!(effect, Effect::User(UserEffect::EmitStreamEvent { .. })))
    );
}

#[rstest]
fn test_handle_closed_omits_response_after_ready(mut fixture_client_session: Session) {
    fixture_client_session.receive_acceptance(
        vec![],
        Some("h3".to_owned()),
        200,
        instant(1.0),
        &mut Vec::new(),
    );

    let effects = fixture_client_session.handle_request_stream_closed(None, &mut Vec::new());

    assert!(matches!(
        effects.last(),
        Some(Effect::User(UserEffect::EmitSessionEvent {
            event: SessionEvent::Closed { error, .. },
            ..
        })) if error.response_headers.is_none() && error.status_code.is_none()
    ));
}

#[rstest]
#[case::closing(SessionState::Closing)]
#[case::connected(SessionState::Connected)]
fn test_handle_connection_closed_aborts_session(
    mut fixture_client_session: Session,
    fixture_connection_error: Arc<ConnectionError>,
    #[case] state: SessionState,
) {
    fixture_client_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    fixture_client_session.handle_stream_created(
        StreamId(0),
        CommandId(500),
        false,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_client_session.read_datagram(CommandId(501), instant(1.0));
    fixture_client_session.state = state;

    let mut h3_effects = Vec::new();
    let effects = fixture_client_session.handle_connection_closed(
        fixture_connection_error,
        "wt_connection abort",
        &mut h3_effects,
    );

    assert!(fixture_client_session.error.is_some());
    assert_eq!(fixture_client_session.state, SessionState::Closed);
    assert!(fixture_client_session.streams.is_empty());
    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::ResetRequestStream {
                error_code: ERR_H3_REQUEST_CANCELLED,
                stream_id: StreamId(100),
            },
            H3Effect::StopRequestStream {
                error_code: ERR_H3_REQUEST_CANCELLED,
                stream_id: StreamId(100),
            },
        ]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::ResetStream {
                error_code: ERR_WT_SESSION_GONE,
                stream_id: StreamId(0),
            }),
            Effect::Quic(QuicEffect::StopStream {
                error_code: ERR_WT_SESSION_GONE,
                stream_id: StreamId(0),
            }),
            Effect::User(UserEffect::EmitStreamEvent {
                event: StreamEvent::Closed {
                    receive_error: Some(CommandError::ConnectionTerminated { error: Some(_) }),
                    send_error: Some(CommandError::ConnectionTerminated { error: Some(_) }),
                },
                stream_id: StreamId(0),
            }),
            Effect::User(UserEffect::FailCommand {
                command_id: CommandId(501),
                error: CommandError::ConnectionTerminated { error: Some(_) },
                reason: failure_reason,
            }),
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Closed { connection_error: Some(connection_error), error,  },
                session_id: SessionId(100),
            })
        ] if failure_reason == "wt_connection abort"

            && connection_error.termination == ConnectionTermination::IdleTimeout
            && error.error_code.is_none()
            && error.reason.is_none()
            && error.response_headers.is_none()
            && error.status_code.is_none()
    ));
}

#[rstest]
fn test_handle_connection_closed_idempotent(
    mut fixture_client_session: Session,
    fixture_connection_error: Arc<ConnectionError>,
) {
    fixture_client_session.state = SessionState::Closed;

    let effects = fixture_client_session.handle_connection_closed(
        fixture_connection_error,
        "wt_connection abort",
        &mut Vec::new(),
    );

    assert!(effects.is_empty());
}

#[rstest]
fn test_handle_connection_closed_when_closing(
    mut fixture_client_session: Session,
    fixture_connection_error: Arc<ConnectionError>,
    fixture_session_error: Arc<SessionError>,
) {
    fixture_client_session.state = SessionState::Closing;
    fixture_client_session.error = Some(fixture_session_error);

    let effects = fixture_client_session.handle_connection_closed(
        fixture_connection_error,
        "wt_connection abort",
        &mut Vec::new(),
    );

    assert_eq!(fixture_client_session.state, SessionState::Closed);
    assert!(matches!(
        fixture_client_session.error.as_deref(),
        Some(SessionError {
            error_code: Some(ApplicationErrorCode(42)),
            ..
        })
    ));
    assert!(effects.is_empty());
}

#[rstest]
fn test_handle_request_stream_closed_aborts_session(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session
        .handle_request_stream_closed(Some(ERR_H3_MESSAGE_ERROR), &mut h3_effects);

    assert_eq!(fixture_server_session.state, SessionState::Closed);
    assert!(matches!(
        fixture_server_session.error.as_deref(),
        Some(SessionError {
            error_code: None,
            reason: None,
            ..
        })
    ));
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::EmitSessionEvent {
            event: SessionEvent::Closed { error, .. },
            ..
        })] if error.error_code.is_none() && error.reason.is_none()
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_handle_request_stream_closed_after_stop_sending(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session.receive_stop_sending(
        StreamId(100),
        ERR_H3_REQUEST_CANCELLED,
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.handle_request_stream_closed(None, &mut h3_effects);

    assert!(fixture_server_session.error.is_some());
    assert_eq!(fixture_server_session.state, SessionState::Closed);
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::EmitSessionEvent {
            event: SessionEvent::Closed { error, .. },
            ..
        })] if error.reason.as_deref() == Some("")
            && error.error_code == Some(ApplicationErrorCode(0))
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_handle_request_stream_closed_clears_pending_queues(mut fixture_server_session: Session) {
    fixture_server_session.receive_datagram(
        Bytes::from_static(b"datagram"),
        instant(1.0),
        instant(1.0),
    );
    fixture_server_session.receive_stream(StreamId(4), instant(1.0), &mut Vec::new());

    fixture_server_session.handle_request_stream_closed(None, &mut Vec::new());

    assert!(fixture_server_session.pending_datagrams.is_empty());
    assert!(fixture_server_session.pending_streams.is_empty());
}

#[rstest]
fn test_handle_request_stream_closed_closes_session(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.handle_request_stream_closed(None, &mut h3_effects);

    assert_eq!(fixture_server_session.state, SessionState::Closed);
    assert!(matches!(
        fixture_server_session.error.as_deref(),
        Some(SessionError {
            error_code: Some(ApplicationErrorCode(0)),
            reason: Some(reason),
            ..
        }) if reason.is_empty()
    ));
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::CloseRequestStream {
            stream_id: StreamId(100)
        },]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Closed { error, .. },
                ..
            }),
        ] if error.reason.as_deref() == Some("")
            && error.error_code == Some(ApplicationErrorCode(0))
    ));
}

#[rstest]
fn test_handle_request_stream_closed_fails_pending_read_datagram_commands(
    mut fixture_server_session: Session,
) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session.read_datagram(CommandId(600), instant(1.0));

    let effects = fixture_server_session.handle_request_stream_closed(None, &mut Vec::new());

    assert!(effects.iter().any(|effect| {
        matches!(
            effect,
            Effect::User(UserEffect::FailCommand {
                command_id: CommandId(600),
                error: CommandError::SessionTerminated { error: Some(error) },
                reason,
            }) if error.error_code == Some(ApplicationErrorCode(0)) && reason == "wt_session close"
        )
    }));
    assert!(
        fixture_server_session
            .pending_read_datagram_command_ids
            .is_empty()
    );
}

#[rstest]
fn test_handle_request_stream_closed_idempotent(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Closed;
    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.handle_request_stream_closed(None, &mut h3_effects);

    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_handle_request_stream_closed_when_closing(
    mut fixture_server_session: Session,
    fixture_session_error: Arc<SessionError>,
) {
    fixture_server_session.state = SessionState::Closing;
    fixture_server_session.error = Some(fixture_session_error);

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.handle_request_stream_closed(None, &mut h3_effects);

    assert_eq!(fixture_server_session.state, SessionState::Closed);
    assert!(matches!(
        fixture_server_session.error.as_deref(),
        Some(SessionError {
            error_code: Some(ApplicationErrorCode(42)),
            ..
        })
    ));
    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
}

#[rstest]
#[case::exceeds_threshold(Some(4 * 1024 * 1024), 0)]
#[case::within_threshold(None, 2 * 1024 * 1024)]
fn test_handle_request_stream_created_replenishes_data_credit(
    mut fixture_client_session: Session,
    #[case] expected: Option<u64>,
    #[case] local_max_data: u64,
) {
    fixture_client_session.local_max_data = local_max_data;

    let mut h3_effects = Vec::new();
    fixture_client_session.handle_request_stream_created(&mut h3_effects);

    assert_eq!(
        fixture_client_session.local_max_data,
        expected.unwrap_or(local_max_data)
    );
    assert_eq!(
        matches!(
            h3_effects.as_slice(),
            [H3Effect::SendCapsule {
                capsule: H3Capsule::MaxData { .. },
                ..
            }]
        ),
        expected.is_some()
    );
}

#[rstest]
fn test_handle_request_stream_rejected_aborts_session(mut fixture_client_session: Session) {
    let mut h3_effects = Vec::new();
    let effects = fixture_client_session.handle_request_stream_rejected(&mut h3_effects);

    assert_eq!(fixture_client_session.state, SessionState::Closed);
    assert!(fixture_client_session.error.is_some());
    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::ResetRequestStream {
                error_code: ERR_H3_REQUEST_CANCELLED,
                stream_id: StreamId(100),
            },
            H3Effect::StopRequestStream {
                error_code: ERR_H3_REQUEST_CANCELLED,
                stream_id: StreamId(100),
            },
        ]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Closed { error, .. },
                ..
            }),
        ] if error.error_code.is_none()
    ));
}

#[rstest]
fn test_handle_stream_blocked_on_terminated_session_fails(mut fixture_client_session: Session) {
    fixture_client_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    fixture_client_session.state = SessionState::Closed;

    let mut h3_effects = Vec::new();
    let effects =
        fixture_client_session.handle_stream_blocked(CommandId(500), false, &mut h3_effects);

    assert!(
        fixture_client_session
            .blocked_create_stream_command_ids_bidi
            .is_empty()
    );
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            command_id: CommandId(500),
            error: CommandError::SessionTerminated { .. },
            ..
        })]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
#[case::bidirectional(false)]
#[case::unidirectional(true)]
fn test_handle_stream_blocked_requeues_command(
    mut fixture_client_session: Session,
    #[case] is_unidirectional: bool,
) {
    fixture_client_session.state = SessionState::Connected;
    fixture_client_session.local_streams_bidi_opened = 10;
    fixture_client_session.local_streams_uni_opened = 10;
    fixture_client_session.create_stream(CommandId(500), 500, is_unidirectional, &mut Vec::new());
    fixture_client_session.create_stream(CommandId(501), 501, is_unidirectional, &mut Vec::new());
    fixture_client_session.receive_capsule(
        H3Capsule::MaxStreams {
            is_unidirectional,
            max_streams: 11,
        },
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_client_session.handle_stream_blocked(
        CommandId(500),
        is_unidirectional,
        &mut h3_effects,
    );

    let (opened, blocked_create_stream_command_ids) = if is_unidirectional {
        (
            fixture_client_session.local_streams_uni_opened,
            &fixture_client_session.blocked_create_stream_command_ids_uni,
        )
    } else {
        (
            fixture_client_session.local_streams_bidi_opened,
            &fixture_client_session.blocked_create_stream_command_ids_bidi,
        )
    };
    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
    assert_eq!(opened, 10);
    assert_eq!(blocked_create_stream_command_ids.len(), 2);
    assert_eq!(
        blocked_create_stream_command_ids.values().next(),
        Some(&CommandId(500))
    );
}

#[rstest]
fn test_handle_stream_blocked_returns_command_to_arrival_position(
    mut fixture_client_session: Session,
) {
    fixture_client_session.state = SessionState::Connected;
    fixture_client_session.create_stream(CommandId(501), 0, false, &mut Vec::new());
    fixture_client_session.local_streams_bidi_opened = fixture_client_session.peer_max_streams_bidi;
    fixture_client_session.create_stream(CommandId(500), 1, false, &mut Vec::new());

    let mut h3_effects = Vec::new();
    let effects =
        fixture_client_session.handle_stream_blocked(CommandId(501), false, &mut h3_effects);

    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
    assert!(
        fixture_client_session
            .blocked_create_stream_command_ids_bidi
            .values()
            .eq(&[CommandId(501), CommandId(500)])
    );
}

#[rstest]
fn test_handle_stream_blocked_unknown_command_ignored(mut fixture_client_session: Session) {
    fixture_client_session.state = SessionState::Connected;
    fixture_client_session.local_streams_bidi_opened = 1;

    let mut h3_effects = Vec::new();
    let effects =
        fixture_client_session.handle_stream_blocked(CommandId(500), false, &mut h3_effects);

    assert_eq!(fixture_client_session.local_streams_bidi_opened, 1);
    assert!(
        fixture_client_session
            .blocked_create_stream_command_ids_bidi
            .is_empty()
    );
    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_handle_stream_created_completes_command_once(mut fixture_client_session: Session) {
    fixture_client_session.state = SessionState::Connected;
    fixture_client_session.create_stream(CommandId(500), 0, false, &mut Vec::new());
    fixture_client_session.handle_stream_created(
        StreamId(0),
        CommandId(500),
        false,
        instant(1.0),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_client_session.handle_stream_created(
        StreamId(4),
        CommandId(500),
        false,
        instant(1.0),
        &mut h3_effects,
    );

    assert!(!fixture_client_session.has_stream(StreamId(4)));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::ResetStream {
                error_code: ERR_WT_SESSION_GONE,
                stream_id: StreamId(4),
            }),
            Effect::Quic(QuicEffect::StopStream {
                error_code: ERR_WT_SESSION_GONE,
                stream_id: StreamId(4),
            }),
        ]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
#[case::bidirectional(false, 0)]
#[case::unidirectional(true, 2)]
fn test_handle_stream_created_on_closing_session_requeues_command(
    mut fixture_client_session: Session,
    #[case] is_unidirectional: bool,
    #[case] stream_id: u64,
) {
    fixture_client_session.state = SessionState::Connected;
    fixture_client_session.create_stream(CommandId(500), 500, is_unidirectional, &mut Vec::new());
    fixture_client_session.state = SessionState::Closing;

    fixture_client_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    let effects = fixture_client_session.handle_stream_created(
        StreamId(stream_id),
        CommandId(500),
        is_unidirectional,
        instant(1.0),
        &mut Vec::new(),
    );

    let blocked_create_stream_command_ids = if is_unidirectional {
        &fixture_client_session.blocked_create_stream_command_ids_uni
    } else {
        &fixture_client_session.blocked_create_stream_command_ids_bidi
    };
    assert!(!fixture_client_session.has_stream(StreamId(stream_id)));
    assert!(matches!(
        effects.first(),
        Some(Effect::Quic(QuicEffect::ResetStream {
            error_code: ERR_WT_SESSION_GONE,
            ..
        }))
    ));
    assert!(
        !effects
            .iter()
            .any(|effect| matches!(effect, Effect::User(UserEffect::FailCommand { .. })))
    );
    assert_eq!(
        blocked_create_stream_command_ids.values().next(),
        Some(&CommandId(500))
    );
}

#[rstest]
fn test_handle_stream_created_on_terminated_session_rejected(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Closed;

    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.handle_stream_created(
        StreamId(1),
        CommandId(500),
        false,
        instant(1.0),
        &mut h3_effects,
    );

    assert!(!fixture_server_session.streams.contains_key(&StreamId(1)));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::ResetStream {
                error_code: ERR_WT_SESSION_GONE,
                stream_id: StreamId(1),
            }),
            Effect::Quic(QuicEffect::StopStream {
                error_code: ERR_WT_SESSION_GONE,
                stream_id: StreamId(1),
            }),
            Effect::User(UserEffect::FailCommand {
                command_id: CommandId(500),
                error: CommandError::SessionTerminated { .. },
                ..
            })
        ]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_handle_stream_created_success(mut fixture_server_session: Session) {
    let stream_id = 1;
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.handle_stream_created(
        StreamId(stream_id),
        CommandId(500),
        false,
        instant(1.0),
        &mut h3_effects,
    );

    assert!(
        fixture_server_session
            .streams
            .contains_key(&StreamId(stream_id))
    );

    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitStreamEvent {
                event: StreamEvent::Opened {
                    is_peer_initiated: false,
                    ..
                },
                ..
            }),
            Effect::User(UserEffect::CompleteCommand { .. }),
            Effect::Quic(QuicEffect::ReceiveResetStream {
                stream_id: StreamId(1)
            })
        ]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_handle_stream_created_unidirectional_on_terminated_session_rejected(
    mut fixture_server_session: Session,
) {
    fixture_server_session.state = SessionState::Closed;

    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.handle_stream_created(
        StreamId(3),
        CommandId(500),
        true,
        instant(1.0),
        &mut h3_effects,
    );

    assert!(!fixture_server_session.streams.contains_key(&StreamId(3)));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::ResetStream {
                error_code: ERR_WT_SESSION_GONE,
                stream_id: StreamId(3),
            }),
            Effect::User(UserEffect::FailCommand {
                command_id: CommandId(500),
                error: CommandError::SessionTerminated { .. },
                ..
            })
        ]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_handle_stream_created_unidirectional_success(mut fixture_server_session: Session) {
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.handle_stream_created(
        StreamId(3),
        CommandId(500),
        true,
        instant(1.0),
        &mut h3_effects,
    );

    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitStreamEvent {
                event: StreamEvent::Opened {
                    direction: StreamDirection::SendOnly,
                    ..
                },
                ..
            }),
            Effect::User(UserEffect::CompleteCommand { .. })
        ]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
#[case::bidirectional(false)]
#[case::unidirectional(true)]
fn test_handle_stream_created_unknown_command_resets_stream(
    mut fixture_client_session: Session,
    #[case] is_unidirectional: bool,
) {
    fixture_client_session.state = SessionState::Connected;

    let mut h3_effects = Vec::new();
    let effects = fixture_client_session.handle_stream_created(
        StreamId(0),
        CommandId(500),
        is_unidirectional,
        instant(1.0),
        &mut h3_effects,
    );

    assert!(!fixture_client_session.has_stream(StreamId(0)));
    assert!(matches!(
        effects.first(),
        Some(Effect::Quic(QuicEffect::ResetStream {
            error_code: ERR_WT_SESSION_GONE,
            stream_id: StreamId(0),
        }))
    ));
    assert_eq!(
        matches!(
            effects.get(1),
            Some(Effect::Quic(QuicEffect::StopStream {
                error_code: ERR_WT_SESSION_GONE,
                stream_id: StreamId(0),
            }))
        ),
        !is_unidirectional
    );
    assert_eq!(effects.len(), if is_unidirectional { 1 } else { 2 });
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_handle_stream_data_acknowledged_buffers_pending_stream_events(
    mut fixture_server_session: Session,
) {
    fixture_server_session.receive_stream(StreamId(4), instant(1.0), &mut Vec::new());
    fixture_server_session.write_stream(
        StreamId(4),
        CommandId(500),
        Bytes::new(),
        true,
        &mut Vec::new(),
    );
    fixture_server_session.handle_stream_data_sent(StreamId(4), &mut Vec::new());

    let mut h3_effects = Vec::new();
    let effects =
        fixture_server_session.handle_stream_data_acknowledged(StreamId(4), &mut h3_effects);

    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
    assert!(matches!(
        fixture_server_session.pending_streams.front(),
        Some((StreamId(4), buffered_effects)) if matches!(
            buffered_effects.as_slice(),
            [
                Effect::User(UserEffect::EmitStreamEvent {
                    event: StreamEvent::Opened { .. },
                    ..
                }),
                Effect::User(UserEffect::EmitStreamEvent {
                    event: StreamEvent::AllDataCommitted,
                    ..
                })
            ]
        )
    ));
}

#[rstest]
fn test_handle_stream_data_acknowledged_closes_stream(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session.local_max_streams_bidi = 10;
    fixture_server_session.peer_streams_bidi_closed = 8;
    fixture_server_session.initial_max_streams_bidi = 10;
    fixture_server_session.receive_stream(StreamId(4), instant(1.0), &mut Vec::new());
    fixture_server_session.read_stream(StreamId(4), CommandId(500), 1024, &mut Vec::new());
    fixture_server_session.receive_stream_data(StreamId(4), Bytes::new(), true, &mut Vec::new());
    fixture_server_session.write_stream(
        StreamId(4),
        CommandId(501),
        Bytes::new(),
        true,
        &mut Vec::new(),
    );
    fixture_server_session.handle_stream_data_sent(StreamId(4), &mut Vec::new());

    let mut h3_effects = Vec::new();
    let effects =
        fixture_server_session.handle_stream_data_acknowledged(StreamId(4), &mut h3_effects);

    assert!(!fixture_server_session.has_stream(StreamId(4)));
    assert_eq!(fixture_server_session.peer_streams_bidi_closed, 9);
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::SendCapsule {
            capsule: H3Capsule::MaxStreams {
                is_unidirectional: false,
                ..
            },
            ..
        },]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitStreamEvent {
                event: StreamEvent::AllDataCommitted,
                stream_id: StreamId(4),
            }),
            Effect::User(UserEffect::EmitStreamEvent {
                event: StreamEvent::Closed {
                    receive_error: None,
                    send_error: None,
                },
                stream_id: StreamId(4),
            }),
        ]
    ));
}

#[rstest]
fn test_handle_stream_data_acknowledged_keeps_open_stream(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    fixture_server_session.handle_stream_created(
        StreamId(1),
        CommandId(500),
        false,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_session.write_stream(
        StreamId(1),
        CommandId(500),
        Bytes::new(),
        true,
        &mut Vec::new(),
    );
    fixture_server_session.handle_stream_data_sent(StreamId(1), &mut Vec::new());

    let mut h3_effects = Vec::new();
    let effects =
        fixture_server_session.handle_stream_data_acknowledged(StreamId(1), &mut h3_effects);

    assert!(fixture_server_session.has_stream(StreamId(1)));
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::EmitStreamEvent {
            event: StreamEvent::AllDataCommitted,
            stream_id: StreamId(1),
        })]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_handle_stream_data_acknowledged_not_found(mut fixture_server_session: Session) {
    let mut h3_effects = Vec::new();
    let effects =
        fixture_server_session.handle_stream_data_acknowledged(StreamId(99), &mut h3_effects);

    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_handle_stream_data_blocked_not_found(mut fixture_server_session: Session) {
    let mut h3_effects = Vec::new();
    let effects =
        fixture_server_session.handle_stream_data_blocked(StreamId(99), 4, &mut h3_effects);

    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_handle_stream_data_blocked_releases_credit_to_blocked_stream(
    mut fixture_server_session: Session,
) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    fixture_server_session.handle_stream_created(
        StreamId(1),
        CommandId(500),
        false,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(501), 501);
    fixture_server_session.handle_stream_created(
        StreamId(5),
        CommandId(501),
        false,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_session.data_sent = 4 * 1024 * 1024;
    fixture_server_session.write_stream(
        StreamId(1),
        CommandId(502),
        Bytes::from(vec![0u8; 1000]),
        false,
        &mut Vec::new(),
    );
    fixture_server_session.write_stream(
        StreamId(5),
        CommandId(503),
        Bytes::from(vec![0u8; 1000]),
        false,
        &mut Vec::new(),
    );
    fixture_server_session.peer_max_data = (4 * 1024 * 1024) + 800;
    fixture_server_session.flush_blocked_writes(&mut Vec::new());

    let mut h3_effects = Vec::new();
    let effects =
        fixture_server_session.handle_stream_data_blocked(StreamId(1), 600, &mut h3_effects);

    assert_eq!(fixture_server_session.data_sent, (4 * 1024 * 1024) + 800);
    assert!(fixture_server_session.blocked_stream_ids.is_empty());
    assert!(matches!(
        effects.as_slice(),
        [Effect::Quic(QuicEffect::SendStreamData { data, stream_id: StreamId(5), .. })]
            if data.len() == 600
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_handle_stream_data_sent_blocked_emits_data_blocked(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    fixture_server_session.handle_stream_created(
        StreamId(1),
        CommandId(500),
        false,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_session.data_sent = 4 * 1024 * 1024;
    fixture_server_session.write_stream(
        StreamId(1),
        CommandId(500),
        Bytes::from(vec![0u8; 2000]),
        false,
        &mut Vec::new(),
    );
    fixture_server_session.peer_max_data = (4 * 1024 * 1024) + 500;
    fixture_server_session.flush_blocked_writes(&mut Vec::new());
    assert!(
        !fixture_server_session
            .blocked_stream_ids
            .contains(&StreamId(1))
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.handle_stream_data_sent(StreamId(1), &mut h3_effects);

    assert!(
        fixture_server_session
            .blocked_stream_ids
            .contains(&StreamId(1))
    );
    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::SendCapsule {
            capsule: H3Capsule::DataBlocked { max_data },
            ..
        },
        ] if *max_data == (4 * 1024 * 1024) + 500
    ));
    assert!(effects.is_empty());
}

#[rstest]
fn test_handle_stream_data_sent_flow_control_disabled_flushes_buffer(
    mut fixture_server_session: Session,
) {
    fixture_server_session.flow_control_negotiated = false;
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    fixture_server_session.handle_stream_created(
        StreamId(1),
        CommandId(500),
        false,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_session.write_stream(
        StreamId(1),
        CommandId(500),
        Bytes::from_static(b"first"),
        false,
        &mut Vec::new(),
    );
    fixture_server_session.write_stream(
        StreamId(1),
        CommandId(501),
        Bytes::from_static(b"second"),
        false,
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.handle_stream_data_sent(StreamId(1), &mut h3_effects);

    assert_eq!(fixture_server_session.data_sent, 11);
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::CompleteCommand {
                command_id: CommandId(500),
                result: CommandResult::None,
            }),
            Effect::Quic(QuicEffect::SendStreamData {
                command_id: Some(CommandId(501)),
                data,
                end_stream: false,
                stream_id: StreamId(1),
            })
        ] if data.as_ref() == b"second"
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_handle_stream_data_sent_not_found(mut fixture_server_session: Session) {
    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.handle_stream_data_sent(StreamId(99), &mut h3_effects);

    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_handle_stream_data_sent_success(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    fixture_server_session.handle_stream_created(
        StreamId(1),
        CommandId(500),
        false,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_session.write_stream(
        StreamId(1),
        CommandId(500),
        Bytes::from_static(b"data"),
        false,
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.handle_stream_data_sent(StreamId(1), &mut h3_effects);

    assert_eq!(fixture_server_session.data_sent, 4);
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::CompleteCommand {
            command_id: CommandId(500),
            result: CommandResult::None,
        })]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_handle_stream_data_unblocked_resumes_write(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    fixture_server_session.handle_stream_created(
        StreamId(1),
        CommandId(500),
        false,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_session.write_stream(
        StreamId(1),
        CommandId(501),
        Bytes::from_static(b"payload"),
        true,
        &mut Vec::new(),
    );
    fixture_server_session.handle_stream_data_blocked(StreamId(1), 5, &mut Vec::new());

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.handle_stream_data_unblocked(StreamId(1), &mut h3_effects);

    assert_eq!(fixture_server_session.data_sent, 7);
    assert!(matches!(
        effects.as_slice(),
        [Effect::Quic(QuicEffect::SendStreamData {
            command_id: Some(CommandId(501)),
            data,
            end_stream: true,
            stream_id: StreamId(1),
        })] if data.as_ref() == b"yload"
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_handle_terminated_closes_session(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session.status_code = Some(200);
    fixture_server_session.receive_datagram(
        Bytes::from_static(b"datagram"),
        instant(1.0),
        instant(1.0),
    );
    fixture_server_session.receive_stream(StreamId(0), instant(1.0), &mut Vec::new());
    fixture_server_session.receive_stream(StreamId(2), instant(1.0), &mut Vec::new());

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.handle_terminated(&mut h3_effects);

    assert!(fixture_server_session.error.is_none());
    assert!(fixture_server_session.pending_datagrams.is_empty());
    assert_eq!(fixture_server_session.state, SessionState::Closing);
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::CloseRequestStream {
            stream_id: StreamId(100)
        },]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::ResetStream {
                error_code: ERR_WT_SESSION_GONE,
                stream_id: StreamId(0),
            }),
            Effect::Quic(QuicEffect::StopStream {
                error_code: ERR_WT_SESSION_GONE,
                stream_id: StreamId(0),
            }),
            Effect::Quic(QuicEffect::StopStream {
                error_code: ERR_WT_SESSION_GONE,
                stream_id: StreamId(2),
            }),
        ]
    ));
}

#[rstest]
#[case::accepted(true, Some(200))]
#[case::missing(false, None)]
#[case::rejected(false, Some(403))]
fn test_is_accepted_predicate(
    mut fixture_server_session: Session,
    #[case] expected: bool,
    #[case] status_code: Option<u16>,
) {
    fixture_server_session.status_code = status_code;

    assert_eq!(fixture_server_session.is_accepted(), expected);
}

#[rstest]
fn test_is_closed_predicate(mut fixture_server_session: Session) {
    assert!(!fixture_server_session.is_closed());
    fixture_server_session.state = SessionState::Closed;
    assert!(fixture_server_session.is_closed());
}

#[rstest]
#[case::closed(SessionState::Closed)]
#[case::closing(SessionState::Closing)]
fn test_is_terminated_predicate(mut fixture_server_session: Session, #[case] state: SessionState) {
    assert!(!fixture_server_session.is_terminated());
    fixture_server_session.state = state;
    assert!(fixture_server_session.is_terminated());
}

#[test]
fn test_is_valid_user_headers_checks_every_line() {
    let headers = vec![
        (Bytes::from("user-agent"), Bytes::from("pywebtransport")),
        (Bytes::from("content-length"), Bytes::from("0")),
    ];

    let result = Session::is_valid_user_headers(&headers, false);

    assert!(!result);
}

#[rstest]
#[case(b":authority", b"example.com", true, false)]
#[case(b"Retry-After", b"120", false, false)]
#[case(b"connection", b"close", false, false)]
#[case(b"content-length", b"0", false, false)]
#[case(b"host", b"example.com", false, true)]
#[case(b"host", b"example.com", true, false)]
#[case(b"user-agent", b"pywebtransport", true, true)]
#[case(b"wt-available-protocols", b"\"h3\"", true, false)]
#[case(b"wt-protocol", b"\"h3\"", false, false)]
fn test_is_valid_user_headers_classification(
    #[case] key: &[u8],
    #[case] value: &[u8],
    #[case] is_request: bool,
    #[case] expected: bool,
) {
    let headers = vec![(Bytes::copy_from_slice(key), Bytes::copy_from_slice(value))];

    let result = Session::is_valid_user_headers(&headers, is_request);

    assert_eq!(result, expected);
}

#[rstest]
fn test_read_datagram_connecting_state(mut fixture_server_session: Session) {
    fixture_server_session.receive_datagram(
        Bytes::from_static(b"data"),
        instant(1.0),
        instant(1.0),
    );

    let effects = fixture_server_session.read_datagram(CommandId(600), instant(1.0));

    assert!(effects.is_empty());
    assert_eq!(fixture_server_session.pending_datagrams.len(), 1);
    assert_eq!(
        fixture_server_session
            .pending_read_datagram_command_ids
            .front(),
        Some(&CommandId(600))
    );
}

#[rstest]
fn test_read_datagram_pending(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;

    let effects = fixture_server_session.read_datagram(CommandId(600), instant(1.0));

    assert!(effects.is_empty());
    assert_eq!(
        fixture_server_session
            .pending_read_datagram_command_ids
            .front(),
        Some(&CommandId(600))
    );
}

#[rstest]
fn test_read_datagram_skips_expired(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session.pending_datagram_ttl = Some(Duration::from_secs_f64(5.0));
    fixture_server_session.receive_datagram(
        Bytes::from_static(b"stale"),
        instant(1.0),
        instant(1.0),
    );
    fixture_server_session.receive_datagram(
        Bytes::from_static(b"fresh"),
        instant(4.0),
        instant(4.0),
    );

    let effects = fixture_server_session.read_datagram(CommandId(600), instant(7.0));

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::CompleteCommand {
            command_id: CommandId(600),
            result: CommandResult::Datagram(data),
        })] if data.as_ref() == b"fresh"
    ));
    assert!(fixture_server_session.pending_datagrams.is_empty());
}

#[rstest]
fn test_read_datagram_success(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session.receive_datagram(
        Bytes::from_static(b"data"),
        instant(1.0),
        instant(1.0),
    );

    let effects = fixture_server_session.read_datagram(CommandId(600), instant(1.0));

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::CompleteCommand {
            command_id: CommandId(600),
            result: CommandResult::Datagram(data),
        })] if data.as_ref() == b"data"
    ));
    assert!(fixture_server_session.pending_datagrams.is_empty());
}

#[rstest]
fn test_read_datagram_when_closing_queues_command(mut fixture_client_session: Session) {
    fixture_client_session.state = SessionState::Closing;

    let effects = fixture_client_session.read_datagram(CommandId(600), instant(1.0));

    assert!(effects.is_empty());
    assert_eq!(
        fixture_client_session
            .pending_read_datagram_command_ids
            .front(),
        Some(&CommandId(600))
    );
}

#[rstest]
#[case::closed(SessionState::Closed)]
#[case::closing(SessionState::Closing)]
fn test_read_datagram_wrong_state(
    mut fixture_server_session: Session,
    fixture_session_error: Arc<SessionError>,
    #[case] state: SessionState,
) {
    fixture_server_session.error = Some(fixture_session_error);
    fixture_server_session.state = state;

    let effects = fixture_server_session.read_datagram(CommandId(600), instant(1.0));

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            command_id: CommandId(600),
            error: CommandError::SessionTerminated { error: Some(error) },
            ..
        })] if error.error_code == Some(ApplicationErrorCode(42))
    ));
    assert!(
        fixture_server_session
            .pending_read_datagram_command_ids
            .is_empty()
    );
}

#[rstest]
fn test_read_stream_closes_and_cleans_up(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    fixture_server_session.handle_stream_created(
        StreamId(1),
        CommandId(500),
        false,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_session.reset_stream(
        StreamId(1),
        CommandId(501),
        ApplicationErrorCode(0),
        &mut Vec::new(),
    );
    fixture_server_session.receive_stream_data(StreamId(1), Bytes::new(), true, &mut Vec::new());

    let mut h3_effects = Vec::new();
    let effects =
        fixture_server_session.read_stream(StreamId(1), CommandId(502), 1024, &mut h3_effects);

    assert!(!fixture_server_session.has_stream(StreamId(1)));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::CompleteCommand {
                command_id: CommandId(502),
                result: CommandResult::StreamData(data),
            }),
            Effect::User(UserEffect::EmitStreamEvent {
                event: StreamEvent::Closed {
                    receive_error: None,
                    send_error: Some(CommandError::StreamTerminated {
                        error_code: Some(ApplicationErrorCode(0)),
                    }),
                },
                stream_id: StreamId(1),
            })
        ] if data.is_empty()
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_read_stream_not_found(mut fixture_server_session: Session) {
    let mut h3_effects = Vec::new();
    let effects =
        fixture_server_session.read_stream(StreamId(99), CommandId(500), 1024, &mut h3_effects);
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::ReturnCommand {
            command_id: CommandId(500)
        })]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_read_stream_success(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    fixture_server_session.handle_stream_created(
        StreamId(1),
        CommandId(500),
        false,
        instant(1.0),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects =
        fixture_server_session.read_stream(StreamId(1), CommandId(501), 1024, &mut h3_effects);

    assert!(matches!(
        effects.as_slice(),
        [Effect::Quic(QuicEffect::ReceiveStreamData {
            max_size: 1024,
            stream_id: StreamId(1),
        })]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_receive_acceptance_after_peer_session_gone_closes_session(
    mut fixture_client_session: Session,
) {
    fixture_client_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    fixture_client_session.handle_stream_created(
        StreamId(0),
        CommandId(500),
        false,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_client_session.receive_stop_sending(StreamId(0), ERR_WT_SESSION_GONE, &mut Vec::new());

    let mut h3_effects = Vec::new();
    let effects = fixture_client_session.receive_acceptance(
        vec![],
        Some("h3".to_owned()),
        200,
        instant(1.0),
        &mut h3_effects,
    );

    assert_eq!(fixture_client_session.state, SessionState::Closing);
    assert!(fixture_client_session.error.is_none());
    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::ReceiveCapsule {
                stream_id: StreamId(100)
            },
            H3Effect::CloseRequestStream {
                stream_id: StreamId(100)
            },
        ]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Ready { .. },
                ..
            }),
            Effect::Quic(QuicEffect::StopStream {
                error_code: ERR_WT_SESSION_GONE,
                stream_id: StreamId(0),
            }),
        ]
    ));
}

#[rstest]
fn test_receive_acceptance_replays_pending_queues(mut fixture_client_session: Session) {
    fixture_client_session.receive_datagram(
        Bytes::from_static(b"datagram"),
        instant(1.0),
        instant(1.0),
    );
    fixture_client_session.read_datagram(CommandId(600), instant(1.0));
    fixture_client_session.receive_stream(StreamId(1), instant(1.0), &mut Vec::new());

    let effects = fixture_client_session.receive_acceptance(
        vec![],
        Some("h3".to_owned()),
        200,
        instant(1.0),
        &mut Vec::new(),
    );

    assert_eq!(fixture_client_session.state, SessionState::Connected);
    assert!(fixture_client_session.pending_datagrams.is_empty());
    assert!(
        fixture_client_session
            .pending_read_datagram_command_ids
            .is_empty()
    );
    assert!(fixture_client_session.pending_streams.is_empty());

    let has_datagram_result = effects.iter().any(|effect| {
        matches!(
            effect,
            Effect::User(UserEffect::CompleteCommand {
                command_id: CommandId(600),
                result: CommandResult::Datagram(data),
            }) if data.as_ref() == b"datagram"
        )
    });
    let has_stream_opened = effects.iter().any(|effect| {
        matches!(
            effect,
            Effect::User(UserEffect::EmitStreamEvent {
                event: StreamEvent::Opened { .. },
                stream_id: StreamId(1),
            })
        )
    });

    assert!(has_datagram_result);
    assert!(has_stream_opened);
}

#[rstest]
fn test_receive_acceptance_success(mut fixture_client_session: Session) {
    let response_headers = vec![(Bytes::from(":status"), Bytes::from("200"))];

    let mut h3_effects = Vec::new();
    let effects = fixture_client_session.receive_acceptance(
        response_headers.clone(),
        Some("h3".to_owned()),
        200,
        instant(1.0),
        &mut h3_effects,
    );

    assert_eq!(fixture_client_session.ready_at, Some(instant(1.0)));
    assert_eq!(
        fixture_client_session.response_headers,
        Some(response_headers.clone())
    );
    assert_eq!(fixture_client_session.status_code, Some(200));
    assert_eq!(fixture_client_session.wt_protocol, Some("h3".to_owned()));
    assert_eq!(fixture_client_session.state, SessionState::Connected);
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::ReceiveCapsule {
            stream_id: StreamId(100)
        },]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Ready {
                    response_headers: emitted_response_headers,
                    status_code: 200,
                    wt_protocol: Some(wt_protocol),
                },
                ..
            }),
        ] if wt_protocol == "h3" && *emitted_response_headers == response_headers
    ));
}

#[rstest]
fn test_receive_acceptance_when_closing(mut fixture_client_session: Session) {
    fixture_client_session.state = SessionState::Closing;

    let mut h3_effects = Vec::new();
    let effects = fixture_client_session.receive_acceptance(
        vec![],
        Some("h3".to_owned()),
        200,
        instant(1.0),
        &mut h3_effects,
    );

    assert_eq!(fixture_client_session.state, SessionState::Closing);
    assert_eq!(fixture_client_session.response_headers, Some(vec![]));
    assert_eq!(fixture_client_session.status_code, Some(200));
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::ReceiveCapsule {
            stream_id: StreamId(100)
        },]
    ));
    assert!(effects.is_empty());
}

#[rstest]
#[case::missing(None)]
#[case::unoffered(Some("h2"))]
fn test_receive_acceptance_with_unoffered_wt_protocol_aborts_session(
    mut fixture_client_session: Session,
    #[case] wt_protocol: Option<&str>,
) {
    let mut h3_effects = Vec::new();
    let effects = fixture_client_session.receive_acceptance(
        vec![],
        wt_protocol.map(str::to_owned),
        200,
        instant(1.0),
        &mut h3_effects,
    );

    assert_eq!(fixture_client_session.ready_at, None);
    assert_eq!(fixture_client_session.response_headers, Some(vec![]));
    assert_eq!(fixture_client_session.status_code, Some(200));
    assert_eq!(fixture_client_session.wt_protocol, None);
    assert!(fixture_client_session.error.is_some());
    assert_eq!(fixture_client_session.state, SessionState::Closed);
    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::ResetRequestStream {
                error_code: ERR_WT_ALPN_ERROR,
                stream_id: StreamId(100),
            },
            H3Effect::StopRequestStream {
                error_code: ERR_WT_ALPN_ERROR,
                stream_id: StreamId(100),
            },
        ]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Closed { error, .. },
                ..
            }),
        ] if error.error_code.is_none()
            && error.response_headers.is_some()
            && error.status_code == Some(200)
    ));
}

#[rstest]
fn test_receive_acceptance_with_unoffered_wt_protocol_resets_pending_streams(
    mut fixture_client_session: Session,
) {
    fixture_client_session.receive_stream(StreamId(1), instant(1.0), &mut Vec::new());

    let mut h3_effects = Vec::new();
    let effects =
        fixture_client_session.receive_acceptance(vec![], None, 200, instant(1.0), &mut h3_effects);

    assert!(!fixture_client_session.has_stream(StreamId(1)));
    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::ResetRequestStream {
                error_code: ERR_WT_ALPN_ERROR,
                stream_id: StreamId(100),
            },
            H3Effect::StopRequestStream {
                error_code: ERR_WT_ALPN_ERROR,
                stream_id: StreamId(100),
            },
        ]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::ResetStream {
                error_code: ERR_WT_SESSION_GONE,
                stream_id: StreamId(1),
            }),
            Effect::Quic(QuicEffect::StopStream {
                error_code: ERR_WT_SESSION_GONE,
                stream_id: StreamId(1),
            }),
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Closed { .. },
                ..
            }),
        ]
    ));
}

#[rstest]
fn test_receive_acceptance_with_unoffered_wt_protocol_when_closing(
    mut fixture_client_session: Session,
    fixture_session_error: Arc<SessionError>,
) {
    fixture_client_session.state = SessionState::Closing;
    fixture_client_session.error = Some(fixture_session_error);

    let mut h3_effects = Vec::new();
    let effects =
        fixture_client_session.receive_acceptance(vec![], None, 200, instant(1.0), &mut h3_effects);

    assert_eq!(fixture_client_session.state, SessionState::Closed);
    assert!(matches!(
        fixture_client_session.error.as_deref(),
        Some(SessionError {
            error_code: Some(ApplicationErrorCode(42)),
            ..
        })
    ));
    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::ResetRequestStream {
                error_code: ERR_WT_ALPN_ERROR,
                stream_id: StreamId(100),
            },
            H3Effect::StopRequestStream {
                error_code: ERR_WT_ALPN_ERROR,
                stream_id: StreamId(100),
            },
        ]
    ));
    assert!(effects.is_empty());
}

#[rstest]
fn test_receive_acceptance_without_wt_available_protocols_success(
    mut fixture_client_session: Session,
) {
    fixture_client_session.wt_available_protocols = None;

    let mut h3_effects = Vec::new();
    let effects =
        fixture_client_session.receive_acceptance(vec![], None, 200, instant(1.0), &mut h3_effects);

    assert_eq!(fixture_client_session.wt_protocol, None);
    assert_eq!(fixture_client_session.state, SessionState::Connected);
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::ReceiveCapsule {
            stream_id: StreamId(100)
        },]
    ));
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::EmitSessionEvent {
            event: SessionEvent::Ready {
                wt_protocol: None,
                ..
            },
            ..
        }),]
    ));
}

#[rstest]
fn test_receive_acceptance_wrong_state(mut fixture_client_session: Session) {
    fixture_client_session.state = SessionState::Connected;
    let mut h3_effects = Vec::new();
    let effects =
        fixture_client_session.receive_acceptance(vec![], None, 200, instant(1.0), &mut h3_effects);
    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_receive_capsule_close_session(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.receive_capsule(
        H3Capsule::CloseSession {
            error_code: ApplicationErrorCode(404),
            reason: "reason".to_owned(),
        },
        &mut h3_effects,
    );

    assert_eq!(fixture_server_session.state, SessionState::Closed);
    assert!(matches!(
        fixture_server_session.error.as_deref(),
        Some(SessionError {
            error_code: Some(ApplicationErrorCode(404)),
            reason: Some(reason),
            ..
        }) if reason == "reason"
    ));

    let has_close_event = effects.iter().any(|effect| {
        matches!(
            effect,
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Closed { .. },
                ..
            })
        )
    });
    assert!(has_close_event);

    let has_end_stream = h3_effects.iter().any(|effect| {
        matches!(
            effect,
            H3Effect::CloseRequestStream {
                stream_id: StreamId(100)
            }
        )
    });
    assert!(has_end_stream);

    let has_stop = h3_effects.iter().any(|effect| {
        matches!(
            effect,
            H3Effect::StopRequestStream {
                error_code: ERR_WT_SESSION_GONE,
                stream_id: StreamId(100),
            }
        )
    });
    assert!(has_stop);

    let has_receive = h3_effects
        .iter()
        .any(|effect| matches!(effect, H3Effect::ReceiveCapsule { .. }));
    assert!(!has_receive);
}

#[rstest]
fn test_receive_capsule_close_session_after_stop_sending(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session.receive_stop_sending(
        StreamId(100),
        ERR_H3_REQUEST_CANCELLED,
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.receive_capsule(
        H3Capsule::CloseSession {
            error_code: ApplicationErrorCode(404),
            reason: "reason".to_owned(),
        },
        &mut h3_effects,
    );

    assert!(fixture_server_session.error.is_some());
    assert_eq!(fixture_server_session.state, SessionState::Closed);
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::StopRequestStream {
            error_code: ERR_WT_SESSION_GONE,
            stream_id: StreamId(100),
        },]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Closed { error, .. },
                ..
            }),
        ] if error.reason.as_deref() == Some("reason")
            && error.error_code == Some(ApplicationErrorCode(404))
    ));
}

#[rstest]
fn test_receive_capsule_close_session_fails_pending_read_datagram_commands(
    mut fixture_server_session: Session,
) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session.read_datagram(CommandId(600), instant(1.0));

    let effects = fixture_server_session.receive_capsule(
        H3Capsule::CloseSession {
            error_code: ApplicationErrorCode(404),
            reason: "reason".to_owned(),
        },
        &mut Vec::new(),
    );

    assert!(effects.iter().any(|effect| {
        matches!(
            effect,
            Effect::User(UserEffect::FailCommand {
                command_id: CommandId(600),
                error: CommandError::SessionTerminated { error: Some(error) },
                reason,
            }) if error.error_code == Some(ApplicationErrorCode(404))
                && reason == "wt_session close"
        )
    }));
    assert!(
        fixture_server_session
            .pending_read_datagram_command_ids
            .is_empty()
    );
}

#[rstest]
fn test_receive_capsule_close_session_when_closing(
    mut fixture_server_session: Session,
    fixture_session_error: Arc<SessionError>,
) {
    fixture_server_session.state = SessionState::Closing;
    fixture_server_session.error = Some(fixture_session_error);

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.receive_capsule(
        H3Capsule::CloseSession {
            error_code: ApplicationErrorCode(404),
            reason: "reason".to_owned(),
        },
        &mut h3_effects,
    );

    assert_eq!(fixture_server_session.state, SessionState::Closed);
    assert!(matches!(
        fixture_server_session.error.as_deref(),
        Some(SessionError {
            error_code: Some(ApplicationErrorCode(42)),
            ..
        })
    ));
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::StopRequestStream {
            error_code: ERR_WT_SESSION_GONE,
            stream_id: StreamId(100),
        },]
    ));
    assert!(effects.is_empty());
}

#[rstest]
#[case::higher(4 * 1024 * 1024 + 1)]
#[case::lower(4 * 1024 * 1024 - 1)]
fn test_receive_capsule_data_blocked_mismatched_limit_ignored(
    mut fixture_server_session: Session,
    #[case] max_data: u64,
) {
    fixture_server_session.state = SessionState::Connected;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session
        .receive_capsule(H3Capsule::DataBlocked { max_data }, &mut h3_effects);

    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::ReceiveCapsule {
            stream_id: StreamId(100)
        },]
    ));
    assert!(effects.is_empty());
}

#[rstest]
fn test_receive_capsule_data_blocked_no_replenish(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session.local_max_data = 4 * 1024 * 1024;
    fixture_server_session.data_consumed = 0;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.receive_capsule(
        H3Capsule::DataBlocked {
            max_data: 4 * 1024 * 1024,
        },
        &mut h3_effects,
    );

    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::ReceiveCapsule {
            stream_id: StreamId(100)
        },]
    ));
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::EmitSessionEvent {
            event: SessionEvent::DataBlocked,
            ..
        }),]
    ));
}

#[rstest]
fn test_receive_capsule_data_blocked_replenishes_credit(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session.local_max_data = 100;
    fixture_server_session.data_consumed = 90;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session
        .receive_capsule(H3Capsule::DataBlocked { max_data: 100 }, &mut h3_effects);

    assert!(fixture_server_session.local_max_data > 100);
    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::SendCapsule {
                capsule: H3Capsule::MaxData { .. },
                ..
            },
            H3Effect::ReceiveCapsule {
                stream_id: StreamId(100)
            },
        ]
    ));
    assert!(effects.is_empty());
}

#[rstest]
fn test_receive_capsule_data_blocked_replenishes_credit_draining(
    mut fixture_server_session: Session,
) {
    fixture_server_session.state = SessionState::Draining;
    fixture_server_session.local_max_data = 100;
    fixture_server_session.data_consumed = 90;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session
        .receive_capsule(H3Capsule::DataBlocked { max_data: 100 }, &mut h3_effects);

    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::SendCapsule {
                capsule: H3Capsule::MaxData { .. },
                ..
            },
            H3Effect::ReceiveCapsule {
                stream_id: StreamId(100)
            },
        ]
    ));
    assert!(effects.is_empty());
}

#[rstest]
fn test_receive_capsule_drain_session(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.receive_capsule(H3Capsule::DrainSession, &mut h3_effects);

    assert_eq!(fixture_server_session.state, SessionState::Draining);
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::ReceiveCapsule {
            stream_id: StreamId(100)
        },]
    ));
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::EmitSessionEvent {
            event: SessionEvent::Draining,
            ..
        }),]
    ));
}

#[rstest]
fn test_receive_capsule_drain_session_already_draining(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Draining;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.receive_capsule(H3Capsule::DrainSession, &mut h3_effects);

    assert_eq!(fixture_server_session.state, SessionState::Draining);
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::ReceiveCapsule {
            stream_id: StreamId(100)
        },]
    ));
    assert!(effects.is_empty());
}

#[rstest]
#[case::data_blocked(H3Capsule::DataBlocked {
    max_data: 4 * 1024 * 1024,
})]
#[case::max_data(H3Capsule::MaxData {
    max_data: 5 * 1024 * 1024,
})]
#[case::max_streams(H3Capsule::MaxStreams {
    is_unidirectional: false,
    max_streams: 20,
})]
#[case::streams_blocked(H3Capsule::StreamsBlocked {
    is_unidirectional: false,
    max_streams: 10,
})]
fn test_receive_capsule_flow_control_negotiation_fallback(
    mut fixture_server_session: Session,
    #[case] capsule: H3Capsule,
) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session.flow_control_negotiated = false;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.receive_capsule(capsule, &mut h3_effects);

    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::ReceiveCapsule {
            stream_id: StreamId(100)
        },]
    ));
    assert!(effects.is_empty());
}

#[rstest]
fn test_receive_capsule_flow_control_negotiation_fallback_keeps_session_capsules(
    mut fixture_server_session: Session,
) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session.flow_control_negotiated = false;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.receive_capsule(H3Capsule::DrainSession, &mut h3_effects);

    assert_eq!(fixture_server_session.state, SessionState::Draining);
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::ReceiveCapsule {
            stream_id: StreamId(100)
        },]
    ));
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::EmitSessionEvent {
            event: SessionEvent::Draining,
            ..
        }),]
    ));
}

#[rstest]
fn test_receive_capsule_max_data_decreased_error(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session.peer_max_data = 5 * 1024 * 1024;

    let mut h3_effects = Vec::new();
    fixture_server_session.receive_capsule(
        H3Capsule::MaxData {
            max_data: 4 * 1024 * 1024,
        },
        &mut h3_effects,
    );

    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::ResetRequestStream {
                error_code: ERR_WT_FLOW_CONTROL_ERROR,
                ..
            },
            ..,
        ]
    ));
}

#[rstest]
fn test_receive_capsule_max_data_equal_error(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session.peer_max_data = 5 * 1024 * 1024;

    let mut h3_effects = Vec::new();
    fixture_server_session.receive_capsule(
        H3Capsule::MaxData {
            max_data: 5 * 1024 * 1024,
        },
        &mut h3_effects,
    );

    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::ResetRequestStream {
                error_code: ERR_WT_FLOW_CONTROL_ERROR,
                ..
            },
            ..,
        ]
    ));
}

#[rstest]
fn test_receive_capsule_max_data_update_success(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    let peer_max_data = 5 * 1024 * 1024u64;

    let effects = fixture_server_session.receive_capsule(
        H3Capsule::MaxData {
            max_data: peer_max_data,
        },
        &mut Vec::new(),
    );

    assert_eq!(fixture_server_session.peer_max_data, peer_max_data);
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::MaxDataUpdated { .. },
                ..
            }),
            ..
        ]
    ));
}

#[rstest]
fn test_receive_capsule_max_streams_bidi_decreased_error(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;

    let mut h3_effects = Vec::new();
    fixture_server_session.receive_capsule(
        H3Capsule::MaxStreams {
            is_unidirectional: false,
            max_streams: 5,
        },
        &mut h3_effects,
    );

    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::ResetRequestStream {
                error_code: ERR_WT_FLOW_CONTROL_ERROR,
                ..
            },
            ..,
        ]
    ));
}

#[rstest]
fn test_receive_capsule_max_streams_bidi_equal_error(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;

    let mut h3_effects = Vec::new();
    fixture_server_session.receive_capsule(
        H3Capsule::MaxStreams {
            is_unidirectional: false,
            max_streams: 10,
        },
        &mut h3_effects,
    );

    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::ResetRequestStream {
                error_code: ERR_WT_FLOW_CONTROL_ERROR,
                ..
            },
            ..,
        ]
    ));
}

#[rstest]
fn test_receive_capsule_max_streams_bidi_limit_exceeded_error(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    let huge_limit = WT_STREAMS_LIMIT + 1;

    let mut h3_effects = Vec::new();
    fixture_server_session.receive_capsule(
        H3Capsule::MaxStreams {
            is_unidirectional: false,
            max_streams: huge_limit,
        },
        &mut h3_effects,
    );

    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::ResetRequestStream {
                error_code: ERR_WT_FLOW_CONTROL_ERROR,
                ..
            },
            ..,
        ]
    ));
}

#[rstest]
fn test_receive_capsule_max_streams_limit_exceeded_error(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    let huge_limit = WT_STREAMS_LIMIT + 1;

    let mut h3_effects = Vec::new();
    fixture_server_session.receive_capsule(
        H3Capsule::MaxStreams {
            is_unidirectional: true,
            max_streams: huge_limit,
        },
        &mut h3_effects,
    );

    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::ResetRequestStream {
                error_code: ERR_WT_FLOW_CONTROL_ERROR,
                ..
            },
            ..,
        ]
    ));
}

#[rstest]
fn test_receive_capsule_max_streams_uni_decreased_error(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;

    let mut h3_effects = Vec::new();
    fixture_server_session.receive_capsule(
        H3Capsule::MaxStreams {
            is_unidirectional: true,
            max_streams: 5,
        },
        &mut h3_effects,
    );

    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::ResetRequestStream {
                error_code: ERR_WT_FLOW_CONTROL_ERROR,
                ..
            },
            ..,
        ]
    ));
}

#[rstest]
fn test_receive_capsule_max_streams_uni_equal_error(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;

    let mut h3_effects = Vec::new();
    fixture_server_session.receive_capsule(
        H3Capsule::MaxStreams {
            is_unidirectional: true,
            max_streams: 10,
        },
        &mut h3_effects,
    );

    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::ResetRequestStream {
                error_code: ERR_WT_FLOW_CONTROL_ERROR,
                ..
            },
            ..,
        ]
    ));
}

#[rstest]
fn test_receive_capsule_max_streams_uni_update_unblocks_client(
    mut fixture_client_session: Session,
) {
    fixture_client_session.state = SessionState::Connected;
    fixture_client_session.local_streams_uni_opened = 10;
    fixture_client_session
        .blocked_create_stream_command_ids_uni
        .insert(500, CommandId(500));

    let mut h3_effects = Vec::new();
    let effects = fixture_client_session.receive_capsule(
        H3Capsule::MaxStreams {
            is_unidirectional: true,
            max_streams: 20,
        },
        &mut h3_effects,
    );

    assert_eq!(fixture_client_session.peer_max_streams_uni, 20);
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::MaxStreamsUniUpdated {
                    peer_max_streams_uni: 20
                },
                session_id: SessionId(100),
            }),
            ..
        ]
    ));
    assert!(
        fixture_client_session
            .blocked_create_stream_command_ids_uni
            .is_empty()
    );

    let has_create = h3_effects.iter().any(|effect| {
        matches!(
            effect,
            H3Effect::CreateWebTransportStream {
                is_unidirectional: true,
                ..
            }
        )
    });
    assert!(has_create);
}

#[rstest]
fn test_receive_capsule_max_streams_update_unblocks_client(mut fixture_client_session: Session) {
    fixture_client_session.state = SessionState::Connected;
    fixture_client_session.local_streams_bidi_opened = 10;
    fixture_client_session
        .blocked_create_stream_command_ids_bidi
        .insert(500, CommandId(500));

    let mut h3_effects = Vec::new();
    let effects = fixture_client_session.receive_capsule(
        H3Capsule::MaxStreams {
            is_unidirectional: false,
            max_streams: 20,
        },
        &mut h3_effects,
    );

    assert_eq!(fixture_client_session.peer_max_streams_bidi, 20);
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::MaxStreamsBidiUpdated {
                    peer_max_streams_bidi: 20
                },
                session_id: SessionId(100),
            }),
            ..
        ]
    ));
    assert_eq!(fixture_client_session.local_streams_bidi_opened, 11);
    assert!(
        fixture_client_session
            .blocked_create_stream_command_ids_bidi
            .is_empty()
    );

    let has_create = h3_effects
        .iter()
        .any(|effect| matches!(effect, H3Effect::CreateWebTransportStream { .. }));
    assert!(has_create);
}

#[rstest]
#[case::bidirectional(false)]
#[case::unidirectional(true)]
fn test_receive_capsule_streams_blocked_limit_exceeded_error(
    mut fixture_server_session: Session,
    #[case] is_unidirectional: bool,
) {
    fixture_server_session.state = SessionState::Connected;
    let huge_limit = WT_STREAMS_LIMIT + 1;

    let mut h3_effects = Vec::new();
    fixture_server_session.receive_capsule(
        H3Capsule::StreamsBlocked {
            is_unidirectional,
            max_streams: huge_limit,
        },
        &mut h3_effects,
    );

    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::ResetRequestStream {
                error_code: ERR_WT_FLOW_CONTROL_ERROR,
                ..
            },
            ..,
        ]
    ));
}

#[rstest]
#[case::bidirectional_higher(false, 11)]
#[case::bidirectional_lower(false, 9)]
#[case::unidirectional_higher(true, 11)]
#[case::unidirectional_lower(true, 9)]
fn test_receive_capsule_streams_blocked_mismatched_limit_ignored(
    mut fixture_server_session: Session,
    #[case] is_unidirectional: bool,
    #[case] max_streams: u64,
) {
    fixture_server_session.state = SessionState::Connected;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.receive_capsule(
        H3Capsule::StreamsBlocked {
            is_unidirectional,
            max_streams,
        },
        &mut h3_effects,
    );

    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::ReceiveCapsule {
            stream_id: StreamId(100)
        },]
    ));
    assert!(effects.is_empty());
}

#[rstest]
#[case::bidirectional(false)]
#[case::unidirectional(true)]
fn test_receive_capsule_streams_blocked_no_replenish(
    mut fixture_server_session: Session,
    #[case] is_unidirectional: bool,
) {
    fixture_server_session.state = SessionState::Connected;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.receive_capsule(
        H3Capsule::StreamsBlocked {
            is_unidirectional,
            max_streams: 10,
        },
        &mut h3_effects,
    );

    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::ReceiveCapsule {
            stream_id: StreamId(100)
        },]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent { event, .. }),
        ] if matches!(
            (event, is_unidirectional),
            (SessionEvent::StreamsBlockedBidi, false) | (SessionEvent::StreamsBlockedUni, true)
        )
    ));
}

#[rstest]
#[case::bidirectional(false)]
#[case::unidirectional(true)]
fn test_receive_capsule_streams_blocked_replenishes_credit(
    mut fixture_server_session: Session,
    #[case] is_unidirectional: bool,
) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session.peer_streams_bidi_closed = 8;
    fixture_server_session.peer_streams_uni_closed = 8;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.receive_capsule(
        H3Capsule::StreamsBlocked {
            is_unidirectional,
            max_streams: 10,
        },
        &mut h3_effects,
    );

    let local_max_streams = if is_unidirectional {
        fixture_server_session.local_max_streams_uni
    } else {
        fixture_server_session.local_max_streams_bidi
    };
    assert!(local_max_streams > 10);
    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::SendCapsule {
                capsule: H3Capsule::MaxStreams {
                    is_unidirectional: emitted_is_unidirectional,
                    ..
                },
                ..
            },
            H3Effect::ReceiveCapsule { stream_id: StreamId(100) },
        ] if *emitted_is_unidirectional == is_unidirectional
    ));
    assert!(effects.is_empty());
}

#[rstest]
fn test_receive_capsule_streams_blocked_replenishes_credit_draining(
    mut fixture_server_session: Session,
) {
    fixture_server_session.state = SessionState::Draining;
    fixture_server_session.local_max_streams_uni = 10;
    fixture_server_session.peer_streams_uni_closed = 8;
    fixture_server_session.initial_max_streams_uni = 10;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.receive_capsule(
        H3Capsule::StreamsBlocked {
            is_unidirectional: true,
            max_streams: 10,
        },
        &mut h3_effects,
    );

    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::SendCapsule {
                capsule: H3Capsule::MaxStreams {
                    is_unidirectional: true,
                    ..
                },
                ..
            },
            H3Effect::ReceiveCapsule {
                stream_id: StreamId(100)
            },
        ]
    ));
    assert!(effects.is_empty());
}

#[rstest]
fn test_receive_capsule_when_closing_ignored(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Closing;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.receive_capsule(
        H3Capsule::MaxData {
            max_data: 5 * 1024 * 1024,
        },
        &mut h3_effects,
    );

    assert_eq!(fixture_server_session.state, SessionState::Closing);
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::ReceiveCapsule {
            stream_id: StreamId(100)
        },]
    ));
    assert!(effects.is_empty());
}

#[rstest]
#[case::closed(SessionState::Closed)]
#[case::connecting(SessionState::Connecting)]
fn test_receive_capsule_wrong_state(
    mut fixture_server_session: Session,
    #[case] state: SessionState,
) {
    fixture_server_session.state = state;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.receive_capsule(
        H3Capsule::MaxData {
            max_data: 5 * 1024 * 1024,
        },
        &mut h3_effects,
    );

    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_receive_closed_streams_flow_control_disabled_bypasses_stream_limit(
    mut fixture_server_session: Session,
) {
    fixture_server_session.flow_control_negotiated = false;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.receive_closed_streams(11, 11, &mut h3_effects);

    assert_eq!(fixture_server_session.peer_streams_bidi_opened, 11);
    assert_eq!(fixture_server_session.peer_streams_uni_opened, 11);
    assert_eq!(fixture_server_session.state, SessionState::Connecting);
    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
}

#[rstest]
#[case::bidirectional(11, 0)]
#[case::unidirectional(0, 11)]
fn test_receive_closed_streams_limit_exceeded_aborts(
    mut fixture_server_session: Session,
    #[case] streams_bidi: u64,
    #[case] streams_uni: u64,
) {
    let mut h3_effects = Vec::new();
    let effects =
        fixture_server_session.receive_closed_streams(streams_bidi, streams_uni, &mut h3_effects);

    assert_eq!(fixture_server_session.state, SessionState::Closed);
    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::ResetRequestStream {
                error_code: ERR_WT_FLOW_CONTROL_ERROR,
                stream_id: StreamId(100),
            },
            H3Effect::StopRequestStream {
                error_code: ERR_WT_FLOW_CONTROL_ERROR,
                stream_id: StreamId(100),
            },
        ]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Closed { error, .. },
                ..
            }),
        ] if error.error_code.is_none()
    ));
}

#[rstest]
fn test_receive_closed_streams_success(mut fixture_server_session: Session) {
    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.receive_closed_streams(2, 3, &mut h3_effects);

    assert_eq!(fixture_server_session.peer_streams_bidi_closed, 2);
    assert_eq!(fixture_server_session.peer_streams_bidi_opened, 2);
    assert_eq!(fixture_server_session.peer_streams_uni_closed, 3);
    assert_eq!(fixture_server_session.peer_streams_uni_opened, 3);
    assert_eq!(fixture_server_session.state, SessionState::Connecting);
    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_receive_datagram_answers_pending_command(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session.read_datagram(CommandId(600), instant(1.0));

    let effects = fixture_server_session.receive_datagram(
        Bytes::from_static(b"data"),
        instant(1.0),
        instant(1.0),
    );

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::CompleteCommand {
            command_id: CommandId(600),
            result: CommandResult::Datagram(data),
        })] if data.as_ref() == b"data"
    ));
    assert!(fixture_server_session.pending_datagrams.is_empty());
    assert!(
        fixture_server_session
            .pending_read_datagram_command_ids
            .is_empty()
    );
}

#[rstest]
fn test_receive_datagram_connecting_state(mut fixture_server_session: Session) {
    let effects = fixture_server_session.receive_datagram(
        Bytes::from_static(b"datagram"),
        instant(1.0),
        instant(1.0),
    );
    assert!(effects.is_empty());
    assert_eq!(fixture_server_session.pending_datagrams.len(), 1);
}

#[rstest]
fn test_receive_datagram_exceeds_pending_limit(mut fixture_server_session: Session) {
    for _ in 0..100 {
        fixture_server_session.receive_datagram(
            Bytes::from_static(b"datagram"),
            instant(1.0),
            instant(1.0),
        );
    }
    assert_eq!(fixture_server_session.pending_datagrams.len(), 100);

    let effects = fixture_server_session.receive_datagram(
        Bytes::from_static(b"datagram"),
        instant(1.0),
        instant(1.0),
    );
    assert!(effects.is_empty());
    assert_eq!(fixture_server_session.pending_datagrams.len(), 100);
}

#[rstest]
fn test_receive_datagram_expired_dropped(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session.pending_datagram_ttl = Some(Duration::from_secs_f64(5.0));
    fixture_server_session.read_datagram(CommandId(600), instant(1.0));

    let effects = fixture_server_session.receive_datagram(
        Bytes::from_static(b"data"),
        instant(7.0),
        instant(1.0),
    );

    assert!(effects.is_empty());
    assert!(fixture_server_session.pending_datagrams.is_empty());
    assert_eq!(
        fixture_server_session
            .pending_read_datagram_command_ids
            .front(),
        Some(&CommandId(600))
    );
}

#[rstest]
fn test_receive_datagram_orders_by_received_at(mut fixture_server_session: Session) {
    fixture_server_session.receive_datagram(
        Bytes::from_static(b"second"),
        instant(5.0),
        instant(5.0),
    );

    let effects = fixture_server_session.receive_datagram(
        Bytes::from_static(b"first"),
        instant(5.0),
        instant(2.0),
    );

    let pending_datagrams: Vec<_> = fixture_server_session
        .pending_datagrams
        .iter()
        .map(|(received_at, data)| (*received_at, data.as_ref()))
        .collect();
    assert!(effects.is_empty());
    assert_eq!(
        pending_datagrams,
        [
            (instant(2.0), b"first".as_slice()),
            (instant(5.0), b"second".as_slice())
        ]
    );
}

#[rstest]
fn test_receive_datagram_prunes_expired(mut fixture_server_session: Session) {
    fixture_server_session.pending_datagram_ttl = Some(Duration::from_secs_f64(5.0));
    fixture_server_session.receive_datagram(
        Bytes::from_static(b"stale"),
        instant(1.0),
        instant(1.0),
    );

    let effects = fixture_server_session.receive_datagram(
        Bytes::from_static(b"fresh"),
        instant(7.0),
        instant(7.0),
    );

    let pending_datagrams: Vec<_> = fixture_server_session
        .pending_datagrams
        .iter()
        .map(|(received_at, data)| (*received_at, data.as_ref()))
        .collect();
    assert!(effects.is_empty());
    assert_eq!(pending_datagrams, [(instant(7.0), b"fresh".as_slice())]);
}

#[rstest]
fn test_receive_datagram_success(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;

    let effects = fixture_server_session.receive_datagram(
        Bytes::from_static(b"data"),
        instant(1.0),
        instant(1.0),
    );

    assert!(effects.is_empty());
    assert_eq!(fixture_server_session.pending_datagrams.len(), 1);
}

#[rstest]
fn test_receive_datagram_wrong_state(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Closed;
    let effects = fixture_server_session.receive_datagram(
        Bytes::from_static(b"datagram"),
        instant(1.0),
        instant(1.0),
    );
    assert!(effects.is_empty());
    assert!(fixture_server_session.pending_datagrams.is_empty());
}

#[rstest]
fn test_receive_goaway(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    let effects = fixture_server_session.receive_goaway();

    assert_eq!(fixture_server_session.state, SessionState::Draining);
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::EmitSessionEvent {
            event: SessionEvent::Draining,
            ..
        })]
    ));
}

#[rstest]
fn test_receive_goaway_wrong_state(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connecting;
    let effects = fixture_server_session.receive_goaway();

    assert_eq!(fixture_server_session.state, SessionState::Connecting);
    assert!(effects.is_empty());
}

#[rstest]
fn test_receive_rejection(mut fixture_client_session: Session) {
    let response_headers = vec![(Bytes::from(":status"), Bytes::from("403"))];

    let mut h3_effects = Vec::new();
    let effects = fixture_client_session.receive_rejection(
        response_headers.clone(),
        Some(403),
        &mut h3_effects,
    );

    assert_eq!(
        fixture_client_session.response_headers,
        Some(response_headers.clone())
    );
    assert_eq!(fixture_client_session.status_code, Some(403));
    assert_eq!(fixture_client_session.state, SessionState::Closed);
    assert!(matches!(
        fixture_client_session.error.as_deref(),
        Some(SessionError {
            error_code: None,
            reason: None,
            status_code: Some(403),
            ..
        })
    ));
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::EmitSessionEvent {
            event: SessionEvent::Closed { connection_error: None, error,  },
            ..
        })] if error.response_headers.as_ref() == Some(&response_headers)
            && error.error_code.is_none()
            && error.reason.is_none()
            && error.status_code == Some(403)
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_receive_rejection_after_stop_sending(mut fixture_client_session: Session) {
    fixture_client_session.receive_stop_sending(
        StreamId(100),
        ERR_H3_REQUEST_CANCELLED,
        &mut Vec::new(),
    );
    let response_headers = vec![(Bytes::from(":status"), Bytes::from("403"))];

    let mut h3_effects = Vec::new();
    let effects = fixture_client_session.receive_rejection(
        response_headers.clone(),
        Some(403),
        &mut h3_effects,
    );

    assert!(fixture_client_session.error.is_some());
    assert_eq!(fixture_client_session.state, SessionState::Closed);
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::EmitSessionEvent {
            event: SessionEvent::Closed { error, .. },
            ..
        })] if error.response_headers.as_ref() == Some(&response_headers)
            && error.status_code == Some(403)
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_receive_rejection_clears_pending_queues(mut fixture_client_session: Session) {
    fixture_client_session.receive_datagram(
        Bytes::from_static(b"datagram"),
        instant(1.0),
        instant(1.0),
    );
    fixture_client_session.receive_stream(StreamId(1), instant(1.0), &mut Vec::new());

    fixture_client_session.receive_rejection(vec![], Some(403), &mut Vec::new());

    assert!(fixture_client_session.pending_datagrams.is_empty());
    assert!(fixture_client_session.pending_streams.is_empty());
}

#[rstest]
fn test_receive_rejection_fails_pending_read_datagram_commands(
    mut fixture_client_session: Session,
) {
    fixture_client_session.read_datagram(CommandId(600), instant(1.0));

    let effects = fixture_client_session.receive_rejection(vec![], Some(403), &mut Vec::new());

    assert!(effects.iter().any(|effect| {
        matches!(
            effect,
            Effect::User(UserEffect::FailCommand {
                command_id: CommandId(600),
                error: CommandError::SessionTerminated { error: Some(error) },
                reason,
            }) if error.status_code == Some(403) && reason == "wt_session reject"
        )
    }));
    assert!(
        fixture_client_session
            .pending_read_datagram_command_ids
            .is_empty()
    );
}

#[rstest]
fn test_receive_rejection_idempotent(mut fixture_client_session: Session) {
    fixture_client_session.state = SessionState::Closed;
    let mut h3_effects = Vec::new();
    let effects = fixture_client_session.receive_rejection(vec![], Some(403), &mut h3_effects);

    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_receive_rejection_when_closing(
    mut fixture_client_session: Session,
    fixture_session_error: Arc<SessionError>,
) {
    fixture_client_session.state = SessionState::Closing;
    fixture_client_session.error = Some(fixture_session_error);

    let mut h3_effects = Vec::new();
    let effects = fixture_client_session.receive_rejection(vec![], Some(403), &mut h3_effects);

    assert_eq!(fixture_client_session.state, SessionState::Closed);
    assert!(matches!(
        fixture_client_session.error.as_deref(),
        Some(SessionError {
            error_code: Some(ApplicationErrorCode(42)),
            ..
        })
    ));
    assert_eq!(fixture_client_session.response_headers, None);
    assert_eq!(fixture_client_session.status_code, None);
    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_receive_reset_stream(mut fixture_server_session: Session) {
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    fixture_server_session.handle_stream_created(
        StreamId(1),
        CommandId(500),
        false,
        instant(1.0),
        &mut Vec::new(),
    );
    let effects =
        fixture_server_session.receive_reset_stream(StreamId(1), H3ErrorCode(0), &mut Vec::new());
    assert!(matches!(
        effects.first(),
        Some(Effect::User(UserEffect::EmitStreamEvent {
            event: StreamEvent::ResetReceived { .. },
            ..
        }))
    ));
}

#[rstest]
fn test_receive_reset_stream_buffers_pending_stream_events(mut fixture_server_session: Session) {
    fixture_server_session.receive_stream(StreamId(4), instant(1.0), &mut Vec::new());

    let mut h3_effects = Vec::new();
    let effects =
        fixture_server_session.receive_reset_stream(StreamId(4), H3ErrorCode(0), &mut h3_effects);

    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
    assert!(matches!(
        fixture_server_session.pending_streams.front(),
        Some((StreamId(4), buffered_effects)) if matches!(
            buffered_effects.as_slice(),
            [
                Effect::User(UserEffect::EmitStreamEvent {
                    event: StreamEvent::Opened { .. },
                    ..
                }),
                Effect::User(UserEffect::EmitStreamEvent {
                    event: StreamEvent::ResetReceived { .. },
                    ..
                })
            ]
        )
    ));
}

#[rstest]
fn test_receive_reset_stream_connect_stream_aborts_session(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.receive_reset_stream(
        StreamId(100),
        ERR_H3_MESSAGE_ERROR,
        &mut h3_effects,
    );

    assert_eq!(fixture_server_session.state, SessionState::Closed);
    assert!(fixture_server_session.error.is_some());
    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::ResetRequestStream {
                error_code: ERR_H3_REQUEST_CANCELLED,
                stream_id: StreamId(100),
            },
            H3Effect::StopRequestStream {
                error_code: ERR_H3_REQUEST_CANCELLED,
                stream_id: StreamId(100),
            },
        ]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Closed { error, .. },
                ..
            }),
        ] if error.error_code.is_none()
    ));
}

#[rstest]
fn test_receive_reset_stream_connect_stream_after_stop_sending(
    mut fixture_server_session: Session,
) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session.receive_stop_sending(
        StreamId(100),
        ERR_H3_REQUEST_CANCELLED,
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.receive_reset_stream(
        StreamId(100),
        ERR_H3_MESSAGE_ERROR,
        &mut h3_effects,
    );

    assert!(fixture_server_session.error.is_some());
    assert_eq!(fixture_server_session.state, SessionState::Closed);
    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::ResetRequestStream {
                error_code: ERR_H3_REQUEST_CANCELLED,
                stream_id: StreamId(100),
            },
            H3Effect::StopRequestStream {
                error_code: ERR_H3_REQUEST_CANCELLED,
                stream_id: StreamId(100),
            },
        ]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Closed { error, .. },
                ..
            }),
        ] if error.error_code.is_none()
    ));
}

#[rstest]
fn test_receive_reset_stream_connect_stream_when_closed(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Closed;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.receive_reset_stream(
        StreamId(100),
        ERR_H3_MESSAGE_ERROR,
        &mut h3_effects,
    );

    assert_eq!(fixture_server_session.state, SessionState::Closed);
    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_receive_reset_stream_connect_stream_when_closing(
    mut fixture_server_session: Session,
    fixture_session_error: Arc<SessionError>,
) {
    fixture_server_session.state = SessionState::Closing;
    fixture_server_session.error = Some(fixture_session_error);

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.receive_reset_stream(
        StreamId(100),
        ERR_H3_MESSAGE_ERROR,
        &mut h3_effects,
    );

    assert_eq!(fixture_server_session.state, SessionState::Closed);
    assert!(matches!(
        fixture_server_session.error.as_deref(),
        Some(SessionError {
            error_code: Some(ApplicationErrorCode(42)),
            ..
        })
    ));
    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_receive_reset_stream_flow_control_disabled_no_replenish(
    mut fixture_server_session: Session,
) {
    fixture_server_session.flow_control_negotiated = false;
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session.receive_stream(StreamId(4), instant(1.0), &mut Vec::new());
    fixture_server_session.reset_stream(
        StreamId(4),
        CommandId(500),
        ApplicationErrorCode(0),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    fixture_server_session.receive_reset_stream(StreamId(4), H3ErrorCode(0), &mut h3_effects);

    assert!(!fixture_server_session.has_stream(StreamId(4)));
    let has_capsule = h3_effects.iter().any(|effect| {
        matches!(
            effect,
            H3Effect::SendCapsule {
                capsule: H3Capsule::MaxStreams {
                    is_unidirectional: false,
                    ..
                },
                ..
            }
        )
    });
    assert!(!has_capsule);
}

#[rstest]
fn test_receive_reset_stream_replenishes_peer_unidirectional_stream_credit(
    mut fixture_server_session: Session,
) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session.local_max_streams_uni = 10;
    fixture_server_session.peer_streams_uni_closed = 8;
    fixture_server_session.initial_max_streams_uni = 10;
    fixture_server_session.receive_stream(StreamId(2), instant(1.0), &mut Vec::new());

    let mut h3_effects = Vec::new();
    let effects =
        fixture_server_session.receive_reset_stream(StreamId(2), H3ErrorCode(0), &mut h3_effects);

    assert!(!fixture_server_session.has_stream(StreamId(2)));
    assert_eq!(fixture_server_session.peer_streams_uni_closed, 9);
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::SendCapsule {
            capsule: H3Capsule::MaxStreams {
                is_unidirectional: true,
                ..
            },
            ..
        },]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitStreamEvent {
                event: StreamEvent::ResetReceived { .. },
                stream_id: StreamId(2),
            }),
            Effect::User(UserEffect::EmitStreamEvent {
                event: StreamEvent::Closed {
                    receive_error: Some(CommandError::StreamTerminated { error_code: None }),
                    send_error: None,
                },
                stream_id: StreamId(2),
            }),
        ]
    ));
}

#[rstest]
fn test_receive_reset_stream_session_gone_closes_session(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    fixture_server_session.handle_stream_created(
        StreamId(1),
        CommandId(500),
        false,
        instant(1.0),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.receive_reset_stream(
        StreamId(1),
        ERR_WT_SESSION_GONE,
        &mut h3_effects,
    );

    assert_eq!(fixture_server_session.state, SessionState::Closing);
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::CloseRequestStream {
            stream_id: StreamId(100)
        },]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitStreamEvent {
                event: StreamEvent::ResetReceived { error_code: None },
                stream_id: StreamId(1),
            }),
            Effect::Quic(QuicEffect::ResetStream {
                error_code: ERR_WT_SESSION_GONE,
                stream_id: StreamId(1),
            }),
        ]
    ));
}

#[rstest]
fn test_receive_reset_stream_unknown_stream(mut fixture_server_session: Session) {
    let mut h3_effects = Vec::new();
    let effects =
        fixture_server_session.receive_reset_stream(StreamId(99), H3ErrorCode(0), &mut h3_effects);
    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_receive_stop_sending_buffers_pending_stream_events(mut fixture_server_session: Session) {
    fixture_server_session.receive_stream(StreamId(4), instant(1.0), &mut Vec::new());

    let mut h3_effects = Vec::new();
    let effects =
        fixture_server_session.receive_stop_sending(StreamId(4), H3ErrorCode(0), &mut h3_effects);

    assert!(matches!(
        effects.as_slice(),
        [Effect::Quic(QuicEffect::ResetStream {
            stream_id: StreamId(4),
            ..
        })]
    ));
    assert!(h3_effects.is_empty());
    assert!(matches!(
        fixture_server_session.pending_streams.front(),
        Some((StreamId(4), buffered_effects)) if matches!(
            buffered_effects.as_slice(),
            [
                Effect::User(UserEffect::EmitStreamEvent {
                    event: StreamEvent::Opened { .. },
                    ..
                }),
                Effect::User(UserEffect::EmitStreamEvent {
                    event: StreamEvent::StopSendingReceived { .. },
                    ..
                })
            ]
        )
    ));
}

#[rstest]
fn test_receive_stop_sending_clears_blocked_stream(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    fixture_server_session.handle_stream_created(
        StreamId(1),
        CommandId(500),
        false,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_session.data_sent = 4 * 1024 * 1024;
    fixture_server_session.write_stream(
        StreamId(1),
        CommandId(501),
        Bytes::from_static(b"blocked"),
        false,
        &mut Vec::new(),
    );
    assert!(
        fixture_server_session
            .blocked_stream_ids
            .contains(&StreamId(1))
    );

    fixture_server_session.receive_stop_sending(StreamId(1), H3ErrorCode(0), &mut Vec::new());

    assert!(fixture_server_session.has_stream(StreamId(1)));
    assert!(fixture_server_session.blocked_stream_ids.is_empty());
}

#[rstest]
fn test_receive_stop_sending_connect_stream_aborts_session(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.receive_stop_sending(
        StreamId(100),
        ERR_H3_REQUEST_CANCELLED,
        &mut h3_effects,
    );

    assert_eq!(fixture_server_session.state, SessionState::Closing);
    assert!(fixture_server_session.error.is_none());
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::ResetRequestStream {
            error_code: ERR_H3_REQUEST_CANCELLED,
            stream_id: StreamId(100),
        },]
    ));
    assert!(effects.is_empty());
}

#[rstest]
fn test_receive_stop_sending_connect_stream_clears_pending_queues(
    mut fixture_client_session: Session,
) {
    fixture_client_session.receive_datagram(
        Bytes::from_static(b"datagram"),
        instant(1.0),
        instant(1.0),
    );
    fixture_client_session.receive_stream(StreamId(1), instant(1.0), &mut Vec::new());

    fixture_client_session.receive_stop_sending(StreamId(100), ERR_H3_NO_ERROR, &mut Vec::new());

    assert!(fixture_client_session.pending_datagrams.is_empty());
    assert!(fixture_client_session.streams.is_empty());
}

#[rstest]
fn test_receive_stop_sending_connect_stream_connecting_client_aborts_session(
    mut fixture_client_session: Session,
) {
    let mut h3_effects = Vec::new();
    let effects = fixture_client_session.receive_stop_sending(
        StreamId(100),
        ERR_H3_NO_ERROR,
        &mut h3_effects,
    );

    assert_eq!(fixture_client_session.state, SessionState::Closing);
    assert!(fixture_client_session.error.is_none());
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::ResetRequestStream {
            error_code: ERR_H3_NO_ERROR,
            stream_id: StreamId(100),
        },]
    ));
    assert!(effects.is_empty());
}

#[rstest]
fn test_receive_stop_sending_connect_stream_connecting_server_aborts_session(
    mut fixture_server_session: Session,
) {
    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.receive_stop_sending(
        StreamId(100),
        ERR_H3_NO_ERROR,
        &mut h3_effects,
    );

    assert!(fixture_server_session.error.is_some());
    assert_eq!(fixture_server_session.state, SessionState::Closed);
    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::ResetRequestStream {
                error_code: ERR_H3_NO_ERROR,
                stream_id: StreamId(100),
            },
            H3Effect::StopRequestStream {
                error_code: ERR_H3_REQUEST_CANCELLED,
                stream_id: StreamId(100),
            },
        ]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Closed { error, .. },
                ..
            }),
        ] if error.error_code.is_none()
    ));
}

#[rstest]
fn test_receive_stop_sending_connect_stream_holds_pending_read_datagram_commands(
    mut fixture_client_session: Session,
) {
    fixture_client_session.read_datagram(CommandId(600), instant(1.0));

    let effects = fixture_client_session.receive_stop_sending(
        StreamId(100),
        ERR_H3_NO_ERROR,
        &mut Vec::new(),
    );

    assert!(
        !effects
            .iter()
            .any(|effect| matches!(effect, Effect::User(UserEffect::FailCommand { .. })))
    );
    assert_eq!(
        fixture_client_session
            .pending_read_datagram_command_ids
            .front(),
        Some(&CommandId(600))
    );
}

#[rstest]
fn test_receive_stop_sending_connect_stream_when_closed(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Closed;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.receive_stop_sending(
        StreamId(100),
        ERR_H3_NO_ERROR,
        &mut h3_effects,
    );

    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_receive_stop_sending_connect_stream_when_closing(
    mut fixture_server_session: Session,
    fixture_session_error: Arc<SessionError>,
) {
    fixture_server_session.state = SessionState::Closing;
    fixture_server_session.error = Some(fixture_session_error);

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.receive_stop_sending(
        StreamId(100),
        ERR_H3_NO_ERROR,
        &mut h3_effects,
    );

    assert_eq!(fixture_server_session.state, SessionState::Closing);
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::ResetRequestStream {
            error_code: ERR_H3_NO_ERROR,
            stream_id: StreamId(100),
        },]
    ));
    assert!(effects.is_empty());
}

#[rstest]
fn test_receive_stop_sending_delegates(mut fixture_server_session: Session) {
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    fixture_server_session.handle_stream_created(
        StreamId(1),
        CommandId(500),
        false,
        instant(1.0),
        &mut Vec::new(),
    );
    let effects =
        fixture_server_session.receive_stop_sending(StreamId(1), H3ErrorCode(0), &mut Vec::new());
    assert!(matches!(
        effects.first(),
        Some(Effect::User(UserEffect::EmitStreamEvent {
            event: StreamEvent::StopSendingReceived { .. },
            ..
        }))
    ));
}

#[rstest]
fn test_receive_stop_sending_session_gone_after_reset_closes_session(
    mut fixture_server_session: Session,
) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    fixture_server_session.handle_stream_created(
        StreamId(1),
        CommandId(500),
        false,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_session.reset_stream(
        StreamId(1),
        CommandId(501),
        ApplicationErrorCode(0),
        &mut Vec::new(),
    );

    fixture_server_session.receive_stop_sending(StreamId(1), ERR_WT_SESSION_GONE, &mut Vec::new());

    assert_eq!(fixture_server_session.state, SessionState::Closing);
}

#[rstest]
fn test_receive_stop_sending_session_gone_closes_session(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    fixture_server_session.handle_stream_created(
        StreamId(1),
        CommandId(500),
        false,
        instant(1.0),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.receive_stop_sending(
        StreamId(1),
        ERR_WT_SESSION_GONE,
        &mut h3_effects,
    );

    assert_eq!(fixture_server_session.state, SessionState::Closing);
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::CloseRequestStream {
            stream_id: StreamId(100)
        },]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitStreamEvent {
                event: StreamEvent::StopSendingReceived { error_code: None },
                stream_id: StreamId(1),
            }),
            Effect::Quic(QuicEffect::ResetStream {
                error_code: ERR_WT_SESSION_GONE,
                stream_id: StreamId(1),
            }),
            Effect::Quic(QuicEffect::StopStream {
                error_code: ERR_WT_SESSION_GONE,
                stream_id: StreamId(1),
            }),
        ]
    ));
}

#[rstest]
fn test_receive_stop_sending_unknown_stream(mut fixture_server_session: Session) {
    let mut h3_effects = Vec::new();
    let effects =
        fixture_server_session.receive_stop_sending(StreamId(99), H3ErrorCode(0), &mut h3_effects);

    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_receive_stream_bidirectional_limit_exceeded_aborts(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session.status_code = Some(200);
    fixture_server_session.peer_streams_bidi_opened = 10;

    let mut h3_effects = Vec::new();
    let effects =
        fixture_server_session.receive_stream(StreamId(400), instant(1.0), &mut h3_effects);

    assert_eq!(fixture_server_session.state, SessionState::Closed);
    assert!(!fixture_server_session.has_stream(StreamId(400)));
    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::ResetRequestStream {
                error_code: ERR_WT_FLOW_CONTROL_ERROR,
                stream_id: StreamId(100),
            },
            H3Effect::StopRequestStream {
                error_code: ERR_WT_FLOW_CONTROL_ERROR,
                stream_id: StreamId(100),
            },
        ]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::ResetStream {
                error_code: ERR_WT_SESSION_GONE,
                stream_id: StreamId(400),
            }),
            Effect::Quic(QuicEffect::StopStream {
                error_code: ERR_WT_SESSION_GONE,
                stream_id: StreamId(400),
            }),
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Closed { .. },
                ..
            }),
        ]
    ));
}

#[rstest]
fn test_receive_stream_connecting_state_buffers_stream(mut fixture_server_session: Session) {
    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.receive_stream(StreamId(4), instant(1.0), &mut h3_effects);

    assert!(matches!(
        effects.as_slice(),
        [Effect::Quic(QuicEffect::ReceiveStopSending {
            stream_id: StreamId(4)
        })]
    ));
    assert!(h3_effects.is_empty());
    assert!(fixture_server_session.has_stream(StreamId(4)));
    assert_eq!(fixture_server_session.peer_streams_bidi_opened, 1);
    assert!(matches!(
        fixture_server_session.pending_streams.front(),
        Some((StreamId(4), buffered_effects)) if matches!(
            buffered_effects.as_slice(),
            [Effect::User(UserEffect::EmitStreamEvent {
                event: StreamEvent::Opened { .. },
                ..
            })]
        )
    ));
}

#[rstest]
fn test_receive_stream_data_exceeds_local_max_data(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    fixture_server_session.handle_stream_created(
        StreamId(1),
        CommandId(500),
        false,
        instant(1.0),
        &mut Vec::new(),
    );

    let huge_length = usize::try_from(4 * 1024 * 1024).unwrap_or_default() + 1;
    let huge_data = Bytes::from(vec![0; huge_length]);
    let mut h3_effects = Vec::new();
    fixture_server_session.receive_stream_data(StreamId(1), huge_data, false, &mut h3_effects);

    let has_abort = h3_effects.iter().any(|effect| {
        matches!(
            effect,
            H3Effect::ResetRequestStream {
                error_code: ERR_WT_FLOW_CONTROL_ERROR,
                ..
            }
        )
    });
    assert!(has_abort);
}

#[rstest]
fn test_receive_stream_data_flow_control_disabled_bypasses_data_limit(
    mut fixture_server_session: Session,
) {
    fixture_server_session.flow_control_negotiated = false;
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    fixture_server_session.handle_stream_created(
        StreamId(1),
        CommandId(500),
        false,
        instant(1.0),
        &mut Vec::new(),
    );

    let huge_length = usize::try_from(4 * 1024 * 1024).unwrap_or_default() + 1;
    let huge_data = Bytes::from(vec![0; huge_length]);
    let mut h3_effects = Vec::new();
    fixture_server_session.receive_stream_data(StreamId(1), huge_data, false, &mut h3_effects);

    let has_abort = h3_effects.iter().any(|effect| {
        matches!(
            effect,
            H3Effect::ResetRequestStream {
                error_code: ERR_WT_FLOW_CONTROL_ERROR,
                ..
            }
        )
    });
    assert!(!has_abort);
}

#[rstest]
fn test_receive_stream_data_replenishes_credit(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session.local_max_data = 100;
    fixture_server_session.data_consumed = 0;
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    fixture_server_session.handle_stream_created(
        StreamId(1),
        CommandId(500),
        false,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_session.read_stream(StreamId(1), CommandId(501), 100, &mut Vec::new());

    let data = Bytes::from(vec![0u8; 95]);
    let mut h3_effects = Vec::new();
    fixture_server_session.receive_stream_data(StreamId(1), data, false, &mut h3_effects);

    let has_capsule = h3_effects.iter().any(|effect| {
        matches!(
            effect,
            H3Effect::SendCapsule {
                capsule: H3Capsule::MaxData { .. },
                ..
            }
        )
    });
    assert!(has_capsule);
}

#[rstest]
fn test_receive_stream_data_stream_ended_replenishes_peer_bidirectional_stream_credit(
    mut fixture_server_session: Session,
) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session.local_max_streams_bidi = 10;
    fixture_server_session.peer_streams_bidi_closed = 8;
    fixture_server_session.initial_max_streams_bidi = 10;
    fixture_server_session.receive_stream(StreamId(4), instant(1.0), &mut Vec::new());
    fixture_server_session.write_stream(
        StreamId(4),
        CommandId(500),
        Bytes::new(),
        true,
        &mut Vec::new(),
    );
    fixture_server_session.handle_stream_data_sent(StreamId(4), &mut Vec::new());
    fixture_server_session.handle_stream_data_acknowledged(StreamId(4), &mut Vec::new());
    fixture_server_session.read_stream(StreamId(4), CommandId(501), 1024, &mut Vec::new());

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.receive_stream_data(
        StreamId(4),
        Bytes::new(),
        true,
        &mut h3_effects,
    );

    assert!(!fixture_server_session.has_stream(StreamId(4)));
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::SendCapsule {
            capsule: H3Capsule::MaxStreams {
                is_unidirectional: false,
                ..
            },
            ..
        },]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::CompleteCommand {
                command_id: CommandId(501),
                result: CommandResult::StreamData(data),
            }),
            Effect::User(UserEffect::EmitStreamEvent {
                event: StreamEvent::Closed {
                    receive_error: None,
                    send_error: None,
                },
                stream_id: StreamId(4),
            }),
        ] if data.is_empty()
    ));
}

#[rstest]
fn test_receive_stream_data_unknown_stream_client(mut fixture_client_session: Session) {
    fixture_client_session.state = SessionState::Connected;
    let mut h3_effects = Vec::new();
    let effects = fixture_client_session.receive_stream_data(
        StreamId(2),
        Bytes::new(),
        false,
        &mut h3_effects,
    );
    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
    assert!(!fixture_client_session.streams.contains_key(&StreamId(2)));
}

#[rstest]
fn test_receive_stream_exceeds_pending_limit(mut fixture_server_session: Session) {
    fixture_server_session.local_max_streams_bidi = 100;

    for index in 1..=10 {
        fixture_server_session.receive_stream(StreamId(index * 4), instant(1.0), &mut Vec::new());
    }
    assert_eq!(fixture_server_session.pending_streams.len(), 10);

    let mut h3_effects = Vec::new();
    let effects =
        fixture_server_session.receive_stream(StreamId(44), instant(1.0), &mut h3_effects);

    assert!(!fixture_server_session.has_stream(StreamId(44)));
    assert_eq!(fixture_server_session.pending_streams.len(), 10);
    assert_eq!(fixture_server_session.peer_streams_bidi_closed, 1);
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::ResetStream {
                error_code: ERR_WT_BUFFERED_STREAM_REJECTED,
                stream_id: StreamId(44),
            }),
            Effect::Quic(QuicEffect::StopStream {
                error_code: ERR_WT_BUFFERED_STREAM_REJECTED,
                stream_id: StreamId(44),
            })
        ]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_receive_stream_exceeds_pending_limit_replenishes_bidirectional_credit(
    mut fixture_client_session: Session,
) {
    fixture_client_session.max_pending_streams = 0;
    fixture_client_session.peer_streams_bidi_closed = 4;

    let mut h3_effects = Vec::new();
    let effects = fixture_client_session.receive_stream(StreamId(1), instant(1.0), &mut h3_effects);

    assert!(!fixture_client_session.has_stream(StreamId(1)));
    assert_eq!(fixture_client_session.peer_streams_bidi_closed, 5);
    assert_eq!(fixture_client_session.local_max_streams_bidi, 15);
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::SendCapsule {
            capsule: H3Capsule::MaxStreams {
                is_unidirectional: false,
                max_streams: 15,
            },
            ..
        },]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::ResetStream {
                error_code: ERR_WT_BUFFERED_STREAM_REJECTED,
                stream_id: StreamId(1),
            }),
            Effect::Quic(QuicEffect::StopStream {
                error_code: ERR_WT_BUFFERED_STREAM_REJECTED,
                stream_id: StreamId(1),
            }),
        ]
    ));
}

#[rstest]
fn test_receive_stream_exceeds_pending_limit_replenishes_unidirectional_credit(
    mut fixture_client_session: Session,
) {
    fixture_client_session.max_pending_streams = 0;
    fixture_client_session.peer_streams_uni_closed = 4;

    let mut h3_effects = Vec::new();
    let effects = fixture_client_session.receive_stream(StreamId(3), instant(1.0), &mut h3_effects);

    assert!(!fixture_client_session.has_stream(StreamId(3)));
    assert_eq!(fixture_client_session.peer_streams_uni_closed, 5);
    assert_eq!(fixture_client_session.local_max_streams_uni, 15);
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::SendCapsule {
            capsule: H3Capsule::MaxStreams {
                is_unidirectional: true,
                max_streams: 15,
            },
            ..
        },]
    ));
    assert!(matches!(
        effects.as_slice(),
        [Effect::Quic(QuicEffect::StopStream {
            error_code: ERR_WT_BUFFERED_STREAM_REJECTED,
            stream_id: StreamId(3),
        }),]
    ));
}

#[rstest]
fn test_receive_stream_flow_control_disabled_bypasses_stream_limit(
    mut fixture_server_session: Session,
) {
    fixture_server_session.flow_control_negotiated = false;
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session.peer_streams_bidi_opened = 10;

    let mut h3_effects = Vec::new();
    let effects =
        fixture_server_session.receive_stream(StreamId(400), instant(1.0), &mut h3_effects);

    assert_eq!(fixture_server_session.peer_streams_bidi_opened, 11);
    assert!(fixture_server_session.has_stream(StreamId(400)));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitStreamEvent {
                event: StreamEvent::Opened { .. },
                stream_id: StreamId(400),
            }),
            Effect::Quic(QuicEffect::ReceiveStopSending {
                stream_id: StreamId(400)
            })
        ]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
#[case::accepted(ERR_WT_SESSION_GONE, Some(200))]
#[case::unaccepted(ERR_WT_BUFFERED_STREAM_REJECTED, None)]
fn test_receive_stream_on_terminated_session_rejected(
    mut fixture_server_session: Session,
    #[case] expected_error_code: H3ErrorCode,
    #[case] status_code: Option<u16>,
) {
    fixture_server_session.state = SessionState::Closed;
    fixture_server_session.status_code = status_code;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.receive_stream(StreamId(4), instant(1.0), &mut h3_effects);

    assert!(!fixture_server_session.has_stream(StreamId(4)));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::ResetStream {
                error_code: reset_error_code,
                stream_id: StreamId(4),
            }),
            Effect::Quic(QuicEffect::StopStream {
                error_code: stop_error_code,
                stream_id: StreamId(4),
            })
        ] if *reset_error_code == expected_error_code && *stop_error_code == expected_error_code
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
#[case::connected(SessionState::Connected)]
#[case::draining(SessionState::Draining)]
fn test_receive_stream_success(mut fixture_server_session: Session, #[case] state: SessionState) {
    fixture_server_session.state = state;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.receive_stream(StreamId(4), instant(1.0), &mut h3_effects);

    assert!(fixture_server_session.has_stream(StreamId(4)));
    assert_eq!(fixture_server_session.peer_streams_bidi_opened, 1);
    assert!(fixture_server_session.pending_streams.is_empty());
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitStreamEvent {
                event: StreamEvent::Opened {
                    direction: StreamDirection::Bidirectional,
                    is_peer_initiated: true,
                    session_id: SessionId(100),
                },
                stream_id: StreamId(4),
            }),
            Effect::Quic(QuicEffect::ReceiveStopSending {
                stream_id: StreamId(4)
            })
        ]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_receive_stream_unidirectional_limit_exceeded_aborts(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session.status_code = Some(200);
    fixture_server_session.peer_streams_uni_opened = 10;

    let mut h3_effects = Vec::new();
    let effects =
        fixture_server_session.receive_stream(StreamId(402), instant(1.0), &mut h3_effects);

    assert_eq!(fixture_server_session.state, SessionState::Closed);
    assert!(!fixture_server_session.has_stream(StreamId(402)));
    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::ResetRequestStream {
                error_code: ERR_WT_FLOW_CONTROL_ERROR,
                stream_id: StreamId(100),
            },
            H3Effect::StopRequestStream {
                error_code: ERR_WT_FLOW_CONTROL_ERROR,
                stream_id: StreamId(100),
            },
        ]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::StopStream {
                error_code: ERR_WT_SESSION_GONE,
                stream_id: StreamId(402),
            }),
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Closed { .. },
                ..
            }),
        ]
    ));
}

#[rstest]
fn test_receive_stream_unidirectional_on_terminated_session_rejected(
    mut fixture_server_session: Session,
) {
    fixture_server_session.state = SessionState::Closed;
    fixture_server_session.status_code = Some(200);

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.receive_stream(StreamId(2), instant(1.0), &mut h3_effects);

    assert!(!fixture_server_session.has_stream(StreamId(2)));
    assert!(matches!(
        effects.as_slice(),
        [Effect::Quic(QuicEffect::StopStream {
            error_code: ERR_WT_SESSION_GONE,
            stream_id: StreamId(2),
        })]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_receive_stream_unidirectional_success(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.receive_stream(StreamId(2), instant(1.0), &mut h3_effects);

    assert!(fixture_server_session.has_stream(StreamId(2)));
    assert_eq!(fixture_server_session.peer_streams_uni_opened, 1);
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::EmitStreamEvent {
            event: StreamEvent::Opened {
                direction: StreamDirection::ReceiveOnly,
                ..
            },
            stream_id: StreamId(2),
        })]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_reject_session_appends_headers(mut fixture_server_session: Session) {
    let headers = vec![(Bytes::from("retry-after"), Bytes::from("120"))];

    let mut h3_effects = Vec::new();
    fixture_server_session.reject(
        CommandId(500),
        headers,
        429,
        ERR_H3_NO_ERROR,
        None,
        &mut h3_effects,
    );

    assert!(matches!(
        h3_effects.first(),
        Some(H3Effect::SendHeaders {
            end_stream: true,
            ..
        })
    ));

    if let Some(H3Effect::SendHeaders { headers, .. }) = h3_effects.first() {
        assert_eq!(
            headers,
            &vec![
                (Bytes::from(":status"), Bytes::from("429")),
                (Bytes::from("retry-after"), Bytes::from("120")),
            ]
        );
    }
}

#[rstest]
fn test_reject_session_clears_pending_queues(mut fixture_server_session: Session) {
    fixture_server_session.receive_datagram(
        Bytes::from_static(b"datagram"),
        instant(1.0),
        instant(1.0),
    );
    fixture_server_session.receive_stream(StreamId(4), instant(1.0), &mut Vec::new());

    fixture_server_session.reject(
        CommandId(500),
        vec![],
        403,
        ERR_H3_NO_ERROR,
        None,
        &mut Vec::new(),
    );

    assert!(fixture_server_session.pending_datagrams.is_empty());
    assert!(fixture_server_session.pending_streams.is_empty());
}

#[rstest]
fn test_reject_session_client_failure(mut fixture_client_session: Session) {
    let mut h3_effects = Vec::new();
    let effects = fixture_client_session.reject(
        CommandId(500),
        vec![],
        403,
        ERR_H3_NO_ERROR,
        None,
        &mut h3_effects,
    );

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            error: CommandError::Invalid,
            ..
        })]
    ));
    assert!(h3_effects.is_empty());

    if let [Effect::User(UserEffect::FailCommand { reason, .. })] = effects.as_slice() {
        assert_eq!(reason, "wt_session validate invalid");
    }
}

#[rstest]
fn test_reject_session_fails_pending_read_datagram_commands(mut fixture_server_session: Session) {
    fixture_server_session.read_datagram(CommandId(600), instant(1.0));

    let effects = fixture_server_session.reject(
        CommandId(500),
        vec![],
        403,
        ERR_H3_NO_ERROR,
        None,
        &mut Vec::new(),
    );

    assert!(effects.iter().any(|effect| {
        matches!(
            effect,
            Effect::User(UserEffect::FailCommand {
                command_id: CommandId(600),
                error: CommandError::SessionTerminated { error: Some(error) },
                reason,
            }) if error.status_code == Some(403) && reason == "wt_session reject"
        )
    }));
    assert!(
        fixture_server_session
            .pending_read_datagram_command_ids
            .is_empty()
    );
}

#[rstest]
fn test_reject_session_field_section_exceeding_peer_limit_failure(
    mut fixture_server_session: Session,
) {
    let peer_max_field_section_size = utilities::field_size(b":status", b"403") - 1;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.reject(
        CommandId(500),
        vec![],
        403,
        ERR_H3_NO_ERROR,
        Some(peer_max_field_section_size),
        &mut h3_effects,
    );

    assert_eq!(fixture_server_session.state, SessionState::Connecting);

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            error: CommandError::Invalid,
            ..
        })]
    ));
    assert!(h3_effects.is_empty());

    if let [Effect::User(UserEffect::FailCommand { reason, .. })] = effects.as_slice() {
        assert_eq!(reason, "h3_headers validate exceeded");
    }
}

#[rstest]
fn test_reject_session_field_section_within_peer_limit_success(
    mut fixture_server_session: Session,
) {
    let peer_max_field_section_size = utilities::field_size(b":status", b"403");

    let mut h3_effects = Vec::new();
    fixture_server_session.reject(
        CommandId(500),
        vec![],
        403,
        ERR_H3_NO_ERROR,
        Some(peer_max_field_section_size),
        &mut h3_effects,
    );

    assert_eq!(fixture_server_session.state, SessionState::Closed);

    assert!(matches!(
        h3_effects.first(),
        Some(H3Effect::SendHeaders { .. })
    ));
}

#[rstest]
fn test_reject_session_invalid_headers_failure(mut fixture_server_session: Session) {
    let headers = vec![(Bytes::from(":status"), Bytes::from("204"))];

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.reject(
        CommandId(500),
        headers,
        403,
        ERR_H3_NO_ERROR,
        None,
        &mut h3_effects,
    );

    assert_eq!(fixture_server_session.state, SessionState::Connecting);

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            error: CommandError::Invalid,
            ..
        })]
    ));
    assert!(h3_effects.is_empty());

    if let [Effect::User(UserEffect::FailCommand { reason, .. })] = effects.as_slice() {
        assert_eq!(reason, "h3_headers validate invalid");
    }
}

#[rstest]
fn test_reject_session_server_success(mut fixture_server_session: Session) {
    let response_headers = vec![(Bytes::from(":status"), Bytes::from("403"))];
    let status_code = 403;
    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.reject(
        CommandId(500),
        vec![],
        status_code,
        ERR_H3_GREASE,
        None,
        &mut h3_effects,
    );

    assert_eq!(fixture_server_session.state, SessionState::Closed);
    assert_eq!(
        fixture_server_session.response_headers,
        Some(response_headers.clone())
    );
    assert_eq!(fixture_server_session.status_code, Some(403));
    assert!(matches!(
        fixture_server_session.error.as_deref(),
        Some(SessionError {
            error_code: None,
            reason: None,
            status_code: Some(403),
            ..
        })
    ));

    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::SendHeaders { .. },
            H3Effect::StopRequestStream {
                error_code: ERR_H3_GREASE,
                stream_id: StreamId(100),
            },
        ]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Closed { connection_error: None, error,  },
                ..
            }),
            Effect::User(UserEffect::CompleteCommand { .. }),
        ] if error.response_headers.as_ref() == Some(&response_headers)
            && error.error_code.is_none()
            && error.reason.is_none()
            && error.status_code == Some(403)
    ));
}

#[rstest]
#[case(false, 100)]
#[case(false, 299)]
#[case(false, 600)]
#[case(true, 300)]
#[case(true, 599)]
fn test_reject_session_status_code_range(
    mut fixture_server_session: Session,
    #[case] is_valid: bool,
    #[case] status_code: u16,
) {
    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.reject(
        CommandId(500),
        vec![],
        status_code,
        ERR_H3_NO_ERROR,
        None,
        &mut h3_effects,
    );

    if is_valid {
        assert_eq!(fixture_server_session.state, SessionState::Closed);
    } else {
        assert_eq!(fixture_server_session.state, SessionState::Connecting);
        assert!(matches!(
            effects.as_slice(),
            [Effect::User(UserEffect::FailCommand {
                error: CommandError::Invalid,
                reason,
                ..
            })] if reason == "http_status_code validate invalid"
        ));
        assert!(h3_effects.is_empty());
    }
}

#[rstest]
#[case::closed(SessionState::Closed)]
#[case::closing(SessionState::Closing)]
fn test_reject_session_terminated(
    mut fixture_client_session: Session,
    fixture_session_error: Arc<SessionError>,
    #[case] state: SessionState,
) {
    fixture_client_session.error = Some(fixture_session_error);
    fixture_client_session.state = state;

    let mut h3_effects = Vec::new();
    let effects = fixture_client_session.reject(
        CommandId(500),
        vec![],
        403,
        ERR_H3_NO_ERROR,
        None,
        &mut h3_effects,
    );

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            command_id: CommandId(500),
            error: CommandError::SessionTerminated { error: Some(error) },
            reason,
        })] if error.error_code == Some(ApplicationErrorCode(42))
            && reason == "wt_session validate failed"
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
#[case::connected(SessionState::Connected)]
#[case::draining(SessionState::Draining)]
fn test_reject_session_wrong_state(
    mut fixture_server_session: Session,
    #[case] state: SessionState,
) {
    fixture_server_session.state = state;
    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.reject(
        CommandId(500),
        vec![],
        403,
        ERR_H3_NO_ERROR,
        None,
        &mut h3_effects,
    );
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            error: CommandError::Invalid,
            ..
        })]
    ));
    assert!(h3_effects.is_empty());

    if let [Effect::User(UserEffect::FailCommand { reason, .. })] = effects.as_slice() {
        assert_eq!(reason, "wt_session validate failed");
    }
}

#[rstest]
fn test_replay_pending_queues_skips_inactive_stream(mut fixture_server_session: Session) {
    fixture_server_session.receive_stream(StreamId(4), instant(1.0), &mut Vec::new());
    fixture_server_session.receive_reset_stream(StreamId(4), H3ErrorCode(0), &mut Vec::new());
    fixture_server_session.reset_stream(
        StreamId(4),
        CommandId(500),
        ApplicationErrorCode(0),
        &mut Vec::new(),
    );
    assert!(!fixture_server_session.has_stream(StreamId(4)));
    assert_eq!(fixture_server_session.pending_streams.len(), 1);

    let effects = fixture_server_session.receive_acceptance(
        vec![],
        Some("h3".to_owned()),
        200,
        instant(1.0),
        &mut Vec::new(),
    );

    let has_opened = effects.iter().any(|effect| {
        matches!(
            effect,
            Effect::User(UserEffect::EmitStreamEvent {
                event: StreamEvent::Opened { .. },
                ..
            })
        )
    });
    assert!(!has_opened);
}

#[rstest]
#[case(10, Some(110), true, 100, 100)]
#[case(20, None, true, 100, 10)]
#[case(50, None, false, 100, 100)]
#[case(60, Some(160), false, 100, 100)]
#[case(70, None, false, QUIC_VARINT_LIMIT, QUIC_VARINT_LIMIT - 50)]
#[case(70, Some(QUIC_VARINT_LIMIT), false, QUIC_VARINT_LIMIT - 30, QUIC_VARINT_LIMIT - 50)]
fn test_replenish_data_credit_threshold(
    mut fixture_server_session: Session,
    #[case] data_consumed: u64,
    #[case] expected: Option<u64>,
    #[case] force_send: bool,
    #[case] local_max_data: u64,
    #[case] receive_window: u64,
) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session.local_max_data = local_max_data;
    fixture_server_session.data_consumed = data_consumed;
    fixture_server_session.receive_window = receive_window;

    let effect = fixture_server_session.replenish_data_credit(force_send);

    assert_eq!(
        effect.is_some_and(|effect| matches!(
            effect,
            H3Effect::SendCapsule {
                capsule: H3Capsule::MaxData { .. },
                ..
            }
        )),
        expected.is_some()
    );
    assert_eq!(
        fixture_server_session.local_max_data,
        expected.unwrap_or(local_max_data)
    );
}

#[rstest]
fn test_replenish_data_credit_wrong_state_returns_none(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Closed;
    fixture_server_session.local_max_data = 100;
    fixture_server_session.data_consumed = 90;

    let effect = fixture_server_session.replenish_data_credit(true);

    assert!(effect.is_none());
}

#[rstest]
fn test_replenish_streams_credit_disabled_returns_none(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session.flow_control_negotiated = false;

    let effect = fixture_server_session.replenish_streams_credit(false, true);

    assert!(effect.is_none());
}

#[rstest]
#[case(None, false, 10, 10, 4)]
#[case(None, false, WT_STREAMS_LIMIT - 10, WT_STREAMS_LIMIT, 11)]
#[case(None, true, 10, 15, 5)]
#[case(Some(12), true, 10, 10, 2)]
#[case(Some(16), false, 10, 10, 6)]
#[case(Some(WT_STREAMS_LIMIT), false, WT_STREAMS_LIMIT - 10, WT_STREAMS_LIMIT - 10, 11)]
fn test_replenish_streams_credit_threshold(
    mut fixture_server_session: Session,
    #[case] expected: Option<u64>,
    #[case] force_send: bool,
    #[case] initial_max_streams_bidi: u64,
    #[case] local_max_streams_bidi: u64,
    #[case] peer_streams_bidi_closed: u64,
) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session.local_max_streams_bidi = local_max_streams_bidi;
    fixture_server_session.peer_streams_bidi_closed = peer_streams_bidi_closed;
    fixture_server_session.initial_max_streams_bidi = initial_max_streams_bidi;

    let effect = fixture_server_session.replenish_streams_credit(false, force_send);

    assert_eq!(
        effect.is_some_and(|effect| matches!(
            effect,
            H3Effect::SendCapsule {
                capsule: H3Capsule::MaxStreams {
                    is_unidirectional: false,
                    ..
                },
                ..
            }
        )),
        expected.is_some()
    );
    assert_eq!(
        fixture_server_session.local_max_streams_bidi,
        expected.unwrap_or(local_max_streams_bidi)
    );
}

#[rstest]
fn test_replenish_streams_credit_wrong_state_returns_none(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Closed;
    fixture_server_session.local_max_streams_bidi = 10;
    fixture_server_session.peer_streams_bidi_closed = 8;
    fixture_server_session.initial_max_streams_bidi = 10;

    let effect = fixture_server_session.replenish_streams_credit(false, true);

    assert!(effect.is_none());
}

#[rstest]
fn test_reset_stream_clears_blocked_stream(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    fixture_server_session.handle_stream_created(
        StreamId(1),
        CommandId(500),
        false,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_session.data_sent = 4 * 1024 * 1024;
    fixture_server_session.write_stream(
        StreamId(1),
        CommandId(501),
        Bytes::from_static(b"blocked"),
        false,
        &mut Vec::new(),
    );
    assert!(
        fixture_server_session
            .blocked_stream_ids
            .contains(&StreamId(1))
    );

    fixture_server_session.reset_stream(
        StreamId(1),
        CommandId(502),
        ApplicationErrorCode(0),
        &mut Vec::new(),
    );

    assert!(fixture_server_session.has_stream(StreamId(1)));
    assert!(fixture_server_session.blocked_stream_ids.is_empty());
}

#[rstest]
fn test_reset_stream_closes_and_cleans_up(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    fixture_server_session.handle_stream_created(
        StreamId(1),
        CommandId(500),
        false,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_session.read_stream(StreamId(1), CommandId(501), 1024, &mut Vec::new());
    fixture_server_session.receive_stream_data(StreamId(1), Bytes::new(), true, &mut Vec::new());

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.reset_stream(
        StreamId(1),
        CommandId(502),
        ApplicationErrorCode(0),
        &mut h3_effects,
    );

    assert!(!fixture_server_session.has_stream(StreamId(1)));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::ResetStream {
                stream_id: StreamId(1),
                ..
            }),
            Effect::User(UserEffect::CompleteCommand {
                command_id: CommandId(502),
                ..
            }),
            Effect::User(UserEffect::EmitStreamEvent {
                event: StreamEvent::Closed {
                    receive_error: None,
                    send_error: Some(CommandError::StreamTerminated {
                        error_code: Some(ApplicationErrorCode(0)),
                    }),
                },
                stream_id: StreamId(1),
            })
        ]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_reset_stream_not_found(mut fixture_server_session: Session) {
    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.reset_stream(
        StreamId(99),
        CommandId(500),
        ApplicationErrorCode(0),
        &mut h3_effects,
    );
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::ReturnCommand {
            command_id: CommandId(500)
        })]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_reset_stream_user_command(mut fixture_server_session: Session) {
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    fixture_server_session.handle_stream_created(
        StreamId(1),
        CommandId(500),
        false,
        instant(1.0),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.reset_stream(
        StreamId(1),
        CommandId(501),
        ApplicationErrorCode(0),
        &mut h3_effects,
    );

    assert!(fixture_server_session.has_stream(StreamId(1)));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::ResetStream {
                stream_id: StreamId(1),
                ..
            }),
            Effect::User(UserEffect::CompleteCommand {
                command_id: CommandId(501),
                ..
            })
        ]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_send_datagram_success(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    let data = Bytes::from_static(b"datagram");
    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.send_datagram(CommandId(500), data, &mut h3_effects);

    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::SendDatagram {
            command_id: CommandId(500),
            data,
            session_id: SessionId(100)
        },
        ] if data.as_ref() == b"datagram"
    ));
    assert!(effects.is_empty());
}

#[rstest]
fn test_send_datagram_wrong_state(
    mut fixture_server_session: Session,
    fixture_session_error: Arc<SessionError>,
) {
    fixture_server_session.error = Some(fixture_session_error);
    fixture_server_session.state = SessionState::Closed;
    let data = Bytes::from_static(b"datagram");
    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.send_datagram(CommandId(500), data, &mut h3_effects);

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            error: CommandError::SessionTerminated { error: Some(error) },
            ..
        })] if error.error_code == Some(ApplicationErrorCode(42))
    ));
    assert!(h3_effects.is_empty());

    if let [Effect::User(UserEffect::FailCommand { reason, .. })] = effects.as_slice() {
        assert_eq!(reason, "wt_session validate failed");
    }
}

#[rstest]
fn test_session_initialization_success(fixture_server_session: Session) {
    let session = fixture_server_session;

    assert_eq!(session.id, SessionId(100));
    assert_eq!(session.state, SessionState::Connecting);
    assert_eq!(session.local_max_data, 4 * 1024 * 1024);
    assert!(session.streams.is_empty());
    assert_eq!(session.wt_protocol, None);
}

#[rstest]
fn test_stop_connect_stream_after_stop_sending(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session.receive_stop_sending(
        StreamId(100),
        ERR_H3_REQUEST_CANCELLED,
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.stop_connect_stream(&mut h3_effects);

    assert!(fixture_server_session.error.is_some());
    assert_eq!(fixture_server_session.state, SessionState::Closed);
    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::ResetRequestStream {
                error_code: ERR_WT_SESSION_GONE,
                stream_id: StreamId(100),
            },
            H3Effect::StopRequestStream {
                error_code: ERR_WT_SESSION_GONE,
                stream_id: StreamId(100),
            },
        ]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Closed { error, .. },
                ..
            }),
        ] if error.error_code.is_none() && error.reason.is_none()
    ));
}

#[rstest]
fn test_stop_connect_stream_when_closed(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Closed;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.stop_connect_stream(&mut h3_effects);

    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_stop_connect_stream_when_closing(
    mut fixture_server_session: Session,
    fixture_session_error: Arc<SessionError>,
) {
    fixture_server_session.state = SessionState::Closing;
    fixture_server_session.error = Some(fixture_session_error);

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.stop_connect_stream(&mut h3_effects);

    assert_eq!(fixture_server_session.state, SessionState::Closed);
    assert!(matches!(
        fixture_server_session.error.as_deref(),
        Some(SessionError {
            error_code: Some(ApplicationErrorCode(42)),
            ..
        })
    ));
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::StopRequestStream {
            error_code: ERR_WT_SESSION_GONE,
            stream_id: StreamId(100),
        },]
    ));
    assert!(effects.is_empty());
}

#[rstest]
fn test_stop_stream_closes_and_cleans_up(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    fixture_server_session.handle_stream_created(
        StreamId(1),
        CommandId(500),
        false,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_session.write_stream(
        StreamId(1),
        CommandId(500),
        Bytes::new(),
        true,
        &mut Vec::new(),
    );
    fixture_server_session.handle_stream_data_sent(StreamId(1), &mut Vec::new());
    fixture_server_session.handle_stream_data_acknowledged(StreamId(1), &mut Vec::new());

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.stop_stream(
        StreamId(1),
        CommandId(501),
        ApplicationErrorCode(0),
        &mut h3_effects,
    );

    assert!(!fixture_server_session.has_stream(StreamId(1)));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::StopStream {
                stream_id: StreamId(1),
                ..
            }),
            Effect::User(UserEffect::CompleteCommand {
                command_id: CommandId(501),
                ..
            }),
            Effect::User(UserEffect::EmitStreamEvent {
                event: StreamEvent::Closed {
                    receive_error: Some(CommandError::StreamTerminated {
                        error_code: Some(ApplicationErrorCode(0)),
                    }),
                    send_error: None,
                },
                stream_id: StreamId(1),
            })
        ]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_stop_stream_not_found(mut fixture_server_session: Session) {
    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.stop_stream(
        StreamId(99),
        CommandId(500),
        ApplicationErrorCode(0),
        &mut h3_effects,
    );
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::ReturnCommand {
            command_id: CommandId(500)
        })]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_stop_stream_user_command(mut fixture_server_session: Session) {
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    fixture_server_session.handle_stream_created(
        StreamId(1),
        CommandId(500),
        false,
        instant(1.0),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.stop_stream(
        StreamId(1),
        CommandId(501),
        ApplicationErrorCode(0),
        &mut h3_effects,
    );

    assert!(fixture_server_session.has_stream(StreamId(1)));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::StopStream {
                stream_id: StreamId(1),
                ..
            }),
            Effect::User(UserEffect::CompleteCommand {
                command_id: CommandId(501),
                ..
            })
        ]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_write_stream_blocked_by_session_window(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    fixture_server_session.handle_stream_created(
        StreamId(1),
        CommandId(500),
        false,
        instant(1.0),
        &mut Vec::new(),
    );

    fixture_server_session.data_sent = 4 * 1024 * 1024;

    let data = Bytes::from_static(b"blocked");
    let mut h3_effects = Vec::new();
    fixture_server_session.write_stream(StreamId(1), CommandId(500), data, false, &mut h3_effects);

    assert_eq!(fixture_server_session.data_sent, 4 * 1024 * 1024);
    assert!(
        fixture_server_session
            .blocked_stream_ids
            .contains(&StreamId(1))
    );

    assert!(h3_effects.iter().any(|effect| matches!(
        effect,
        H3Effect::SendCapsule {
            capsule: H3Capsule::DataBlocked { .. },
            ..
        }
    )));
}

#[rstest]
fn test_write_stream_debounce_data_blocked_capsule(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    fixture_server_session.handle_stream_created(
        StreamId(1),
        CommandId(500),
        false,
        instant(1.0),
        &mut Vec::new(),
    );

    fixture_server_session.data_sent = 4 * 1024 * 1024;

    let data1 = Bytes::from_static(b"blocked1");
    let mut h3_effects1 = Vec::new();
    fixture_server_session.write_stream(
        StreamId(1),
        CommandId(501),
        data1,
        false,
        &mut h3_effects1,
    );

    assert!(h3_effects1.iter().any(|effect| matches!(
        effect,
        H3Effect::SendCapsule {
            capsule: H3Capsule::DataBlocked { .. },
            ..
        }
    )));

    let data2 = Bytes::from_static(b"blocked2");
    let mut h3_effects2 = Vec::new();
    fixture_server_session.write_stream(
        StreamId(1),
        CommandId(502),
        data2,
        false,
        &mut h3_effects2,
    );

    let has_blocked_capsule = h3_effects2.iter().any(|effect| {
        matches!(
            effect,
            H3Effect::SendCapsule {
                capsule: H3Capsule::DataBlocked { .. },
                ..
            }
        )
    });
    assert!(!has_blocked_capsule);
}

#[rstest]
fn test_write_stream_end_stream_success(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    fixture_server_session.handle_stream_created(
        StreamId(1),
        CommandId(500),
        false,
        instant(1.0),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.write_stream(
        StreamId(1),
        CommandId(500),
        Bytes::new(),
        true,
        &mut h3_effects,
    );

    assert!(fixture_server_session.has_stream(StreamId(1)));
    assert!(matches!(
        effects.as_slice(),
        [Effect::Quic(QuicEffect::SendStreamData {
            command_id: Some(CommandId(500)),
            data,
            end_stream: true,
            stream_id: StreamId(1),
        })] if data.is_empty()
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_write_stream_flow_control_disabled_bypasses_window(mut fixture_server_session: Session) {
    fixture_server_session.flow_control_negotiated = false;
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    fixture_server_session.handle_stream_created(
        StreamId(1),
        CommandId(500),
        false,
        instant(1.0),
        &mut Vec::new(),
    );

    fixture_server_session.data_sent = 4 * 1024 * 1024;

    let data = Bytes::from_static(b"bypassed");
    let mut h3_effects = Vec::new();
    fixture_server_session.write_stream(StreamId(1), CommandId(500), data, false, &mut h3_effects);

    assert_eq!(fixture_server_session.data_sent, (4 * 1024 * 1024) + 8);
    assert!(
        !fixture_server_session
            .blocked_stream_ids
            .contains(&StreamId(1))
    );

    let has_blocked_capsule = h3_effects.iter().any(|effect| {
        matches!(
            effect,
            H3Effect::SendCapsule {
                capsule: H3Capsule::DataBlocked { .. },
                ..
            }
        )
    });
    assert!(!has_blocked_capsule);
}

#[rstest]
fn test_write_stream_not_found(mut fixture_server_session: Session) {
    let mut h3_effects = Vec::new();
    let effects = fixture_server_session.write_stream(
        StreamId(99),
        CommandId(500),
        Bytes::new(),
        true,
        &mut h3_effects,
    );
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::ReturnCommand {
            command_id: CommandId(500)
        })]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_write_stream_success(mut fixture_server_session: Session) {
    fixture_server_session.state = SessionState::Connected;
    fixture_server_session
        .create_stream_command_sequence_numbers
        .insert(CommandId(500), 500);
    fixture_server_session.handle_stream_created(
        StreamId(1),
        CommandId(500),
        false,
        instant(1.0),
        &mut Vec::new(),
    );

    let data = Bytes::from_static(b"payload");
    let effects = fixture_server_session.write_stream(
        StreamId(1),
        CommandId(500),
        data,
        false,
        &mut Vec::new(),
    );

    assert_eq!(fixture_server_session.data_sent, 7);
    assert!(
        effects
            .iter()
            .any(|effect| matches!(effect, Effect::Quic(QuicEffect::SendStreamData { .. })))
    );
}
