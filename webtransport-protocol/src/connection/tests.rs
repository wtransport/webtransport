//! Unit tests for the `crate::connection` module.

use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use rstest::{fixture, rstest};

use super::*;
use crate::configuration::EarlyEventConfiguration;
use crate::constants::{
    ERR_H3_GREASE, ERR_H3_MESSAGE_ERROR, ERR_H3_NO_ERROR, ERR_H3_REQUEST_CANCELLED,
    ERR_H3_REQUEST_REJECTED, ERR_WT_ALPN_ERROR, ERR_WT_BUFFERED_STREAM_REJECTED,
    ERR_WT_FLOW_CONTROL_ERROR, ERR_WT_REQUIREMENTS_NOT_MET, ERR_WT_SESSION_GONE, QUIC_VARINT_LIMIT,
    WT_AVAILABLE_PROTOCOLS, WT_PROTOCOL, WT_UPGRADE_TOKEN,
};
use crate::events::{
    ConnectionEvent, Effect, H3Effect, QuicEffect, SessionEvent, StreamEvent, TlsEffect, UserEffect,
};
use crate::types::{
    ApplicationErrorCode, CommandError, CommandId, CommandResult, ConnectionError, ConnectionState,
    ConnectionTermination, H3Capsule, H3ErrorCode, H3Settings, Headers, SessionId, StreamId,
};
use crate::utilities;

fn create_client_connection(random_value: u64) -> Connection {
    Connection::new(
        Some("example.com".into()),
        ConnectionParameters {
            close_timeout: Duration::from_secs_f64(5.0),
            early_event_configuration: None,
            initial_max_data: 4 * 1024 * 1024,
            initial_max_streams_bidi: 10,
            initial_max_streams_uni: 10,
            max_pending_datagrams: 100,
            max_pending_streams: 10,
            max_sessions: 10,
            max_streams_bidi: 100,
            pending_datagram_ttl: None,
            session_receive_window: 4 * 1024 * 1024,
        },
        random_value,
    )
}

fn instant(seconds: f64) -> Instant {
    static ORIGIN: LazyLock<Instant> = LazyLock::new(Instant::now);

    *ORIGIN + Duration::from_secs_f64(seconds)
}

#[fixture]
fn fixture_client_connection() -> Connection {
    create_client_connection(0)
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
    vec![
        (
            Bytes::from_static(b":method"),
            Bytes::from_static(b"CONNECT"),
        ),
        (
            Bytes::from_static(b":protocol"),
            Bytes::from_static(b"webtransport-h3"),
        ),
        (Bytes::from_static(b":scheme"), Bytes::from_static(b"https")),
        (Bytes::from_static(b":path"), Bytes::from_static(b"/wt")),
        (
            Bytes::from_static(b":authority"),
            Bytes::from_static(b"example.com"),
        ),
    ]
}

#[fixture]
fn fixture_request_headers() -> Headers {
    vec![
        (
            Bytes::from_static(b":method"),
            Bytes::from_static(b"CONNECT"),
        ),
        (Bytes::from_static(b":scheme"), Bytes::from_static(b"https")),
        (
            Bytes::from_static(b":authority"),
            Bytes::from_static(b"example.com"),
        ),
        (Bytes::from_static(b":path"), Bytes::from_static(b"/")),
        (
            Bytes::from_static(b":protocol"),
            Bytes::from_static(WT_UPGRADE_TOKEN),
        ),
    ]
}

#[fixture]
fn fixture_server_connection() -> Connection {
    let mut connection = Connection::new(
        None,
        ConnectionParameters {
            close_timeout: Duration::from_secs_f64(5.0),
            early_event_configuration: Some(EarlyEventConfiguration::default()),
            initial_max_data: 4 * 1024 * 1024,
            initial_max_streams_bidi: 10,
            initial_max_streams_uni: 10,
            max_pending_datagrams: 100,
            max_pending_streams: 10,
            max_sessions: 10,
            max_streams_bidi: 100,
            pending_datagram_ttl: None,
            session_receive_window: 4 * 1024 * 1024,
        },
        0,
    );
    connection.peer_h3_datagram = 1;
    connection.peer_max_datagram_frame_size_received = true;

    connection
}

#[fixture]
fn fixture_server_settings() -> H3Settings {
    H3Settings {
        enable_connect_protocol: Some(1),
        h3_datagram: Some(1),
        wt_enabled: Some(1),
        ..Default::default()
    }
}

#[rstest]
fn test_accept_session_after_local_goaway_drains_session(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.local_goaway_sent = true;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(2.0),
        &mut h3_effects,
    );

    assert!(matches!(
        h3_effects.as_slice(),
        [
            ..,
            H3Effect::SendCapsule {
                capsule: H3Capsule::DrainSession,
                stream_id: StreamId(0),
                ..
            },
        ]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            ..,
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Draining,
                session_id: SessionId(0),
            }),
        ]
    ));
}

#[rstest]
fn test_accept_session_after_peer_goaway_drains_session(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.peer_goaway_received = true;

    let effects = fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(2.0),
        &mut Vec::new(),
    );

    assert!(matches!(
        effects.as_slice(),
        [
            ..,
            Effect::User(UserEffect::CompleteCommand {
                command_id: CommandId(100),
                ..
            }),
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Draining,
                session_id: SessionId(0),
            })
        ]
    ));
}

#[rstest]
fn test_accept_session_delegates(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );

    let effects = fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(2.0),
        &mut Vec::new(),
    );

    assert!(
        fixture_server_connection
            .sessions
            .contains_key(&SessionId(0))
    );
    assert!(effects.iter().any(|effect| matches!(
        effect,
        Effect::User(UserEffect::EmitSessionEvent {
            event: SessionEvent::Ready { .. },
            ..
        })
    )));
}

#[rstest]
fn test_accept_session_field_section_exceeding_peer_limit_failure(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.peer_max_field_section_size =
        Some(utilities::field_size(b":status", b"200"));
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    let headers = vec![(Bytes::from_static(b"server"), Bytes::from_static(b"test"))];

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        headers,
        None,
        instant(2.0),
        &mut h3_effects,
    );

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            command_id: CommandId(100),
            error: CommandError::Invalid,
            reason,
        })] if reason == "h3_headers validate exceeded"
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_accept_session_not_found(mut fixture_server_connection: Connection) {
    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.accept_session(
        SessionId(999),
        CommandId(100),
        vec![],
        None,
        instant(1.0),
        &mut h3_effects,
    );

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::ReturnCommand {
            command_id: CommandId(100)
        })]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_accept_session_with_wt_protocol(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    let mut headers = fixture_headers;
    headers.push((
        Bytes::from_static(WT_AVAILABLE_PROTOCOLS),
        Bytes::from_static(b"\"h3\""),
    ));
    fixture_server_connection.receive_headers(StreamId(0), headers, instant(1.0), &mut Vec::new());

    let effects = fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        Some("h3".into()),
        instant(2.0),
        &mut Vec::new(),
    );

    assert!(
        fixture_server_connection
            .sessions
            .contains_key(&SessionId(0))
    );
    assert!(effects.iter().any(|effect| matches!(
        effect,
        Effect::User(UserEffect::EmitSessionEvent {
            event: SessionEvent::Ready {
                wt_protocol: Some(protocol),
                ..
            },
            ..
        }) if protocol == "h3"
    )));
}

#[rstest]
fn test_accessors(mut fixture_server_connection: Connection) {
    assert!(!fixture_server_connection.is_client());
    assert!(fixture_server_connection.is_pre_connected());
    assert!(!fixture_server_connection.is_connected());

    fixture_server_connection.state = ConnectionState::Connected;

    assert!(!fixture_server_connection.is_pre_connected());
    assert!(fixture_server_connection.is_connected());
}

#[rstest]
fn test_cancel_create_session_command_fails_command(mut fixture_client_connection: Connection) {
    fixture_client_connection.state = ConnectionState::Connected;
    fixture_client_connection.create_session(
        CommandId(100),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_client_connection.handle_request_stream_blocked(CommandId(100));

    let effects = fixture_client_connection.cancel_create_session_command(CommandId(100));

    assert!(
        fixture_client_connection
            .blocked_create_session_command_ids
            .is_empty()
    );
    assert!(
        !fixture_client_connection
            .session_requests
            .contains_key(&CommandId(100))
    );
    assert_eq!(fixture_client_connection.state, ConnectionState::Connected);
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::FailCommand {
                command_id: CommandId(100),
                error: CommandError::Cancelled,
                reason,
            })
        ] if reason == "wt_session create failed"
    ));
}

#[rstest]
fn test_cancel_create_session_command_not_blocked(mut fixture_client_connection: Connection) {
    fixture_client_connection.state = ConnectionState::Connected;
    fixture_client_connection.create_session(
        CommandId(100),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut Vec::new(),
    );

    let effects = fixture_client_connection.cancel_create_session_command(CommandId(100));

    assert!(
        fixture_client_connection
            .session_requests
            .contains_key(&CommandId(100))
    );
    assert!(effects.is_empty());
}

#[rstest]
fn test_cancel_create_stream_command_delegates(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.5),
        &mut Vec::new(),
    );
    fixture_server_connection.create_stream(SessionId(0), CommandId(200), true, &mut Vec::new());
    fixture_server_connection.handle_stream_blocked(
        SessionId(0),
        CommandId(200),
        true,
        &mut Vec::new(),
    );

    let effects =
        fixture_server_connection.cancel_create_stream_command(SessionId(0), CommandId(200));

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            command_id: CommandId(200),
            error: CommandError::Cancelled,
            reason,
        })] if reason == "wt_stream create failed"
    ));
}

#[rstest]
fn test_cancel_create_stream_command_not_found(mut fixture_server_connection: Connection) {
    let effects =
        fixture_server_connection.cancel_create_stream_command(SessionId(999), CommandId(100));

    assert!(effects.is_empty());
}

#[rstest]
fn test_client_create_session_limit_excludes_terminated_session(
    mut fixture_client_connection: Connection,
) {
    fixture_client_connection.state = ConnectionState::Connected;
    fixture_client_connection.peer_initial_max_data = 100;
    fixture_client_connection.max_sessions = 2;
    fixture_client_connection.create_session(
        CommandId(100),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_client_connection.handle_request_stream_created(
        StreamId(0),
        CommandId(100),
        &mut Vec::new(),
    );
    fixture_client_connection.create_session(
        CommandId(101),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_client_connection.close_session(
        SessionId(0),
        CommandId(102),
        ApplicationErrorCode(0),
        None,
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_client_connection.create_session(
        CommandId(103),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut h3_effects,
    );

    assert!(
        !fixture_client_connection
            .sessions
            .contains_key(&SessionId(0))
    );
    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::StopRequestStream {
                error_code: ERR_WT_SESSION_GONE,
                stream_id: StreamId(0),
            },
            H3Effect::CreateRequestStream {
                command_id: CommandId(103)
            },
        ]
    ));
    assert!(effects.is_empty());
}

#[rstest]
fn test_client_create_session_limit_reached(mut fixture_client_connection: Connection) {
    fixture_client_connection.state = ConnectionState::Connected;
    fixture_client_connection.peer_initial_max_data = 100;
    fixture_client_connection.max_sessions = 1;
    fixture_client_connection.create_session(
        CommandId(100),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_client_connection.create_session(
        CommandId(101),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut h3_effects,
    );

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            error: CommandError::SessionTerminated { error: None },
            ..
        })]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_client_create_session_no_flow_control_limit_reached(
    mut fixture_client_connection: Connection,
) {
    fixture_client_connection.state = ConnectionState::Connected;
    fixture_client_connection.peer_initial_max_data = 0;
    fixture_client_connection.peer_initial_max_streams_bidi = 0;
    fixture_client_connection.peer_initial_max_streams_uni = 0;
    fixture_client_connection.create_session(
        CommandId(100),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_client_connection.create_session(
        CommandId(101),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut h3_effects,
    );

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            error: CommandError::SessionTerminated { error: None },
            ..
        })]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_client_create_session_peer_goaway_rejects(mut fixture_client_connection: Connection) {
    fixture_client_connection.state = ConnectionState::Connected;
    fixture_client_connection.peer_goaway_received = true;

    let mut h3_effects = Vec::new();
    let effects = fixture_client_connection.create_session(
        CommandId(100),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut h3_effects,
    );

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            error: CommandError::ConnectionTerminated { error: None },
            ..
        })]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_client_create_session_success(
    mut fixture_client_connection: Connection,
    fixture_request_headers: Headers,
) {
    fixture_client_connection.state = ConnectionState::Connected;
    let headers = vec![(
        Bytes::from_static(b"user-agent"),
        Bytes::from_static(b"test"),
    )];
    let mut expected_headers = fixture_request_headers;
    expected_headers.extend_from_slice(&headers);

    let mut h3_effects = Vec::new();
    let effects = fixture_client_connection.create_session(
        CommandId(100),
        headers,
        "/".into(),
        None,
        instant(1.0),
        &mut h3_effects,
    );

    assert_eq!(
        fixture_client_connection
            .session_requests
            .get(&CommandId(100))
            .map(|session_request| &session_request.headers),
        Some(&expected_headers)
    );
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::CreateRequestStream {
            command_id: CommandId(100)
        },]
    ));
    assert!(effects.is_empty());
}

#[rstest]
fn test_client_create_session_with_empty_wt_available_protocols(
    mut fixture_client_connection: Connection,
    fixture_request_headers: Headers,
) {
    fixture_client_connection.state = ConnectionState::Connected;

    let mut h3_effects = Vec::new();
    let effects = fixture_client_connection.create_session(
        CommandId(100),
        vec![],
        "/".into(),
        Some(vec![]),
        instant(1.0),
        &mut h3_effects,
    );

    assert!(matches!(
        fixture_client_connection.session_requests.get(&CommandId(100)),
        Some(SessionRequest {
            headers,
            wt_available_protocols: None,
            ..
        }) if *headers == fixture_request_headers
    ));
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::CreateRequestStream {
            command_id: CommandId(100)
        },]
    ));
    assert!(effects.is_empty());
}

#[rstest]
fn test_client_create_session_with_field_section_exceeding_peer_limit_failure(
    mut fixture_client_connection: Connection,
    fixture_request_headers: Headers,
) {
    fixture_client_connection.state = ConnectionState::Connected;
    let field_section_size: u64 = fixture_request_headers
        .iter()
        .map(|(key, value)| utilities::field_size(key, value))
        .sum();
    fixture_client_connection.peer_max_field_section_size = Some(field_section_size - 1);

    let mut h3_effects = Vec::new();
    let effects = fixture_client_connection.create_session(
        CommandId(100),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut h3_effects,
    );

    assert!(
        !fixture_client_connection
            .session_requests
            .contains_key(&CommandId(100))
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
        assert_eq!(reason, "h3_headers validate exceeded");
    }
}

#[rstest]
fn test_client_create_session_with_field_section_within_peer_limit_success(
    mut fixture_client_connection: Connection,
    fixture_request_headers: Headers,
) {
    fixture_client_connection.state = ConnectionState::Connected;
    let field_section_size: u64 = fixture_request_headers
        .iter()
        .map(|(key, value)| utilities::field_size(key, value))
        .sum();
    fixture_client_connection.peer_max_field_section_size = Some(field_section_size);

    let mut h3_effects = Vec::new();
    let effects = fixture_client_connection.create_session(
        CommandId(100),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut h3_effects,
    );

    assert!(
        fixture_client_connection
            .session_requests
            .contains_key(&CommandId(100))
    );
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::CreateRequestStream {
            command_id: CommandId(100)
        },]
    ));
    assert!(effects.is_empty());
}

#[rstest]
fn test_client_create_session_with_invalid_headers_failure(
    mut fixture_client_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_client_connection.state = ConnectionState::Connected;

    let effects = fixture_client_connection.create_session(
        CommandId(100),
        fixture_headers,
        "/".into(),
        None,
        instant(1.0),
        &mut Vec::new(),
    );

    assert!(
        !fixture_client_connection
            .session_requests
            .contains_key(&CommandId(100))
    );
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            error: CommandError::Invalid,
            ..
        })]
    ));

    if let [Effect::User(UserEffect::FailCommand { reason, .. })] = effects.as_slice() {
        assert_eq!(reason, "h3_headers validate invalid");
    }
}

#[rstest]
fn test_client_create_session_with_invalid_path_failure(mut fixture_client_connection: Connection) {
    fixture_client_connection.state = ConnectionState::Connected;
    let mut h3_effects = Vec::new();
    let effects = fixture_client_connection.create_session(
        CommandId(100),
        vec![],
        "/a b".into(),
        None,
        instant(1.0),
        &mut h3_effects,
    );

    assert!(
        !fixture_client_connection
            .session_requests
            .contains_key(&CommandId(100))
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
        assert_eq!(reason, "h3_headers validate invalid");
    }
}

#[rstest]
fn test_client_create_session_with_invalid_wt_available_protocols(
    mut fixture_client_connection: Connection,
) {
    fixture_client_connection.state = ConnectionState::Connected;
    let wt_available_protocols = Some(vec!["bad\nproto".into()]);

    let effects = fixture_client_connection.create_session(
        CommandId(100),
        vec![],
        "/".into(),
        wt_available_protocols,
        instant(1.0),
        &mut Vec::new(),
    );

    assert!(
        !fixture_client_connection
            .session_requests
            .contains_key(&CommandId(100))
    );
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            error: CommandError::Invalid,
            ..
        })]
    ));

    if let [Effect::User(UserEffect::FailCommand { reason, .. })] = effects.as_slice() {
        assert_eq!(reason, "wt_available_protocols encode invalid");
    }
}

#[rstest]
fn test_client_create_session_with_wt_available_protocols(
    mut fixture_client_connection: Connection,
) {
    fixture_client_connection.state = ConnectionState::Connected;
    let wt_available_protocols = Some(vec!["h3".into()]);

    let mut h3_effects = Vec::new();
    let effects = fixture_client_connection.create_session(
        CommandId(100),
        vec![],
        "/".into(),
        wt_available_protocols,
        instant(1.0),
        &mut h3_effects,
    );

    assert!(
        fixture_client_connection
            .session_requests
            .get(&CommandId(100))
            .and_then(|session_request| session_request.headers.last())
            .is_some_and(|(key, _)| key.as_ref() == WT_AVAILABLE_PROTOCOLS)
    );
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::CreateRequestStream {
            command_id: CommandId(100)
        },]
    ));
    assert!(effects.is_empty());
}

#[rstest]
#[case(ConnectionState::Connecting)]
#[case(ConnectionState::Handshaking)]
fn test_client_create_session_wrong_state(
    mut fixture_client_connection: Connection,
    #[case] state: ConnectionState,
) {
    fixture_client_connection.state = state;

    let mut h3_effects = Vec::new();
    let effects = fixture_client_connection.create_session(
        CommandId(100),
        vec![],
        "/".into(),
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
}

#[rstest]
fn test_client_receive_datagram_on_unknown_session_dropped(
    mut fixture_client_connection: Connection,
) {
    let effects = fixture_client_connection.receive_datagram(
        SessionId(0),
        Bytes::from_static(b"data"),
        instant(1.0),
        instant(1.0),
    );

    assert!(effects.is_empty());
    assert_eq!(fixture_client_connection.early_event_count, 0);
}

#[rstest]
#[case(200)]
#[case(204)]
fn test_client_receive_headers_accepts_session(
    mut fixture_client_connection: Connection,
    #[case] status_code: u16,
) {
    fixture_client_connection.state = ConnectionState::Connected;
    fixture_client_connection.create_session(
        CommandId(100),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_client_connection.handle_request_stream_created(
        StreamId(0),
        CommandId(100),
        &mut Vec::new(),
    );
    let response_headers = vec![(
        Bytes::from_static(b":status"),
        Bytes::from(status_code.to_string()),
    )];

    let mut h3_effects = Vec::new();
    let effects = fixture_client_connection.receive_headers(
        StreamId(0),
        response_headers.clone(),
        instant(2.0),
        &mut h3_effects,
    );

    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::ReceiveCapsule {
            stream_id: StreamId(0)
        },]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Ready {
                    response_headers: emitted_response_headers,
                    status_code: emitted_status_code,
                    ..
                },
                session_id: SessionId(0),
            }),
        ] if *emitted_response_headers == response_headers && *emitted_status_code == status_code
    ));
}

#[rstest]
fn test_client_receive_headers_after_local_goaway_drains_session(
    mut fixture_client_connection: Connection,
) {
    fixture_client_connection.state = ConnectionState::Connected;
    fixture_client_connection.create_session(
        CommandId(100),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_client_connection.handle_request_stream_created(
        StreamId(0),
        CommandId(100),
        &mut Vec::new(),
    );
    fixture_client_connection.local_goaway_sent = true;
    let response_headers = vec![(Bytes::from_static(b":status"), Bytes::from_static(b"200"))];

    let mut h3_effects = Vec::new();
    let effects = fixture_client_connection.receive_headers(
        StreamId(0),
        response_headers,
        instant(2.0),
        &mut h3_effects,
    );

    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::ReceiveCapsule {
                stream_id: StreamId(0)
            },
            H3Effect::SendCapsule {
                capsule: H3Capsule::DrainSession,
                stream_id: StreamId(0),
                ..
            },
        ]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Ready { .. },
                session_id: SessionId(0),
            }),
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Draining,
                session_id: SessionId(0),
            }),
        ]
    ));
}

#[rstest]
fn test_client_receive_headers_after_peer_goaway_drains_session(
    mut fixture_client_connection: Connection,
) {
    fixture_client_connection.state = ConnectionState::Connected;
    fixture_client_connection.create_session(
        CommandId(100),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_client_connection.handle_request_stream_created(
        StreamId(0),
        CommandId(100),
        &mut Vec::new(),
    );
    fixture_client_connection.peer_goaway_received = true;
    let response_headers = vec![(Bytes::from_static(b":status"), Bytes::from_static(b"200"))];

    let mut h3_effects = Vec::new();
    let effects = fixture_client_connection.receive_headers(
        StreamId(0),
        response_headers,
        instant(2.0),
        &mut h3_effects,
    );

    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::ReceiveCapsule {
            stream_id: StreamId(0)
        },]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Ready { .. },
                session_id: SessionId(0),
            }),
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Draining,
                session_id: SessionId(0),
            }),
        ]
    ));
}

#[rstest]
fn test_client_receive_headers_duplicate_wt_protocol_aborts_session(
    mut fixture_client_connection: Connection,
) {
    fixture_client_connection.state = ConnectionState::Connected;
    fixture_client_connection.create_session(
        CommandId(100),
        vec![],
        "/".into(),
        Some(vec!["h3".into()]),
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_client_connection.handle_request_stream_created(
        StreamId(0),
        CommandId(100),
        &mut Vec::new(),
    );

    let response_headers = vec![
        (Bytes::from_static(b":status"), Bytes::from_static(b"200")),
        (
            Bytes::from_static(WT_PROTOCOL),
            Bytes::from_static(b"\"h3\""),
        ),
        (
            Bytes::from_static(WT_PROTOCOL),
            Bytes::from_static(b"\"h3\""),
        ),
    ];
    let mut h3_effects = Vec::new();
    let effects = fixture_client_connection.receive_headers(
        StreamId(0),
        response_headers,
        instant(2.0),
        &mut h3_effects,
    );

    assert!(
        !fixture_client_connection
            .sessions
            .contains_key(&SessionId(0))
    );
    assert!(
        fixture_client_connection
            .accepted_session_ids
            .contains(&SessionId(0))
    );
    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::ResetRequestStream {
                error_code: ERR_WT_ALPN_ERROR,
                stream_id: StreamId(0),
            },
            H3Effect::StopRequestStream {
                error_code: ERR_WT_ALPN_ERROR,
                stream_id: StreamId(0),
            },
        ]
    ));
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::EmitSessionEvent {
            event: SessionEvent::Closed { .. },
            session_id: SessionId(0),
        })]
    ));
}

#[rstest]
fn test_client_receive_headers_missing_status_closes_session(
    mut fixture_client_connection: Connection,
) {
    fixture_client_connection.state = ConnectionState::Connected;
    fixture_client_connection.create_session(
        CommandId(100),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_client_connection.handle_request_stream_created(
        StreamId(0),
        CommandId(100),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_client_connection.receive_headers(
        StreamId(0),
        vec![],
        instant(2.0),
        &mut h3_effects,
    );

    assert!(
        !fixture_client_connection
            .sessions
            .contains_key(&SessionId(0))
    );
    assert!(fixture_client_connection.accepted_session_ids.is_empty());
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Closed { connection_error: None, error,  },
                session_id: SessionId(0),
            })
        ] if error.response_headers.as_ref().is_some_and(Vec::is_empty)
            && error.error_code.is_none()
            && error.reason.is_none()
            && error.status_code.is_none()
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_client_receive_headers_non_2xx_closes_session(mut fixture_client_connection: Connection) {
    fixture_client_connection.state = ConnectionState::Connected;
    fixture_client_connection.create_session(
        CommandId(100),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_client_connection.handle_request_stream_created(
        StreamId(0),
        CommandId(100),
        &mut Vec::new(),
    );

    let response_headers = vec![(Bytes::from_static(b":status"), Bytes::from_static(b"404"))];
    let mut h3_effects = Vec::new();
    let effects = fixture_client_connection.receive_headers(
        StreamId(0),
        response_headers.clone(),
        instant(2.0),
        &mut h3_effects,
    );

    assert!(
        !fixture_client_connection
            .sessions
            .contains_key(&SessionId(0))
    );
    assert!(fixture_client_connection.accepted_session_ids.is_empty());
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Closed { connection_error: None, error,  },
                session_id: SessionId(0),
            })
        ] if error.response_headers.as_ref() == Some(&response_headers)
            && error.error_code.is_none()
            && error.reason.is_none()
            && error.status_code == Some(404)
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_client_receive_headers_not_found(mut fixture_client_connection: Connection) {
    let mut h3_effects = Vec::new();
    let effects = fixture_client_connection.receive_headers(
        StreamId(0),
        vec![],
        instant(1.0),
        &mut h3_effects,
    );

    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_client_receive_headers_with_negotiated_protocol_success(
    mut fixture_client_connection: Connection,
) {
    fixture_client_connection.state = ConnectionState::Connected;
    fixture_client_connection.create_session(
        CommandId(100),
        vec![],
        "/".into(),
        Some(vec!["h3".into()]),
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_client_connection.handle_request_stream_created(
        StreamId(0),
        CommandId(100),
        &mut Vec::new(),
    );

    let response_headers = vec![
        (Bytes::from_static(b":status"), Bytes::from_static(b"200")),
        (
            Bytes::from_static(WT_PROTOCOL),
            Bytes::from_static(b"\"h3\""),
        ),
    ];
    let mut h3_effects = Vec::new();
    let effects = fixture_client_connection.receive_headers(
        StreamId(0),
        response_headers,
        instant(2.0),
        &mut h3_effects,
    );

    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::ReceiveCapsule {
            stream_id: StreamId(0)
        },]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Ready {
                    wt_protocol: Some(protocol),
                    ..
                },
                session_id: SessionId(0),
            }),
        ] if protocol == "h3"
    ));
}

#[rstest]
fn test_client_receive_stream_on_unknown_session_rejected(
    mut fixture_client_connection: Connection,
) {
    let mut h3_effects = Vec::new();
    let effects = fixture_client_connection.receive_stream(
        SessionId(0),
        StreamId(1),
        instant(1.0),
        &mut h3_effects,
    );

    assert_eq!(fixture_client_connection.early_event_count, 0);
    assert!(
        fixture_client_connection
            .early_streams_bidi_closed
            .is_empty()
    );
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
            })
        ]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
#[case::abort(ERR_H3_MESSAGE_ERROR, "wt_connection abort")]
#[case::close(H3ErrorCode(42), "wt_connection close")]
fn test_close_aborts_active_sessions_and_fails_session_requests(
    mut fixture_client_connection: Connection,
    #[case] error_code: H3ErrorCode,
    #[case] expected_reason: &str,
) {
    fixture_client_connection.state = ConnectionState::Connected;
    fixture_client_connection.peer_initial_max_data = 100;
    fixture_client_connection.create_session(
        CommandId(100),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_client_connection.handle_request_stream_created(
        StreamId(0),
        CommandId(100),
        &mut Vec::new(),
    );
    fixture_client_connection.create_session(
        CommandId(101),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_client_connection.close(
        Some(CommandId(102)),
        error_code,
        Some("bye".into()),
        &mut h3_effects,
    );

    assert_eq!(fixture_client_connection.state, ConnectionState::Closing);
    assert!(fixture_client_connection.sessions.is_empty());
    assert!(fixture_client_connection.session_requests.is_empty());
    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::ResetRequestStream {
                error_code: ERR_H3_REQUEST_CANCELLED,
                stream_id: StreamId(0),
            },
            H3Effect::StopRequestStream {
                error_code: ERR_H3_REQUEST_CANCELLED,
                stream_id: StreamId(0),
            },
        ]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Closed {
                    connection_error: Some(_),
                    ..
                },
                session_id: SessionId(0),
            }),
            Effect::User(UserEffect::FailCommand {
                command_id: CommandId(101),
                error: CommandError::ConnectionTerminated { error: Some(_) },
                reason: failure_reason,
            }),
            Effect::Quic(QuicEffect::CloseConnection {
                error_code: close_error_code,
                reason: Some(close_reason),
                timeout: None,
            }),
            Effect::User(UserEffect::CompleteCommand {
                command_id: CommandId(102),
                result: CommandResult::None,
            })
        ] if failure_reason == expected_reason
            && *close_error_code == error_code
            && close_reason == "bye"
    ));
}

#[rstest]
fn test_close_connection_lifecycle(mut fixture_server_connection: Connection) {
    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.close(
        Some(CommandId(100)),
        H3ErrorCode(42),
        Some("bye".into()),
        &mut h3_effects,
    );

    assert_eq!(fixture_server_connection.state, ConnectionState::Closing);
    assert!(matches!(
        fixture_server_connection.error.as_deref(),
        Some(ConnectionError {
            h3_error_code: Some(H3ErrorCode(42)),
            quic_error_code: None,
            reason: Some(reason),
            termination: ConnectionTermination::LocalClose,
        }) if reason == "bye"
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::CloseConnection { .. }),
            Effect::User(UserEffect::CompleteCommand { .. })
        ]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
#[case::closed(ConnectionState::Closed)]
#[case::connected(ConnectionState::Connected)]
#[case::handshaking(ConnectionState::Handshaking)]
fn test_close_error_code_above_varint_limit_fails(
    mut fixture_client_connection: Connection,
    #[case] state: ConnectionState,
) {
    fixture_client_connection.state = state;

    let mut h3_effects = Vec::new();
    let effects = fixture_client_connection.close(
        Some(CommandId(100)),
        H3ErrorCode(QUIC_VARINT_LIMIT + 1),
        None,
        &mut h3_effects,
    );

    assert_eq!(fixture_client_connection.state, state);
    assert!(fixture_client_connection.error.is_none());
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            command_id: CommandId(100),
            error: CommandError::Invalid,
            reason,
        })] if reason == "h3_error_code validate exceeded"
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_close_fails_session_requests_in_arrival_order(mut fixture_client_connection: Connection) {
    fixture_client_connection.state = ConnectionState::Connected;
    fixture_client_connection.peer_initial_max_data = 100;
    fixture_client_connection.create_session(
        CommandId(200),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_client_connection.create_session(
        CommandId(100),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut Vec::new(),
    );

    let effects = fixture_client_connection.close(None, ERR_H3_NO_ERROR, None, &mut Vec::new());

    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::FailCommand {
                command_id: CommandId(200),
                ..
            }),
            Effect::User(UserEffect::FailCommand {
                command_id: CommandId(100),
                ..
            }),
            Effect::Quic(QuicEffect::CloseConnection { .. }),
        ]
    ));
}

#[rstest]
fn test_close_idempotent_when_closing_or_closed(mut fixture_server_connection: Connection) {
    fixture_server_connection.state = ConnectionState::Closing;

    let mut h3_effects1 = Vec::new();
    let effects1 = fixture_server_connection.close(
        Some(CommandId(100)),
        H3ErrorCode(0),
        None,
        &mut h3_effects1,
    );

    assert!(matches!(
        effects1.as_slice(),
        [Effect::User(UserEffect::CompleteCommand { .. })]
    ));
    assert!(h3_effects1.is_empty());

    fixture_server_connection.state = ConnectionState::Closed;

    let mut h3_effects2 = Vec::new();
    let effects2 = fixture_server_connection.close(
        Some(CommandId(100)),
        H3ErrorCode(0),
        None,
        &mut h3_effects2,
    );

    assert!(matches!(
        effects2.as_slice(),
        [Effect::User(UserEffect::CompleteCommand { .. })]
    ));
    assert!(h3_effects2.is_empty());

    let mut h3_effects3 = Vec::new();
    let effects3 = fixture_server_connection.close(None, H3ErrorCode(0), None, &mut h3_effects3);

    assert!(effects3.is_empty());
    assert!(h3_effects3.is_empty());
}

#[rstest]
fn test_close_session_delegates(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );

    let effects = fixture_server_connection.close_session(
        SessionId(0),
        CommandId(100),
        ApplicationErrorCode(0),
        None,
        &mut Vec::new(),
    );

    assert!(
        !fixture_server_connection
            .sessions
            .contains_key(&SessionId(0))
    );
    assert!(!effects.is_empty());
}

#[rstest]
fn test_close_session_keeps_connection_after_last_session(
    mut fixture_client_connection: Connection,
) {
    let response_headers = vec![(Bytes::from_static(b":status"), Bytes::from_static(b"200"))];
    fixture_client_connection.state = ConnectionState::Connected;
    fixture_client_connection.peer_initial_max_data = 100;
    fixture_client_connection.create_session(
        CommandId(100),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_client_connection.handle_request_stream_created(
        StreamId(0),
        CommandId(100),
        &mut Vec::new(),
    );
    fixture_client_connection.receive_headers(
        StreamId(0),
        response_headers.clone(),
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_client_connection.create_session(
        CommandId(101),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_client_connection.handle_request_stream_created(
        StreamId(4),
        CommandId(101),
        &mut Vec::new(),
    );
    fixture_client_connection.receive_headers(
        StreamId(4),
        response_headers,
        instant(1.0),
        &mut Vec::new(),
    );

    let effects1 = fixture_client_connection.close_session(
        SessionId(0),
        CommandId(102),
        ApplicationErrorCode(0),
        None,
        &mut Vec::new(),
    );
    let effects2 = fixture_client_connection.close_session(
        SessionId(4),
        CommandId(103),
        ApplicationErrorCode(0),
        None,
        &mut Vec::new(),
    );
    let mut h3_effects3 = Vec::new();
    let effects3 = fixture_client_connection.handle_request_stream_closed(
        StreamId(0),
        None,
        instant(3.0),
        &mut h3_effects3,
    );
    let mut h3_effects4 = Vec::new();
    let effects4 = fixture_client_connection.handle_request_stream_closed(
        StreamId(4),
        None,
        instant(3.0),
        &mut h3_effects4,
    );

    assert_eq!(fixture_client_connection.state, ConnectionState::Connected);
    assert!(fixture_client_connection.sessions.is_empty());
    assert!(effects3.is_empty());
    assert!(h3_effects3.is_empty());
    assert!(effects4.is_empty());
    assert!(h3_effects4.is_empty());
    assert!(
        !effects1
            .iter()
            .chain(&effects2)
            .any(|effect| matches!(effect, Effect::Quic(QuicEffect::CloseConnection { .. })))
    );
}

#[rstest]
fn test_close_session_not_found(mut fixture_server_connection: Connection) {
    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.close_session(
        SessionId(999),
        CommandId(100),
        ApplicationErrorCode(0),
        None,
        &mut h3_effects,
    );

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::ReturnCommand {
            command_id: CommandId(100)
        })]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
#[case(1, ERR_H3_NO_ERROR)]
#[case(2, ERR_H3_GREASE)]
fn test_close_without_error_uses_selected_error_code(
    #[case] random_value: u64,
    #[case] expected_error_code: H3ErrorCode,
) {
    let mut connection = create_client_connection(random_value);

    let mut h3_effects = Vec::new();
    let effects = connection.close(None, ERR_H3_NO_ERROR, None, &mut h3_effects);

    assert!(matches!(
        connection.error.as_deref(),
        Some(ConnectionError {
            h3_error_code: Some(error_code),
            ..
        }) if *error_code == expected_error_code
    ));
    assert!(matches!(
        effects.as_slice(),
        [Effect::Quic(QuicEffect::CloseConnection { error_code, .. })]
            if *error_code == expected_error_code
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_connection_initialization(fixture_server_connection: Connection) {
    let connection = fixture_server_connection;

    assert!(!connection.is_client());
    assert_eq!(connection.state, ConnectionState::Handshaking);
    assert!(connection.sessions.is_empty());
}

#[rstest]
fn test_create_session_server_failure(mut fixture_server_connection: Connection) {
    fixture_server_connection.state = ConnectionState::Connected;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.create_session(
        CommandId(100),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut h3_effects,
    );

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            command_id: CommandId(100),
            error: CommandError::Invalid,
            reason,
        })] if reason == "wt_connection validate invalid"
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_create_session_server_wrong_state(mut fixture_server_connection: Connection) {
    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.create_session(
        CommandId(100),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut h3_effects,
    );

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            command_id: CommandId(100),
            error: CommandError::Invalid,
            reason,
        })] if reason == "wt_connection validate failed"
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
#[case(ConnectionState::Closed)]
#[case(ConnectionState::Closing)]
fn test_create_session_terminated(
    mut fixture_server_connection: Connection,
    fixture_connection_error: Arc<ConnectionError>,
    #[case] state: ConnectionState,
) {
    fixture_server_connection.error = Some(fixture_connection_error);
    fixture_server_connection.state = state;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.create_session(
        CommandId(100),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut h3_effects,
    );

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            command_id: CommandId(100),
            error: CommandError::ConnectionTerminated { error: Some(error) },
            reason,
        })] if error.termination == ConnectionTermination::IdleTimeout
            && reason == "wt_connection validate failed"
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_create_stream_delegates(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.peer_initial_max_streams_bidi = 100;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.5),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.create_stream(
        SessionId(0),
        CommandId(101),
        false,
        &mut h3_effects,
    );

    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::CreateWebTransportStream { .. },]
    ));
    assert!(effects.is_empty());
}

#[rstest]
fn test_create_stream_not_found(mut fixture_server_connection: Connection) {
    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.create_stream(
        SessionId(999),
        CommandId(100),
        false,
        &mut h3_effects,
    );

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::ReturnCommand {
            command_id: CommandId(100)
        })]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_drain(mut fixture_server_connection: Connection) {
    fixture_server_connection.state = ConnectionState::Connected;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.drain(CommandId(100), instant(1.0), &mut h3_effects);

    assert!(fixture_server_connection.local_goaway_sent);
    assert!(matches!(h3_effects.as_slice(), [H3Effect::SendGoaway,]));
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::CompleteCommand { .. }),]
    ));
}

#[rstest]
fn test_drain_drains_sessions(mut fixture_server_connection: Connection, fixture_headers: Headers) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.5),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.drain(CommandId(101), instant(2.0), &mut h3_effects);

    assert!(matches!(h3_effects.first(), Some(H3Effect::SendGoaway)));
    assert!(h3_effects.iter().any(|effect| matches!(
        effect,
        H3Effect::SendCapsule {
            capsule: H3Capsule::DrainSession,
            stream_id: StreamId(0),
            ..
        }
    )));
    assert!(matches!(
        effects.last(),
        Some(Effect::User(UserEffect::CompleteCommand {
            command_id: CommandId(101),
            ..
        }))
    ));
}

#[rstest]
fn test_drain_goaway_already_sent(mut fixture_server_connection: Connection) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.local_goaway_sent = true;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.drain(CommandId(100), instant(1.0), &mut h3_effects);

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::CompleteCommand {
            command_id: CommandId(100),
            ..
        })]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_drain_rejects_early_events(mut fixture_server_connection: Connection) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_datagram(
        SessionId(4),
        Bytes::from_static(b"early"),
        instant(0.5),
        instant(0.5),
    );
    fixture_server_connection.receive_stream(
        SessionId(4),
        StreamId(12),
        instant(0.5),
        &mut Vec::new(),
    );
    fixture_server_connection.receive_stream(
        SessionId(8),
        StreamId(10),
        instant(0.5),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.drain(CommandId(100), instant(1.0), &mut h3_effects);

    assert_eq!(fixture_server_connection.early_event_count, 0);
    assert!(fixture_server_connection.early_event_buffer.is_empty());
    assert!(matches!(h3_effects.as_slice(), [H3Effect::SendGoaway,]));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::ResetStream {
                error_code: ERR_WT_BUFFERED_STREAM_REJECTED,
                stream_id: StreamId(12),
            }),
            Effect::Quic(QuicEffect::StopStream {
                error_code: ERR_WT_BUFFERED_STREAM_REJECTED,
                stream_id: StreamId(12),
            }),
            Effect::Quic(QuicEffect::StopStream {
                error_code: ERR_WT_BUFFERED_STREAM_REJECTED,
                stream_id: StreamId(10),
            }),
            Effect::User(UserEffect::CompleteCommand {
                command_id: CommandId(100),
                ..
            }),
        ]
    ));
}

#[rstest]
fn test_drain_session_delegates(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.5),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects =
        fixture_server_connection.drain_session(SessionId(0), CommandId(101), &mut h3_effects);

    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::SendCapsule {
            capsule: H3Capsule::DrainSession,
            stream_id: StreamId(0),
            ..
        },]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Draining,
                session_id: SessionId(0),
            }),
            Effect::User(UserEffect::CompleteCommand {
                command_id: CommandId(101),
                ..
            }),
        ]
    ));
}

#[rstest]
fn test_drain_session_not_found(mut fixture_server_connection: Connection) {
    let mut h3_effects = Vec::new();
    let effects =
        fixture_server_connection.drain_session(SessionId(999), CommandId(100), &mut h3_effects);

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::ReturnCommand {
            command_id: CommandId(100)
        })]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
#[case(ConnectionState::Closed)]
#[case(ConnectionState::Closing)]
fn test_drain_terminated(
    mut fixture_server_connection: Connection,
    fixture_connection_error: Arc<ConnectionError>,
    #[case] state: ConnectionState,
) {
    fixture_server_connection.error = Some(fixture_connection_error);
    fixture_server_connection.state = state;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.drain(CommandId(100), instant(1.0), &mut h3_effects);

    assert!(!fixture_server_connection.local_goaway_sent);
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            command_id: CommandId(100),
            error: CommandError::ConnectionTerminated { error: Some(error) },
            reason,
        })] if error.termination == ConnectionTermination::IdleTimeout
            && reason == "wt_connection validate failed"
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
#[case(ConnectionState::Connecting)]
#[case(ConnectionState::Handshaking)]
fn test_drain_when_not_connected(
    mut fixture_server_connection: Connection,
    #[case] state: ConnectionState,
) {
    fixture_server_connection.state = state;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.drain(CommandId(100), instant(1.0), &mut h3_effects);

    assert!(!fixture_server_connection.local_goaway_sent);
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            command_id: CommandId(100),
            error: CommandError::Invalid,
            reason,
        })] if reason == "wt_connection validate failed"
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_early_buffer_global_limit(mut fixture_server_connection: Connection) {
    fixture_server_connection.state = ConnectionState::Connected;
    for stream_id in 0..10 {
        for _ in 0..100 {
            fixture_server_connection.receive_datagram(
                SessionId(stream_id),
                Bytes::from_static(b"d"),
                instant(1.0),
                instant(1.0),
            );
        }
    }
    assert_eq!(fixture_server_connection.early_event_count, 1000);

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_stream(
        SessionId(100),
        StreamId(4),
        instant(2.0),
        &mut h3_effects,
    );

    assert_eq!(fixture_server_connection.early_event_count, 1000);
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
            })
        ]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
#[case(ConnectionState::Closing)]
#[case(ConnectionState::Connected)]
#[case(ConnectionState::Connecting)]
#[case(ConnectionState::Handshaking)]
fn test_get_diagnostics(mut fixture_server_connection: Connection, #[case] state: ConnectionState) {
    fixture_server_connection.state = state;

    let effects = fixture_server_connection.get_diagnostics(CommandId(100));

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::CompleteCommand {
            result: CommandResult::ConnectionDiagnostics(diagnostics),
            ..
        })] if diagnostics.peer_enable_connect_protocol == 0
            && diagnostics.peer_h3_datagram == 1
            && diagnostics.peer_max_datagram_frame_size_received
            && diagnostics.peer_wt_enabled == 0
            && diagnostics.state == state
    ));
}

#[rstest]
fn test_get_diagnostics_reports_error(
    mut fixture_server_connection: Connection,
    fixture_connection_error: Arc<ConnectionError>,
) {
    fixture_server_connection.error = Some(fixture_connection_error);
    fixture_server_connection.state = ConnectionState::Closing;

    let effects = fixture_server_connection.get_diagnostics(CommandId(100));

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::CompleteCommand {
            result: CommandResult::ConnectionDiagnostics(diagnostics),
            ..
        })] if diagnostics
            .error
            .as_ref()
            .is_some_and(|error| error.termination == ConnectionTermination::IdleTimeout)
    ));
}

#[rstest]
fn test_get_diagnostics_wrong_state(
    mut fixture_server_connection: Connection,
    fixture_connection_error: Arc<ConnectionError>,
) {
    fixture_server_connection.error = Some(fixture_connection_error);
    fixture_server_connection.state = ConnectionState::Closed;

    let effects = fixture_server_connection.get_diagnostics(CommandId(100));

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            command_id: CommandId(100),
            error: CommandError::ConnectionTerminated { error: Some(error) },
            reason,
        })] if error.termination == ConnectionTermination::IdleTimeout
            && reason == "wt_connection validate failed"
    ));
}

#[rstest]
fn test_get_keying_material_delegates(mut fixture_client_connection: Connection) {
    fixture_client_connection.state = ConnectionState::Connected;
    fixture_client_connection.create_session(
        CommandId(100),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_client_connection.handle_request_stream_created(
        StreamId(0),
        CommandId(100),
        &mut Vec::new(),
    );
    let response_headers = vec![(Bytes::from_static(b":status"), Bytes::from_static(b"200"))];
    fixture_client_connection.receive_headers(
        StreamId(0),
        response_headers,
        instant(2.0),
        &mut Vec::new(),
    );

    let effects = fixture_client_connection.get_keying_material(
        SessionId(0),
        CommandId(101),
        "label",
        &[1, 2, 3],
        32,
    );

    assert!(matches!(
        effects.as_slice(),
        [Effect::Tls(TlsEffect::GetKeyingMaterial { .. })]
    ));
}

#[rstest]
fn test_get_keying_material_not_found(fixture_server_connection: Connection) {
    let effects = fixture_server_connection.get_keying_material(
        SessionId(999),
        CommandId(100),
        "label",
        &[1, 2, 3],
        32,
    );

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::ReturnCommand {
            command_id: CommandId(100)
        })]
    ));
}

#[rstest]
fn test_get_max_datagram_size_delegates(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.get_max_datagram_size(
        SessionId(0),
        CommandId(100),
        &mut h3_effects,
    );

    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::GetMaxDatagramSize {
            command_id: CommandId(100),
            session_id: SessionId(0),
        },]
    ));
    assert!(effects.is_empty());
}

#[rstest]
fn test_get_max_datagram_size_not_found(fixture_server_connection: Connection) {
    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.get_max_datagram_size(
        SessionId(999),
        CommandId(100),
        &mut h3_effects,
    );

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::ReturnCommand {
            command_id: CommandId(100)
        })]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
#[case(ConnectionState::Connected)]
#[case(ConnectionState::Connecting)]
fn test_get_peer_certificates(
    mut fixture_client_connection: Connection,
    #[case] state: ConnectionState,
) {
    fixture_client_connection.state = state;

    let effects = fixture_client_connection.get_peer_certificates(CommandId(100));

    assert!(matches!(
        effects.as_slice(),
        [Effect::Tls(TlsEffect::GetPeerCertificates {
            command_id: CommandId(100)
        })]
    ));
}

#[rstest]
#[case(ConnectionState::Closed)]
#[case(ConnectionState::Closing)]
fn test_get_peer_certificates_terminated(
    mut fixture_client_connection: Connection,
    fixture_connection_error: Arc<ConnectionError>,
    #[case] state: ConnectionState,
) {
    fixture_client_connection.error = Some(fixture_connection_error);
    fixture_client_connection.state = state;

    let effects = fixture_client_connection.get_peer_certificates(CommandId(100));

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            command_id: CommandId(100),
            error: CommandError::ConnectionTerminated { error: Some(error) },
            reason,
        })] if error.termination == ConnectionTermination::IdleTimeout
            && reason == "wt_connection validate failed"
    ));
}

#[rstest]
fn test_get_peer_certificates_wrong_state(fixture_client_connection: Connection) {
    let effects = fixture_client_connection.get_peer_certificates(CommandId(100));

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            command_id: CommandId(100),
            error: CommandError::Invalid,
            reason,
        })] if reason == "wt_connection validate failed"
    ));
}

#[rstest]
#[case(ConnectionState::Connected)]
#[case(ConnectionState::Connecting)]
#[case(ConnectionState::Handshaking)]
fn test_get_remote_address(
    mut fixture_client_connection: Connection,
    #[case] state: ConnectionState,
) {
    fixture_client_connection.state = state;

    let effects = fixture_client_connection.get_remote_address(CommandId(100));

    assert!(matches!(
        effects.as_slice(),
        [Effect::Quic(QuicEffect::GetRemoteAddress {
            command_id: CommandId(100)
        })]
    ));
}

#[rstest]
#[case(ConnectionState::Closed)]
#[case(ConnectionState::Closing)]
fn test_get_remote_address_terminated(
    mut fixture_client_connection: Connection,
    fixture_connection_error: Arc<ConnectionError>,
    #[case] state: ConnectionState,
) {
    fixture_client_connection.error = Some(fixture_connection_error);
    fixture_client_connection.state = state;

    let effects = fixture_client_connection.get_remote_address(CommandId(100));

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            command_id: CommandId(100),
            error: CommandError::ConnectionTerminated { error: Some(error) },
            reason,
        })] if error.termination == ConnectionTermination::IdleTimeout
            && reason == "wt_connection validate failed"
    ));
}

#[rstest]
fn test_get_session_diagnostics(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );

    let effects = fixture_server_connection.get_session_diagnostics(SessionId(0), CommandId(100));

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::CompleteCommand {
            result: CommandResult::SessionDiagnostics(_),
            ..
        })]
    ));
}

#[rstest]
fn test_get_session_diagnostics_not_found(fixture_server_connection: Connection) {
    let effects = fixture_server_connection.get_session_diagnostics(SessionId(999), CommandId(100));

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::ReturnCommand {
            command_id: CommandId(100)
        })]
    ));
}

#[rstest]
fn test_get_stream_diagnostics(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.create_stream(SessionId(0), CommandId(101), false, &mut Vec::new());
    fixture_server_connection.handle_stream_created(
        SessionId(0),
        StreamId(1),
        CommandId(101),
        false,
        instant(2.0),
        &mut Vec::new(),
    );

    let effects = fixture_server_connection.get_stream_diagnostics(StreamId(1), CommandId(100));

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::CompleteCommand {
            result: CommandResult::StreamDiagnostics(_),
            ..
        })]
    ));
}

#[rstest]
fn test_get_stream_diagnostics_not_found(fixture_server_connection: Connection) {
    let effects = fixture_server_connection.get_stream_diagnostics(StreamId(4), CommandId(100));

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::ReturnCommand {
            command_id: CommandId(100)
        })]
    ));
}

#[rstest]
fn test_handle_closed_cleans_up(
    mut fixture_server_connection: Connection,
    fixture_connection_error: Arc<ConnectionError>,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.handle_closed(
        &fixture_connection_error,
        instant(2.0),
        &mut h3_effects,
    );

    assert_eq!(fixture_server_connection.state, ConnectionState::Closed);
    assert!(fixture_server_connection.sessions.is_empty());
    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::ResetRequestStream {
                error_code: ERR_H3_REQUEST_CANCELLED,
                stream_id: StreamId(0),
            },
            H3Effect::StopRequestStream {
                error_code: ERR_H3_REQUEST_CANCELLED,
                stream_id: StreamId(0),
            },
        ]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Closed { connection_error: Some(_), error,  },
                session_id: SessionId(0),
            }),
            Effect::User(UserEffect::EmitConnectionEvent {
                event: ConnectionEvent::Closed {
                    error: connection_error,
                },
            }),
        ] if error.error_code.is_none()
            && error.reason.is_none()
            && connection_error.termination == ConnectionTermination::IdleTimeout
    ));
}

#[rstest]
fn test_handle_closed_discards_pending_headers(
    mut fixture_server_connection: Connection,
    fixture_connection_error: Arc<ConnectionError>,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connecting;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.handle_closed(
        &fixture_connection_error,
        instant(2.0),
        &mut h3_effects,
    );

    assert!(fixture_server_connection.pending_headers.is_empty());
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::EmitConnectionEvent {
            event: ConnectionEvent::Closed { .. },
        })]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
#[case::h3_error(Some(ERR_H3_MESSAGE_ERROR), "wt_connection abort")]
#[case::no_error(Some(ERR_H3_NO_ERROR), "wt_connection close")]
#[case::quic_error(None, "wt_connection abort")]
fn test_handle_closed_fails_create_session_commands(
    mut fixture_client_connection: Connection,
    #[case] h3_error_code: Option<H3ErrorCode>,
    #[case] expected_reason: &str,
) {
    fixture_client_connection.state = ConnectionState::Connected;
    fixture_client_connection.create_session(
        CommandId(100),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut Vec::new(),
    );
    let error = Arc::new(ConnectionError {
        h3_error_code,
        quic_error_code: None,
        reason: None,
        termination: ConnectionTermination::PeerClose,
    });

    let effects = fixture_client_connection.handle_closed(&error, instant(2.0), &mut Vec::new());

    assert!(fixture_client_connection.session_requests.is_empty());
    assert!(matches!(
        effects.last(),
        Some(Effect::User(UserEffect::FailCommand {
            command_id: CommandId(100),
            error: CommandError::ConnectionTerminated { error: Some(_) },
            reason,
        })) if reason == expected_reason
    ));
}

#[rstest]
fn test_handle_closed_idempotent(
    mut fixture_server_connection: Connection,
    fixture_connection_error: Arc<ConnectionError>,
) {
    fixture_server_connection.state = ConnectionState::Closed;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.handle_closed(
        &fixture_connection_error,
        instant(1.0),
        &mut h3_effects,
    );

    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_handle_closed_rejects_early_events(
    mut fixture_server_connection: Connection,
    fixture_connection_error: Arc<ConnectionError>,
) {
    fixture_server_connection.receive_datagram(
        SessionId(4),
        Bytes::from_static(b"early"),
        instant(0.5),
        instant(0.5),
    );
    fixture_server_connection.receive_stream(
        SessionId(4),
        StreamId(12),
        instant(0.5),
        &mut Vec::new(),
    );
    fixture_server_connection.receive_stream(
        SessionId(8),
        StreamId(10),
        instant(0.5),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.handle_closed(
        &fixture_connection_error,
        instant(1.0),
        &mut h3_effects,
    );

    assert_eq!(fixture_server_connection.early_event_count, 0);
    assert!(fixture_server_connection.early_event_buffer.is_empty());
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::ResetStream {
                error_code: ERR_WT_BUFFERED_STREAM_REJECTED,
                stream_id: StreamId(12),
            }),
            Effect::Quic(QuicEffect::StopStream {
                error_code: ERR_WT_BUFFERED_STREAM_REJECTED,
                stream_id: StreamId(12),
            }),
            Effect::Quic(QuicEffect::StopStream {
                error_code: ERR_WT_BUFFERED_STREAM_REJECTED,
                stream_id: StreamId(10),
            }),
            Effect::User(UserEffect::EmitConnectionEvent {
                event: ConnectionEvent::Closed { .. },
            })
        ]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_handle_closed_when_closing_records_termination(mut fixture_server_connection: Connection) {
    fixture_server_connection.close(
        None,
        H3ErrorCode(999),
        Some("app close".into()),
        &mut Vec::new(),
    );
    let error = Arc::new(ConnectionError {
        h3_error_code: Some(H3ErrorCode(0)),
        quic_error_code: None,
        reason: Some("closed by peer".into()),
        termination: ConnectionTermination::PeerClose,
    });

    let effects = fixture_server_connection.handle_closed(&error, instant(2.0), &mut Vec::new());

    assert_eq!(fixture_server_connection.state, ConnectionState::Closed);
    assert!(matches!(
        fixture_server_connection.error.as_deref(),
        Some(ConnectionError {
            termination: ConnectionTermination::PeerClose,
            ..
        })
    ));
    assert!(matches!(
        effects.last(),
        Some(Effect::User(UserEffect::EmitConnectionEvent {
            event: ConnectionEvent::Closed { error },
        })) if error.h3_error_code == Some(H3ErrorCode(0))
            && error.quic_error_code.is_none()
            && error.reason.as_deref() == Some("closed by peer")
            && error.termination == ConnectionTermination::PeerClose
    ));
}

#[rstest]
fn test_handle_early_stream_closed_limit_reached(mut fixture_server_connection: Connection) {
    fixture_server_connection.max_streams_bidi = 1;

    fixture_server_connection.handle_early_stream_closed(SessionId(0), StreamId(4));
    fixture_server_connection.handle_early_stream_closed(SessionId(4), StreamId(8));
    fixture_server_connection.handle_early_stream_closed(SessionId(0), StreamId(12));

    assert_eq!(
        fixture_server_connection
            .early_streams_bidi_closed
            .get(&SessionId(0)),
        Some(&2)
    );
    assert!(
        !fixture_server_connection
            .early_streams_bidi_closed
            .contains_key(&SessionId(4))
    );
}

#[rstest]
fn test_handle_established_client_from_handshaking(
    mut fixture_client_connection: Connection,
    fixture_server_settings: H3Settings,
) {
    assert_eq!(
        fixture_client_connection.state,
        ConnectionState::Handshaking
    );
    fixture_client_connection.receive_settings(
        &fixture_server_settings,
        instant(0.5),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_client_connection.handle_established(true, instant(1.0), &mut h3_effects);

    assert_eq!(fixture_client_connection.state, ConnectionState::Connected);
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::EmitConnectionEvent {
            event: ConnectionEvent::Established,
        })]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_handle_established_client_requirements_not_met_closes(
    mut fixture_client_connection: Connection,
    fixture_server_settings: H3Settings,
) {
    fixture_client_connection.receive_settings(
        &fixture_server_settings,
        instant(0.5),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects =
        fixture_client_connection.handle_established(false, instant(1.0), &mut h3_effects);

    assert_eq!(fixture_client_connection.state, ConnectionState::Closing);
    assert!(matches!(
        fixture_client_connection.error.as_deref(),
        Some(ConnectionError {
            h3_error_code: Some(ERR_WT_REQUIREMENTS_NOT_MET),
            ..
        })
    ));
    assert!(matches!(
        effects.as_slice(),
        [Effect::Quic(QuicEffect::CloseConnection {
            error_code: ERR_WT_REQUIREMENTS_NOT_MET,
            reason: Some(reason),
            timeout: None,
        })] if reason == "wt_connection validate invalid"
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_handle_established_client_waits_for_settings(mut fixture_client_connection: Connection) {
    assert_eq!(
        fixture_client_connection.state,
        ConnectionState::Handshaking
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_client_connection.handle_established(true, instant(1.0), &mut h3_effects);

    assert!(fixture_client_connection.peer_max_datagram_frame_size_received);
    assert_eq!(fixture_client_connection.state, ConnectionState::Connecting);
    assert!(!fixture_client_connection.is_connected());
    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_handle_established_wrong_state(mut fixture_server_connection: Connection) {
    fixture_server_connection.state = ConnectionState::Closed;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.handle_established(true, instant(1.0), &mut h3_effects);

    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_handle_request_stream_blocked_after_goaway_fails(
    mut fixture_client_connection: Connection,
) {
    fixture_client_connection.state = ConnectionState::Connected;
    fixture_client_connection.create_session(
        CommandId(100),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_client_connection.peer_goaway_received = true;

    let effects = fixture_client_connection.handle_request_stream_blocked(CommandId(100));

    assert!(
        fixture_client_connection
            .blocked_create_session_command_ids
            .is_empty()
    );
    assert!(
        !fixture_client_connection
            .session_requests
            .contains_key(&CommandId(100))
    );
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::FailCommand {
                command_id: CommandId(100),
                error: CommandError::ConnectionTerminated { error: None },
                reason,
            })
        ] if reason == "wt_connection validate failed"
    ));
}

#[rstest]
fn test_handle_request_stream_closed(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.5),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.handle_request_stream_closed(
        StreamId(0),
        None,
        instant(2.0),
        &mut h3_effects,
    );

    assert!(
        !fixture_server_connection
            .sessions
            .contains_key(&SessionId(0))
    );
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::CloseRequestStream {
            stream_id: StreamId(0)
        },]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Closed { error, .. },
                session_id: SessionId(0),
            }),
        ] if error.error_code == Some(ApplicationErrorCode(0))
    ));
}

#[rstest]
fn test_handle_request_stream_closed_discards_closed_early_streams(
    mut fixture_server_connection: Connection,
) {
    fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(4),
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(2),
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.prune_early_events(instant(10.0));

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.handle_request_stream_closed(
        StreamId(0),
        Some(ERR_H3_REQUEST_REJECTED),
        instant(11.0),
        &mut h3_effects,
    );

    assert!(
        fixture_server_connection
            .early_streams_bidi_closed
            .is_empty()
    );
    assert!(
        fixture_server_connection
            .early_streams_uni_closed
            .is_empty()
    );
    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_handle_request_stream_closed_not_found(mut fixture_server_connection: Connection) {
    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.handle_request_stream_closed(
        StreamId(999),
        None,
        instant(1.0),
        &mut h3_effects,
    );

    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_handle_request_stream_closed_rejects_early_events(
    mut fixture_server_connection: Connection,
) {
    fixture_server_connection.receive_datagram(
        SessionId(0),
        Bytes::from_static(b"early"),
        instant(0.5),
        instant(0.5),
    );
    fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(4),
        instant(0.5),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.handle_request_stream_closed(
        StreamId(0),
        Some(ERR_H3_REQUEST_REJECTED),
        instant(1.0),
        &mut h3_effects,
    );
    let mut h3_stream_effects = Vec::new();
    let stream_effects = fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(8),
        instant(1.5),
        &mut h3_stream_effects,
    );

    assert_eq!(fixture_server_connection.early_event_count, 0);
    assert!(fixture_server_connection.early_event_buffer.is_empty());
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
            })
        ]
    ));
    assert!(h3_effects.is_empty());
    assert!(matches!(
        stream_effects.as_slice(),
        [
            Effect::Quic(QuicEffect::ResetStream {
                error_code: ERR_WT_BUFFERED_STREAM_REJECTED,
                stream_id: StreamId(8),
            }),
            Effect::Quic(QuicEffect::StopStream {
                error_code: ERR_WT_BUFFERED_STREAM_REJECTED,
                stream_id: StreamId(8),
            })
        ]
    ));
    assert!(h3_stream_effects.is_empty());
}

#[rstest]
fn test_handle_request_stream_closed_removes_session_streams(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_settings(
        &H3Settings {
            wt_initial_max_data: Some(4 * 1024 * 1024),
            wt_initial_max_streams_bidi: Some(10),
            wt_initial_max_streams_uni: Some(10),
            ..Default::default()
        },
        instant(0.5),
        &mut Vec::new(),
    );
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers.clone(),
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.5),
        &mut Vec::new(),
    );
    fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(4),
        instant(2.0),
        &mut Vec::new(),
    );
    fixture_server_connection.receive_headers(
        StreamId(8),
        fixture_headers,
        instant(2.5),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(8),
        CommandId(101),
        vec![],
        None,
        instant(3.0),
        &mut Vec::new(),
    );
    fixture_server_connection.receive_stream(
        SessionId(8),
        StreamId(12),
        instant(3.5),
        &mut Vec::new(),
    );
    fixture_server_connection.close_session(
        SessionId(0),
        CommandId(102),
        ApplicationErrorCode(0),
        None,
        &mut Vec::new(),
    );

    fixture_server_connection.handle_request_stream_closed(
        StreamId(0),
        None,
        instant(4.5),
        &mut Vec::new(),
    );

    assert!(
        !fixture_server_connection
            .sessions
            .contains_key(&SessionId(0))
    );
    assert!(
        fixture_server_connection
            .sessions
            .contains_key(&SessionId(8))
    );
    assert!(!fixture_server_connection.has_stream(StreamId(4)));
    assert_eq!(
        fixture_server_connection
            .stream_session_ids
            .get(&StreamId(12)),
        Some(&SessionId(8))
    );
}

#[rstest]
fn test_handle_request_stream_created(
    mut fixture_client_connection: Connection,
    fixture_request_headers: Headers,
) {
    fixture_client_connection.state = ConnectionState::Connected;
    let headers = vec![(
        Bytes::from_static(b"user-agent"),
        Bytes::from_static(b"test"),
    )];
    let wt_available_protocols = Some(vec!["h3".into()]);
    let mut expected_headers = fixture_request_headers;
    expected_headers.extend_from_slice(&headers);
    expected_headers.push((
        Bytes::from_static(WT_AVAILABLE_PROTOCOLS),
        Bytes::from_static(b"\"h3\""),
    ));
    fixture_client_connection.create_session(
        CommandId(100),
        headers,
        "/".into(),
        wt_available_protocols.clone(),
        instant(1.0),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_client_connection.handle_request_stream_created(
        StreamId(0),
        CommandId(100),
        &mut h3_effects,
    );

    assert!(
        !fixture_client_connection
            .session_requests
            .contains_key(&CommandId(100))
    );
    assert!(
        fixture_client_connection
            .sessions
            .contains_key(&SessionId(0))
    );
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::SendHeaders {
            end_stream: false,
            headers: sent_headers,
            stream_id: StreamId(0),
        }] if *sent_headers == expected_headers
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Pending {
                    headers: emitted_headers,
                    path,
                    wt_available_protocols: emitted_wt_available_protocols,
                },
                session_id: SessionId(0),
            }),
            Effect::User(UserEffect::CompleteCommand {
                command_id: CommandId(100),
                result: CommandResult::SessionId(SessionId(0)),
            })
        ] if path == "/"
            && *emitted_headers == expected_headers
            && *emitted_wt_available_protocols == wt_available_protocols
    ));
}

#[rstest]
fn test_handle_request_stream_created_not_found(mut fixture_client_connection: Connection) {
    let mut h3_effects = Vec::new();
    let effects = fixture_client_connection.handle_request_stream_created(
        StreamId(0),
        CommandId(100),
        &mut h3_effects,
    );

    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
    assert!(fixture_client_connection.sessions.is_empty());
}

#[rstest]
fn test_handle_request_stream_created_replenishes_data_credit(
    mut fixture_client_connection: Connection,
) {
    fixture_client_connection.state = ConnectionState::Connected;
    fixture_client_connection.initial_max_data = 0;
    fixture_client_connection.peer_initial_max_data = 100;
    fixture_client_connection.create_session(
        CommandId(100),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_client_connection.handle_request_stream_created(
        StreamId(0),
        CommandId(100),
        &mut h3_effects,
    );

    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::SendHeaders { stream_id: StreamId(0), .. },
            H3Effect::SendCapsule {
                capsule: H3Capsule::MaxData { max_data },
                end_stream: false,
                stream_id: StreamId(0),
            },
        ] if *max_data == 4 * 1024 * 1024
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Pending { .. },
                session_id: SessionId(0),
            }),
            Effect::User(UserEffect::CompleteCommand {
                command_id: CommandId(100),
                result: CommandResult::SessionId(SessionId(0)),
            }),
        ]
    ));
}

#[rstest]
fn test_handle_request_stream_rejected_aborts_session(mut fixture_client_connection: Connection) {
    fixture_client_connection.state = ConnectionState::Connected;
    fixture_client_connection.create_session(
        CommandId(100),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_client_connection.handle_request_stream_created(
        StreamId(0),
        CommandId(100),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects =
        fixture_client_connection.handle_request_stream_rejected(StreamId(0), &mut h3_effects);

    assert!(
        !fixture_client_connection
            .sessions
            .contains_key(&SessionId(0))
    );
    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::ResetRequestStream {
                error_code: ERR_H3_REQUEST_CANCELLED,
                stream_id: StreamId(0),
            },
            H3Effect::StopRequestStream {
                error_code: ERR_H3_REQUEST_CANCELLED,
                stream_id: StreamId(0),
            },
        ]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Closed { error, .. },
                session_id: SessionId(0),
            })
        ] if error.error_code.is_none()
    ));
}

#[rstest]
fn test_handle_request_stream_rejected_not_found(mut fixture_client_connection: Connection) {
    let mut h3_effects = Vec::new();
    let effects =
        fixture_client_connection.handle_request_stream_rejected(StreamId(0), &mut h3_effects);

    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_handle_session_closed_limit_reached(mut fixture_server_connection: Connection) {
    fixture_server_connection.max_streams_bidi = 1;

    fixture_server_connection.handle_session_closed(SessionId(0), true);
    fixture_server_connection.handle_session_closed(SessionId(4), false);

    assert!(
        !fixture_server_connection
            .closed_session_ids
            .contains(&SessionId(0))
    );
    assert!(
        fixture_server_connection
            .closed_session_ids
            .contains(&SessionId(4))
    );
    assert!(fixture_server_connection.accepted_session_ids.is_empty());
}

#[rstest]
fn test_handle_session_terminated_not_found(mut fixture_client_connection: Connection) {
    fixture_client_connection.state = ConnectionState::Connected;

    let effects = fixture_client_connection.handle_session_terminated(SessionId(0));

    assert_eq!(fixture_client_connection.state, ConnectionState::Connected);
    assert!(effects.is_empty());
}

#[rstest]
fn test_handle_stream_blocked_session_not_found(mut fixture_server_connection: Connection) {
    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.handle_stream_blocked(
        SessionId(0),
        CommandId(200),
        false,
        &mut h3_effects,
    );

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::ReturnCommand {
            command_id: CommandId(200)
        })]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_handle_stream_created_not_found(mut fixture_server_connection: Connection) {
    fixture_server_connection.create_stream(SessionId(999), CommandId(100), false, &mut Vec::new());
    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.handle_stream_created(
        SessionId(999),
        StreamId(1),
        CommandId(100),
        false,
        instant(1.0),
        &mut h3_effects,
    );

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
            Effect::User(UserEffect::ReturnCommand {
                command_id: CommandId(100)
            })
        ]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_handle_stream_created_on_closed_session_not_mapped(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.reject_session(
        SessionId(0),
        CommandId(100),
        vec![],
        403,
        &mut Vec::new(),
    );

    fixture_server_connection.create_stream(SessionId(0), CommandId(101), true, &mut Vec::new());
    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.handle_stream_created(
        SessionId(0),
        StreamId(3),
        CommandId(101),
        true,
        instant(2.0),
        &mut h3_effects,
    );

    assert!(!fixture_server_connection.has_stream(StreamId(3)));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::ResetStream {
                error_code: ERR_WT_SESSION_GONE,
                stream_id: StreamId(3),
            }),
            Effect::User(UserEffect::ReturnCommand {
                command_id: CommandId(101)
            })
        ]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_handle_stream_created_on_closing_session_not_mapped(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.5),
        &mut Vec::new(),
    );
    fixture_server_connection.receive_stop_sending(
        StreamId(0),
        ERR_WT_SESSION_GONE,
        instant(2.0),
        &mut Vec::new(),
    );

    fixture_server_connection.create_stream(SessionId(0), CommandId(101), true, &mut Vec::new());
    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.handle_stream_created(
        SessionId(0),
        StreamId(3),
        CommandId(101),
        true,
        instant(2.5),
        &mut h3_effects,
    );

    assert!(!fixture_server_connection.has_stream(StreamId(3)));
    assert!(matches!(
        effects.as_slice(),
        [Effect::Quic(QuicEffect::ResetStream {
            error_code: ERR_WT_SESSION_GONE,
            stream_id: StreamId(3),
        })]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_handle_stream_created_updates_map(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.5),
        &mut Vec::new(),
    );

    fixture_server_connection.create_stream(SessionId(0), CommandId(101), false, &mut Vec::new());
    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.handle_stream_created(
        SessionId(0),
        StreamId(1),
        CommandId(101),
        false,
        instant(2.0),
        &mut h3_effects,
    );

    assert_eq!(
        fixture_server_connection
            .stream_session_ids
            .get(&StreamId(1)),
        Some(&SessionId(0))
    );
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitStreamEvent { .. }),
            Effect::User(UserEffect::CompleteCommand { .. }),
            Effect::Quic(QuicEffect::ReceiveResetStream {
                stream_id: StreamId(1)
            })
        ]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_handle_stream_data_acknowledged_keeps_open_stream(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.5),
        &mut Vec::new(),
    );
    fixture_server_connection.create_stream(SessionId(0), CommandId(101), false, &mut Vec::new());
    fixture_server_connection.handle_stream_created(
        SessionId(0),
        StreamId(1),
        CommandId(101),
        false,
        instant(2.0),
        &mut Vec::new(),
    );
    fixture_server_connection.write_stream(
        StreamId(1),
        CommandId(102),
        Bytes::new(),
        true,
        &mut Vec::new(),
    );
    fixture_server_connection.handle_stream_data_sent(StreamId(1), &mut Vec::new());

    let mut h3_effects = Vec::new();
    let effects =
        fixture_server_connection.handle_stream_data_acknowledged(StreamId(1), &mut h3_effects);

    assert!(fixture_server_connection.has_stream(StreamId(1)));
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
fn test_handle_stream_data_acknowledged_not_found(mut fixture_server_connection: Connection) {
    let mut h3_effects = Vec::new();
    let effects =
        fixture_server_connection.handle_stream_data_acknowledged(StreamId(3), &mut h3_effects);

    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_handle_stream_data_acknowledged_removes_closed_stream(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.5),
        &mut Vec::new(),
    );
    fixture_server_connection.create_stream(SessionId(0), CommandId(101), true, &mut Vec::new());
    fixture_server_connection.handle_stream_created(
        SessionId(0),
        StreamId(3),
        CommandId(101),
        true,
        instant(2.0),
        &mut Vec::new(),
    );
    fixture_server_connection.write_stream(
        StreamId(3),
        CommandId(102),
        Bytes::new(),
        true,
        &mut Vec::new(),
    );
    fixture_server_connection.handle_stream_data_sent(StreamId(3), &mut Vec::new());

    let mut h3_effects = Vec::new();
    let effects =
        fixture_server_connection.handle_stream_data_acknowledged(StreamId(3), &mut h3_effects);

    assert!(!fixture_server_connection.has_stream(StreamId(3)));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitStreamEvent {
                event: StreamEvent::AllDataCommitted,
                stream_id: StreamId(3),
            }),
            Effect::User(UserEffect::EmitStreamEvent {
                event: StreamEvent::Closed { .. },
                stream_id: StreamId(3),
            })
        ]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_handle_stream_data_blocked_delegates(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.peer_initial_max_data = 4;
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.5),
        &mut Vec::new(),
    );
    fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(4),
        instant(2.0),
        &mut Vec::new(),
    );
    fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(8),
        instant(2.0),
        &mut Vec::new(),
    );
    fixture_server_connection.write_stream(
        StreamId(4),
        CommandId(101),
        Bytes::from_static(b"data"),
        false,
        &mut Vec::new(),
    );
    fixture_server_connection.write_stream(
        StreamId(8),
        CommandId(102),
        Bytes::from_static(b"data"),
        false,
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects =
        fixture_server_connection.handle_stream_data_blocked(StreamId(4), 3, &mut h3_effects);

    assert!(fixture_server_connection.has_stream(StreamId(4)));
    assert!(matches!(
        effects.as_slice(),
        [Effect::Quic(QuicEffect::SendStreamData {
            command_id: Some(CommandId(102)),
            data,
            end_stream: false,
            stream_id: StreamId(8),
        })] if data.as_ref() == b"dat"
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_handle_stream_data_blocked_not_found(mut fixture_server_connection: Connection) {
    let mut h3_effects = Vec::new();
    let effects =
        fixture_server_connection.handle_stream_data_blocked(StreamId(4), 4, &mut h3_effects);

    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_handle_stream_data_blocked_removes_stale_stream(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.5),
        &mut Vec::new(),
    );
    fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(4),
        instant(2.0),
        &mut Vec::new(),
    );
    fixture_server_connection.close_session(
        SessionId(0),
        CommandId(101),
        ApplicationErrorCode(0),
        None,
        &mut Vec::new(),
    );
    assert!(fixture_server_connection.has_stream(StreamId(4)));

    let mut h3_effects = Vec::new();
    let effects =
        fixture_server_connection.handle_stream_data_blocked(StreamId(4), 4, &mut h3_effects);

    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
    assert!(!fixture_server_connection.has_stream(StreamId(4)));
}

#[rstest]
fn test_handle_stream_data_sent_delegates(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.5),
        &mut Vec::new(),
    );
    fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(4),
        instant(2.0),
        &mut Vec::new(),
    );
    fixture_server_connection.write_stream(
        StreamId(4),
        CommandId(101),
        Bytes::from_static(b"data"),
        false,
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.handle_stream_data_sent(StreamId(4), &mut h3_effects);

    assert!(fixture_server_connection.has_stream(StreamId(4)));
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::CompleteCommand {
            command_id: CommandId(101),
            result: CommandResult::None,
        })]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_handle_stream_data_sent_not_found(mut fixture_server_connection: Connection) {
    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.handle_stream_data_sent(StreamId(4), &mut h3_effects);

    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_handle_stream_data_sent_removes_stale_stream(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.5),
        &mut Vec::new(),
    );
    fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(4),
        instant(2.0),
        &mut Vec::new(),
    );
    fixture_server_connection.close_session(
        SessionId(0),
        CommandId(101),
        ApplicationErrorCode(0),
        None,
        &mut Vec::new(),
    );
    assert!(fixture_server_connection.has_stream(StreamId(4)));

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.handle_stream_data_sent(StreamId(4), &mut h3_effects);

    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
    assert!(!fixture_server_connection.has_stream(StreamId(4)));
}

#[rstest]
fn test_handle_stream_data_unblocked_delegates(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.5),
        &mut Vec::new(),
    );
    fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(4),
        instant(2.0),
        &mut Vec::new(),
    );
    fixture_server_connection.write_stream(
        StreamId(4),
        CommandId(101),
        Bytes::from_static(b"data"),
        false,
        &mut Vec::new(),
    );
    fixture_server_connection.handle_stream_data_blocked(StreamId(4), 4, &mut Vec::new());

    let mut h3_effects = Vec::new();
    let effects =
        fixture_server_connection.handle_stream_data_unblocked(StreamId(4), &mut h3_effects);

    assert!(fixture_server_connection.has_stream(StreamId(4)));
    assert!(matches!(
        effects.as_slice(),
        [Effect::Quic(QuicEffect::SendStreamData {
            command_id: Some(CommandId(101)),
            data,
            end_stream: false,
            stream_id: StreamId(4),
        })] if data.as_ref() == b"data"
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_handle_stream_data_unblocked_not_found(mut fixture_server_connection: Connection) {
    let mut h3_effects = Vec::new();
    let effects =
        fixture_server_connection.handle_stream_data_unblocked(StreamId(4), &mut h3_effects);

    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_handle_stream_data_unblocked_removes_stale_stream(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.5),
        &mut Vec::new(),
    );
    fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(4),
        instant(2.0),
        &mut Vec::new(),
    );
    fixture_server_connection.close_session(
        SessionId(0),
        CommandId(101),
        ApplicationErrorCode(0),
        None,
        &mut Vec::new(),
    );
    assert!(fixture_server_connection.has_stream(StreamId(4)));

    let mut h3_effects = Vec::new();
    let effects =
        fixture_server_connection.handle_stream_data_unblocked(StreamId(4), &mut h3_effects);

    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
    assert!(!fixture_server_connection.has_stream(StreamId(4)));
}

#[rstest]
fn test_has_flow_control_with_bidirectional_streams() {
    let mut connection = fixture_server_connection();
    connection.initial_max_streams_bidi = 100;
    connection.peer_initial_max_streams_bidi = 100;

    assert!(connection.has_flow_control());
}

#[rstest]
fn test_has_flow_control_with_data() {
    let mut connection = fixture_server_connection();
    connection.initial_max_data = 100;
    connection.peer_initial_max_data = 100;

    assert!(connection.has_flow_control());
}

#[rstest]
fn test_has_flow_control_with_unidirectional_streams() {
    let mut connection = fixture_server_connection();
    connection.initial_max_streams_uni = 100;
    connection.peer_initial_max_streams_uni = 100;

    assert!(connection.has_flow_control());
}

#[rstest]
#[case(0, 1, true, 1)]
#[case(1, 0, true, 1)]
#[case(1, 1, false, 1)]
#[case(1, 1, true, 0)]
fn test_is_webtransport_capable_client_requirement_missing(
    mut fixture_client_connection: Connection,
    #[case] peer_enable_connect_protocol: u64,
    #[case] peer_h3_datagram: u64,
    #[case] peer_max_datagram_frame_size_received: bool,
    #[case] peer_wt_enabled: u64,
) {
    fixture_client_connection.peer_enable_connect_protocol = peer_enable_connect_protocol;
    fixture_client_connection.peer_h3_datagram = peer_h3_datagram;
    fixture_client_connection.peer_max_datagram_frame_size_received =
        peer_max_datagram_frame_size_received;
    fixture_client_connection.peer_wt_enabled = peer_wt_enabled;

    assert!(!fixture_client_connection.is_webtransport_capable());
}

#[rstest]
fn test_is_webtransport_capable_client_requirements_met(mut fixture_client_connection: Connection) {
    fixture_client_connection.peer_enable_connect_protocol = 1;
    fixture_client_connection.peer_h3_datagram = 1;
    fixture_client_connection.peer_max_datagram_frame_size_received = true;
    fixture_client_connection.peer_wt_enabled = 1;

    assert!(fixture_client_connection.is_webtransport_capable());
}

#[rstest]
#[case(0, true)]
#[case(1, false)]
fn test_is_webtransport_capable_server_requirement_missing(
    mut fixture_server_connection: Connection,
    #[case] peer_h3_datagram: u64,
    #[case] peer_max_datagram_frame_size_received: bool,
) {
    fixture_server_connection.peer_h3_datagram = peer_h3_datagram;
    fixture_server_connection.peer_max_datagram_frame_size_received =
        peer_max_datagram_frame_size_received;

    assert!(!fixture_server_connection.is_webtransport_capable());
}

#[rstest]
fn test_is_webtransport_capable_server_requirements_met(fixture_server_connection: Connection) {
    assert!(fixture_server_connection.is_webtransport_capable());
}

#[rstest]
fn test_prune_early_events_retains_unexpired(mut fixture_server_connection: Connection) {
    fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(4),
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(8),
        instant(5.0),
        &mut Vec::new(),
    );

    let effects = fixture_server_connection.prune_early_events(instant(9.0));

    assert_eq!(fixture_server_connection.early_event_count, 1);
    assert!(
        fixture_server_connection
            .early_event_buffer
            .contains_key(&SessionId(0))
    );
    assert_eq!(
        fixture_server_connection.earliest_early_event_at,
        Some(instant(5.0))
    );
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::ResetStream {
                stream_id: StreamId(4),
                ..
            }),
            Effect::Quic(QuicEffect::StopStream {
                stream_id: StreamId(4),
                ..
            })
        ]
    ));
}

#[rstest]
fn test_prune_early_events_timeout(mut fixture_server_connection: Connection) {
    fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(4),
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.receive_datagram(
        SessionId(0),
        Bytes::from_static(b"data"),
        instant(1.0),
        instant(1.0),
    );

    let effects = fixture_server_connection.prune_early_events(instant(10.0));

    assert_eq!(fixture_server_connection.early_event_count, 0);
    assert!(fixture_server_connection.early_event_buffer.is_empty());
    assert_eq!(
        fixture_server_connection
            .early_streams_bidi_closed
            .get(&SessionId(0)),
        Some(&1)
    );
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
            })
        ]
    ));
}

#[rstest]
fn test_prune_early_events_timeout_unidirectional(mut fixture_server_connection: Connection) {
    fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(2),
        instant(1.0),
        &mut Vec::new(),
    );

    let effects = fixture_server_connection.prune_early_events(instant(10.0));

    assert_eq!(fixture_server_connection.early_event_count, 0);
    assert!(fixture_server_connection.early_event_buffer.is_empty());
    assert_eq!(
        fixture_server_connection
            .early_streams_uni_closed
            .get(&SessionId(0)),
        Some(&1)
    );
    assert!(matches!(
        effects.as_slice(),
        [Effect::Quic(QuicEffect::StopStream {
            error_code: ERR_WT_BUFFERED_STREAM_REJECTED,
            stream_id: StreamId(2),
        })]
    ));
}

#[rstest]
fn test_read_datagram_delegates(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.5),
        &mut Vec::new(),
    );

    let read_effects =
        fixture_server_connection.read_datagram(SessionId(0), CommandId(101), instant(1.5));
    let datagram_effects = fixture_server_connection.receive_datagram(
        SessionId(0),
        Bytes::from_static(b"datagram"),
        instant(2.0),
        instant(2.0),
    );

    assert!(read_effects.is_empty());
    assert!(matches!(
        datagram_effects.as_slice(),
        [Effect::User(UserEffect::CompleteCommand {
            command_id: CommandId(101),
            result: CommandResult::Datagram(data),
        })] if data.as_ref() == b"datagram"
    ));
}

#[rstest]
fn test_read_datagram_not_found(mut fixture_server_connection: Connection) {
    let effects =
        fixture_server_connection.read_datagram(SessionId(999), CommandId(100), instant(1.0));

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::ReturnCommand {
            command_id: CommandId(100)
        })]
    ));
}

#[rstest]
fn test_read_stream_delegates(mut fixture_server_connection: Connection, fixture_headers: Headers) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.5),
        &mut Vec::new(),
    );
    fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(4),
        instant(2.0),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects =
        fixture_server_connection.read_stream(StreamId(4), CommandId(101), 1024, &mut h3_effects);

    assert!(matches!(
        effects.as_slice(),
        [Effect::Quic(QuicEffect::ReceiveStreamData {
            max_size: 1024,
            stream_id: StreamId(4),
        })]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_read_stream_not_found(mut fixture_server_connection: Connection) {
    let mut h3_effects = Vec::new();
    let effects =
        fixture_server_connection.read_stream(StreamId(4), CommandId(100), 1024, &mut h3_effects);

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::ReturnCommand {
            command_id: CommandId(100)
        })]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_read_stream_removes_closed_stream(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.5),
        &mut Vec::new(),
    );
    fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(4),
        instant(2.0),
        &mut Vec::new(),
    );
    fixture_server_connection.reset_stream(
        StreamId(4),
        CommandId(101),
        ApplicationErrorCode(0),
        &mut Vec::new(),
    );
    fixture_server_connection.receive_stream_data(StreamId(4), Bytes::new(), true, &mut Vec::new());

    let mut h3_effects = Vec::new();
    let effects =
        fixture_server_connection.read_stream(StreamId(4), CommandId(102), 1024, &mut h3_effects);

    assert!(!fixture_server_connection.has_stream(StreamId(4)));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::CompleteCommand {
                command_id: CommandId(102),
                result: CommandResult::StreamData(data),
            }),
            Effect::User(UserEffect::EmitStreamEvent {
                event: StreamEvent::Closed { .. },
                stream_id: StreamId(4),
            })
        ] if data.is_empty()
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_receive_capsule_delegates(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_capsule(
        StreamId(0),
        H3Capsule::DrainSession,
        &mut h3_effects,
    );

    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_receive_capsule_not_found(mut fixture_server_connection: Connection) {
    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_capsule(
        StreamId(999),
        H3Capsule::DrainSession,
        &mut h3_effects,
    );

    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_receive_datagram_after_local_goaway_dropped(mut fixture_server_connection: Connection) {
    fixture_server_connection.local_goaway_sent = true;

    let effects = fixture_server_connection.receive_datagram(
        SessionId(0),
        Bytes::from_static(b"late"),
        instant(1.0),
        instant(1.0),
    );

    assert!(effects.is_empty());
    assert_eq!(fixture_server_connection.early_event_count, 0);
}

#[rstest]
fn test_receive_datagram_delegates(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );

    fixture_server_connection.receive_datagram(
        SessionId(0),
        Bytes::from_static(b"data"),
        instant(2.0),
        instant(2.0),
    );

    assert!(
        !fixture_server_connection
            .early_event_buffer
            .contains_key(&SessionId(0))
    );
}

#[rstest]
fn test_receive_datagram_early_buffer_full(mut fixture_server_connection: Connection) {
    fixture_server_connection.state = ConnectionState::Connected;
    for _ in 0..100 {
        fixture_server_connection.receive_datagram(
            SessionId(0),
            Bytes::from_static(b"d"),
            instant(1.0),
            instant(1.0),
        );
    }

    let effects = fixture_server_connection.receive_datagram(
        SessionId(0),
        Bytes::from_static(b"drop"),
        instant(2.0),
        instant(2.0),
    );

    assert!(effects.is_empty());
    assert_eq!(fixture_server_connection.early_event_count, 100);
}

#[rstest]
fn test_receive_datagram_on_gone_session_dropped(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.5),
        &mut Vec::new(),
    );
    fixture_server_connection.close_session(
        SessionId(0),
        CommandId(101),
        ApplicationErrorCode(0),
        None,
        &mut Vec::new(),
    );
    fixture_server_connection.handle_request_stream_closed(
        StreamId(0),
        None,
        instant(2.5),
        &mut Vec::new(),
    );

    let effects = fixture_server_connection.receive_datagram(
        SessionId(0),
        Bytes::from_static(b"late"),
        instant(3.0),
        instant(3.0),
    );

    assert!(effects.is_empty());
    assert_eq!(fixture_server_connection.early_event_count, 0);
}

#[rstest]
fn test_receive_datagram_on_rejected_session_dropped(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.reject_session(
        SessionId(0),
        CommandId(100),
        vec![],
        403,
        &mut Vec::new(),
    );

    let effects = fixture_server_connection.receive_datagram(
        SessionId(0),
        Bytes::from_static(b"late"),
        instant(2.0),
        instant(2.0),
    );

    assert!(effects.is_empty());
    assert_eq!(fixture_server_connection.early_event_count, 0);
}

#[rstest]
fn test_receive_datagram_prunes_expired_early_events(mut fixture_server_connection: Connection) {
    fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(4),
        instant(1.0),
        &mut Vec::new(),
    );
    for _ in 1..100 {
        fixture_server_connection.receive_datagram(
            SessionId(0),
            Bytes::from_static(b"d"),
            instant(1.0),
            instant(1.0),
        );
    }

    let effects = fixture_server_connection.receive_datagram(
        SessionId(0),
        Bytes::from_static(b"late"),
        instant(6.0),
        instant(6.0),
    );

    assert_eq!(fixture_server_connection.early_event_count, 1);
    assert_eq!(
        fixture_server_connection.earliest_early_event_at,
        Some(instant(6.0))
    );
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
            })
        ]
    ));
}

#[rstest]
fn test_receive_goaway_drains_sessions(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.5),
        &mut Vec::new(),
    );

    let effects = fixture_server_connection.receive_goaway();

    assert!(fixture_server_connection.peer_goaway_received);
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::EmitSessionEvent {
            event: SessionEvent::Draining,
            session_id: SessionId(0),
        })]
    ));
}

#[rstest]
fn test_receive_goaway_fails_blocked_create_session_commands(
    mut fixture_client_connection: Connection,
) {
    fixture_client_connection.state = ConnectionState::Connected;
    fixture_client_connection.create_session(
        CommandId(100),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_client_connection.handle_request_stream_blocked(CommandId(100));

    let effects = fixture_client_connection.receive_goaway();

    assert!(fixture_client_connection.peer_goaway_received);
    assert!(
        !fixture_client_connection
            .session_requests
            .contains_key(&CommandId(100))
    );
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::FailCommand {
                command_id: CommandId(100),
                error: CommandError::ConnectionTerminated { error: None },
                reason,
            })
        ] if reason == "wt_connection drain"
    ));
}

#[rstest]
fn test_receive_max_streams_orders_session_and_stream_commands_by_arrival(
    mut fixture_client_connection: Connection,
) {
    let response_headers = vec![(Bytes::from_static(b":status"), Bytes::from_static(b"200"))];
    fixture_client_connection.state = ConnectionState::Connected;
    fixture_client_connection.peer_initial_max_data = 100;
    fixture_client_connection.peer_initial_max_streams_bidi = 10;
    fixture_client_connection.create_session(
        CommandId(100),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_client_connection.handle_request_stream_created(
        StreamId(0),
        CommandId(100),
        &mut Vec::new(),
    );
    fixture_client_connection.receive_headers(
        StreamId(0),
        response_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_client_connection.create_stream(SessionId(0), CommandId(300), false, &mut Vec::new());
    fixture_client_connection.create_session(
        CommandId(200),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_client_connection.create_stream(SessionId(0), CommandId(150), false, &mut Vec::new());
    fixture_client_connection.handle_stream_blocked(
        SessionId(0),
        CommandId(150),
        false,
        &mut Vec::new(),
    );
    fixture_client_connection.handle_request_stream_blocked(CommandId(200));
    fixture_client_connection.handle_stream_blocked(
        SessionId(0),
        CommandId(300),
        false,
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    fixture_client_connection.receive_max_streams(false, &mut h3_effects);

    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::CreateWebTransportStream {
                command_id: CommandId(300),
                ..
            },
            H3Effect::CreateRequestStream {
                command_id: CommandId(200)
            },
            H3Effect::CreateWebTransportStream {
                command_id: CommandId(150),
                ..
            },
        ]
    ));
}

#[rstest]
fn test_receive_max_streams_releases_blocked_commands_in_command_order(
    mut fixture_client_connection: Connection,
) {
    fixture_client_connection.state = ConnectionState::Connected;
    fixture_client_connection.peer_initial_max_streams_bidi = 10;
    for (command_id, stream_id) in [(100, 0), (101, 4)] {
        fixture_client_connection.create_session(
            CommandId(command_id),
            vec![],
            "/".into(),
            None,
            instant(1.0),
            &mut Vec::new(),
        );
        fixture_client_connection.handle_request_stream_created(
            StreamId(stream_id),
            CommandId(command_id),
            &mut Vec::new(),
        );
    }
    fixture_client_connection.create_stream(SessionId(4), CommandId(102), false, &mut Vec::new());
    fixture_client_connection.handle_stream_blocked(
        SessionId(4),
        CommandId(102),
        false,
        &mut Vec::new(),
    );
    fixture_client_connection.create_session(
        CommandId(103),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_client_connection.handle_request_stream_blocked(CommandId(103));
    fixture_client_connection.create_stream(SessionId(0), CommandId(104), false, &mut Vec::new());
    fixture_client_connection.handle_stream_blocked(
        SessionId(0),
        CommandId(104),
        false,
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_client_connection.receive_max_streams(false, &mut h3_effects);

    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::CreateWebTransportStream {
                command_id: CommandId(102),
                is_unidirectional: false,
                session_id: SessionId(4),
            },
            H3Effect::CreateRequestStream {
                command_id: CommandId(103)
            },
            H3Effect::CreateWebTransportStream {
                command_id: CommandId(104),
                is_unidirectional: false,
                session_id: SessionId(0),
            },
        ]
    ));
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::EmitConnectionEvent {
            event: ConnectionEvent::MaxStreamsBidiUpdated,
        }),]
    ));
}

#[rstest]
fn test_receive_max_streams_releases_blocked_create_session_commands(
    mut fixture_client_connection: Connection,
) {
    fixture_client_connection.state = ConnectionState::Connected;
    fixture_client_connection.create_session(
        CommandId(100),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut Vec::new(),
    );
    let blocked_effects = fixture_client_connection.handle_request_stream_blocked(CommandId(100));

    let mut h3_effects = Vec::new();
    let effects = fixture_client_connection.receive_max_streams(false, &mut h3_effects);

    assert!(blocked_effects.is_empty());
    assert!(
        fixture_client_connection
            .blocked_create_session_command_ids
            .is_empty()
    );
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::CreateRequestStream {
            command_id: CommandId(100)
        },]
    ));
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::EmitConnectionEvent {
            event: ConnectionEvent::MaxStreamsBidiUpdated,
        }),]
    ));
}

#[rstest]
fn test_receive_max_streams_releases_blocked_create_stream_commands(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.5),
        &mut Vec::new(),
    );
    fixture_server_connection.create_stream(SessionId(0), CommandId(200), true, &mut Vec::new());
    let mut h3_blocked_effects = Vec::new();
    let blocked_effects = fixture_server_connection.handle_stream_blocked(
        SessionId(0),
        CommandId(200),
        true,
        &mut h3_blocked_effects,
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_max_streams(true, &mut h3_effects);

    assert!(blocked_effects.is_empty());
    assert!(h3_blocked_effects.is_empty());
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::CreateWebTransportStream {
            command_id: CommandId(200),
            is_unidirectional: true,
            session_id: SessionId(0),
        },]
    ));
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::EmitConnectionEvent {
            event: ConnectionEvent::MaxStreamsUniUpdated,
        }),]
    ));
}

#[rstest]
fn test_receive_max_streams_releases_commands_in_arrival_order(
    mut fixture_client_connection: Connection,
) {
    fixture_client_connection.state = ConnectionState::Connected;
    fixture_client_connection.peer_initial_max_data = 100;
    fixture_client_connection.create_session(
        CommandId(200),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_client_connection.create_session(
        CommandId(100),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_client_connection.handle_request_stream_blocked(CommandId(100));
    fixture_client_connection.handle_request_stream_blocked(CommandId(200));

    let mut h3_effects = Vec::new();
    fixture_client_connection.receive_max_streams(false, &mut h3_effects);

    assert!(
        fixture_client_connection
            .blocked_create_session_command_ids
            .is_empty()
    );
    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::CreateRequestStream {
                command_id: CommandId(200)
            },
            H3Effect::CreateRequestStream {
                command_id: CommandId(100)
            },
        ]
    ));
}

#[rstest]
fn test_receive_max_streams_reused_command_id_follows_arrival_order(
    mut fixture_client_connection: Connection,
) {
    fixture_client_connection.state = ConnectionState::Connected;
    fixture_client_connection.peer_initial_max_data = 100;
    fixture_client_connection.create_session(
        CommandId(100),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_client_connection.handle_request_stream_blocked(CommandId(100));
    fixture_client_connection.cancel_create_session_command(CommandId(100));
    fixture_client_connection.create_session(
        CommandId(200),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_client_connection.create_session(
        CommandId(100),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_client_connection.handle_request_stream_blocked(CommandId(100));
    fixture_client_connection.handle_request_stream_blocked(CommandId(200));

    let mut h3_effects = Vec::new();
    fixture_client_connection.receive_max_streams(false, &mut h3_effects);

    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::CreateRequestStream {
                command_id: CommandId(200)
            },
            H3Effect::CreateRequestStream {
                command_id: CommandId(100)
            },
        ]
    ));
}

#[rstest]
fn test_receive_max_streams_wrong_state(mut fixture_server_connection: Connection) {
    fixture_server_connection.state = ConnectionState::Closed;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_max_streams(false, &mut h3_effects);

    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_receive_reset_stream_aborts_session(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.5),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_reset_stream(
        StreamId(0),
        ERR_H3_REQUEST_REJECTED,
        instant(2.0),
        &mut h3_effects,
    );

    assert!(
        !fixture_server_connection
            .sessions
            .contains_key(&SessionId(0))
    );
    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::ResetRequestStream {
                error_code: ERR_H3_REQUEST_CANCELLED,
                stream_id: StreamId(0),
            },
            H3Effect::StopRequestStream {
                error_code: ERR_H3_REQUEST_CANCELLED,
                stream_id: StreamId(0),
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
fn test_receive_reset_stream_delegates(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.5),
        &mut Vec::new(),
    );
    fixture_server_connection.create_stream(SessionId(0), CommandId(101), false, &mut Vec::new());
    fixture_server_connection.handle_stream_created(
        SessionId(0),
        StreamId(1),
        CommandId(101),
        false,
        instant(2.0),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_reset_stream(
        StreamId(1),
        H3ErrorCode(0),
        instant(3.0),
        &mut h3_effects,
    );

    assert!(fixture_server_connection.has_stream(StreamId(1)));
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::EmitStreamEvent {
            event: StreamEvent::ResetReceived { .. },
            stream_id: StreamId(1),
        })]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_receive_reset_stream_not_found(mut fixture_server_connection: Connection) {
    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_reset_stream(
        StreamId(4),
        H3ErrorCode(0),
        instant(1.0),
        &mut h3_effects,
    );

    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_receive_reset_stream_rejects_pending_headers(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connecting;
    fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(4),
        instant(0.5),
        &mut Vec::new(),
    );
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_reset_stream(
        StreamId(0),
        ERR_H3_REQUEST_CANCELLED,
        instant(2.0),
        &mut h3_effects,
    );

    assert!(fixture_server_connection.pending_headers.is_empty());
    assert_eq!(fixture_server_connection.early_event_count, 0);
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::ResetRequestStream {
            error_code: ERR_H3_REQUEST_REJECTED,
            stream_id: StreamId(0),
        },]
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
        ]
    ));
}

#[rstest]
fn test_receive_reset_stream_removes_closed_stream(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.5),
        &mut Vec::new(),
    );
    fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(2),
        instant(2.0),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_reset_stream(
        StreamId(2),
        H3ErrorCode(0),
        instant(3.0),
        &mut h3_effects,
    );

    assert!(!fixture_server_connection.has_stream(StreamId(2)));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitStreamEvent {
                event: StreamEvent::ResetReceived { .. },
                stream_id: StreamId(2),
            }),
            Effect::User(UserEffect::EmitStreamEvent {
                event: StreamEvent::Closed { .. },
                stream_id: StreamId(2),
            })
        ]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_receive_reset_stream_session_gone_keeps_client_connection(
    mut fixture_client_connection: Connection,
) {
    let response_headers = vec![(Bytes::from_static(b":status"), Bytes::from_static(b"200"))];
    fixture_client_connection.state = ConnectionState::Connected;
    fixture_client_connection.create_session(
        CommandId(100),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_client_connection.handle_request_stream_created(
        StreamId(0),
        CommandId(100),
        &mut Vec::new(),
    );
    fixture_client_connection.receive_headers(
        StreamId(0),
        response_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_client_connection.create_stream(SessionId(0), CommandId(101), false, &mut Vec::new());
    fixture_client_connection.handle_stream_created(
        SessionId(0),
        StreamId(4),
        CommandId(101),
        false,
        instant(2.0),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_client_connection.receive_reset_stream(
        StreamId(4),
        ERR_WT_SESSION_GONE,
        instant(3.0),
        &mut h3_effects,
    );

    assert!(
        fixture_client_connection
            .sessions
            .contains_key(&SessionId(0))
    );
    assert!(matches!(
        h3_effects.as_slice(),
        [
            ..,
            H3Effect::CloseRequestStream {
                stream_id: StreamId(0)
            },
        ]
    ));
    assert_eq!(fixture_client_connection.state, ConnectionState::Connected);
    assert!(
        !effects
            .iter()
            .any(|effect| matches!(effect, Effect::Quic(QuicEffect::CloseConnection { .. })))
    );
}

#[rstest]
fn test_receive_settings_parses_values(mut fixture_client_connection: Connection) {
    let settings = H3Settings {
        enable_connect_protocol: Some(1),
        h3_datagram: Some(1),
        max_field_section_size: Some(65536),
        wt_enabled: Some(1),
        wt_initial_max_data: Some(1024),
        wt_initial_max_streams_bidi: Some(10),
        wt_initial_max_streams_uni: Some(5),
        ..Default::default()
    };

    fixture_client_connection.receive_settings(&settings, instant(1.0), &mut Vec::new());

    assert_eq!(fixture_client_connection.peer_enable_connect_protocol, 1);
    assert_eq!(fixture_client_connection.peer_h3_datagram, 1);
    assert_eq!(fixture_client_connection.peer_initial_max_data, 1024);
    assert_eq!(fixture_client_connection.peer_initial_max_streams_bidi, 10);
    assert_eq!(fixture_client_connection.peer_initial_max_streams_uni, 5);
    assert_eq!(
        fixture_client_connection.peer_max_field_section_size,
        Some(65536)
    );
    assert_eq!(fixture_client_connection.peer_wt_enabled, 1);
}

#[rstest]
fn test_receive_settings_replays_pending_headers(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connecting;
    let mut h3_pending_effects = Vec::new();
    let pending_effects = fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(0.5),
        &mut h3_pending_effects,
    );
    let settings = H3Settings {
        wt_initial_max_data: Some(1024),
        ..Default::default()
    };

    let mut h3_effects = Vec::new();
    let effects =
        fixture_server_connection.receive_settings(&settings, instant(1.0), &mut h3_effects);

    assert!(pending_effects.is_empty());
    assert!(h3_pending_effects.is_empty());
    assert!(fixture_server_connection.pending_headers.is_empty());
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitConnectionEvent {
                event: ConnectionEvent::Established,
            }),
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::RequestReceived { .. },
                session_id: SessionId(0),
            })
        ]
    ));
    assert!(h3_effects.is_empty());

    let diagnostics_effects =
        fixture_server_connection.get_session_diagnostics(SessionId(0), CommandId(100));

    assert!(matches!(
        diagnostics_effects.as_slice(),
        [Effect::User(UserEffect::CompleteCommand {
            result: CommandResult::SessionDiagnostics(diagnostics),
            ..
        })] if diagnostics.flow_control_negotiated && diagnostics.peer_max_data == 1024
    ));
}

#[rstest]
fn test_receive_settings_triggers_ready(
    mut fixture_client_connection: Connection,
    fixture_server_settings: H3Settings,
) {
    fixture_client_connection.handle_established(true, instant(0.5), &mut Vec::new());

    let mut h3_effects = Vec::new();
    let effects = fixture_client_connection.receive_settings(
        &fixture_server_settings,
        instant(1.0),
        &mut h3_effects,
    );

    assert_eq!(fixture_client_connection.state, ConnectionState::Connected);
    assert!(fixture_client_connection.peer_settings_received);
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::EmitConnectionEvent {
            event: ConnectionEvent::Established,
        })]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_receive_stop_sending_aborts_session(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.5),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_stop_sending(
        StreamId(0),
        ERR_H3_REQUEST_REJECTED,
        instant(2.0),
        &mut h3_effects,
    );

    assert!(
        fixture_server_connection
            .sessions
            .contains_key(&SessionId(0))
    );
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::ResetRequestStream {
            error_code: ERR_H3_REQUEST_REJECTED,
            stream_id: StreamId(0),
        },]
    ));
    assert!(effects.is_empty());
}

#[rstest]
fn test_receive_stop_sending_delegates(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.create_stream(SessionId(0), CommandId(101), false, &mut Vec::new());
    fixture_server_connection.handle_stream_created(
        SessionId(0),
        StreamId(1),
        CommandId(101),
        false,
        instant(2.0),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_stop_sending(
        StreamId(1),
        H3ErrorCode(0),
        instant(3.0),
        &mut h3_effects,
    );

    assert!(fixture_server_connection.has_stream(StreamId(1)));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitStreamEvent {
                event: StreamEvent::StopSendingReceived { .. },
                ..
            }),
            Effect::Quic(QuicEffect::ResetStream {
                stream_id: StreamId(1),
                ..
            })
        ]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_receive_stop_sending_not_found(mut fixture_server_connection: Connection) {
    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_stop_sending(
        StreamId(4),
        H3ErrorCode(0),
        instant(1.0),
        &mut h3_effects,
    );

    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_receive_stop_sending_rejects_pending_headers(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connecting;
    fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(4),
        instant(0.5),
        &mut Vec::new(),
    );
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_stop_sending(
        StreamId(0),
        ERR_H3_REQUEST_CANCELLED,
        instant(2.0),
        &mut h3_effects,
    );

    assert!(fixture_server_connection.pending_headers.is_empty());
    assert_eq!(fixture_server_connection.early_event_count, 0);
    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::ResetRequestStream {
                error_code: ERR_H3_REQUEST_CANCELLED,
                stream_id: StreamId(0),
            },
            H3Effect::StopRequestStream {
                error_code: ERR_H3_REQUEST_REJECTED,
                stream_id: StreamId(0),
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
        ]
    ));
}

#[rstest]
fn test_receive_stop_sending_removes_closed_stream(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.5),
        &mut Vec::new(),
    );
    fixture_server_connection.create_stream(SessionId(0), CommandId(101), true, &mut Vec::new());
    fixture_server_connection.handle_stream_created(
        SessionId(0),
        StreamId(3),
        CommandId(101),
        true,
        instant(2.0),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_stop_sending(
        StreamId(3),
        H3ErrorCode(0),
        instant(3.0),
        &mut h3_effects,
    );

    assert!(!fixture_server_connection.has_stream(StreamId(3)));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitStreamEvent {
                event: StreamEvent::StopSendingReceived { .. },
                ..
            }),
            Effect::Quic(QuicEffect::ResetStream {
                stream_id: StreamId(3),
                ..
            }),
            Effect::User(UserEffect::EmitStreamEvent {
                event: StreamEvent::Closed { .. },
                stream_id: StreamId(3),
            })
        ]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_receive_stop_sending_session_gone_keeps_client_connection(
    mut fixture_client_connection: Connection,
) {
    let response_headers = vec![(Bytes::from_static(b":status"), Bytes::from_static(b"200"))];
    fixture_client_connection.state = ConnectionState::Connected;
    fixture_client_connection.create_session(
        CommandId(100),
        vec![],
        "/".into(),
        None,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_client_connection.handle_request_stream_created(
        StreamId(0),
        CommandId(100),
        &mut Vec::new(),
    );
    fixture_client_connection.receive_headers(
        StreamId(0),
        response_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_client_connection.create_stream(SessionId(0), CommandId(101), false, &mut Vec::new());
    fixture_client_connection.handle_stream_created(
        SessionId(0),
        StreamId(4),
        CommandId(101),
        false,
        instant(2.0),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_client_connection.receive_stop_sending(
        StreamId(4),
        ERR_WT_SESSION_GONE,
        instant(3.0),
        &mut h3_effects,
    );

    assert!(
        fixture_client_connection
            .sessions
            .contains_key(&SessionId(0))
    );
    assert!(matches!(
        h3_effects.as_slice(),
        [
            ..,
            H3Effect::CloseRequestStream {
                stream_id: StreamId(0)
            },
        ]
    ));
    assert_eq!(fixture_client_connection.state, ConnectionState::Connected);
    assert!(
        !effects
            .iter()
            .any(|effect| matches!(effect, Effect::Quic(QuicEffect::CloseConnection { .. })))
    );
}

#[rstest]
fn test_receive_stream_after_local_goaway_rejected(mut fixture_server_connection: Connection) {
    fixture_server_connection.local_goaway_sent = true;

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(4),
        instant(1.0),
        &mut h3_effects,
    );

    assert_eq!(fixture_server_connection.early_event_count, 0);
    assert!(
        fixture_server_connection
            .early_streams_bidi_closed
            .is_empty()
    );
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
            })
        ]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_receive_stream_buffers_early_event(mut fixture_server_connection: Connection) {
    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(4),
        instant(1.0),
        &mut h3_effects,
    );

    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
    assert!(!fixture_server_connection.has_stream(StreamId(4)));
    assert_eq!(fixture_server_connection.early_event_count, 1);
    assert!(
        fixture_server_connection
            .early_event_buffer
            .contains_key(&SessionId(0))
    );
}

#[rstest]
fn test_receive_stream_data_delegates(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.5),
        &mut Vec::new(),
    );
    fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(4),
        instant(2.0),
        &mut Vec::new(),
    );
    fixture_server_connection.read_stream(StreamId(4), CommandId(101), 1024, &mut Vec::new());

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_stream_data(
        StreamId(4),
        Bytes::from_static(b"data"),
        false,
        &mut h3_effects,
    );

    assert!(fixture_server_connection.has_stream(StreamId(4)));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::CompleteCommand {
                command_id: CommandId(101),
                result: CommandResult::StreamData(data),
            }),
            Effect::Quic(QuicEffect::ReceiveResetStream { stream_id: StreamId(4) })
        ] if data.as_ref() == b"data"
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_receive_stream_data_not_found(mut fixture_server_connection: Connection) {
    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_stream_data(
        StreamId(4),
        Bytes::from_static(b"data"),
        false,
        &mut h3_effects,
    );

    assert!(effects.is_empty());
    assert!(h3_effects.is_empty());
    assert_eq!(fixture_server_connection.early_event_count, 0);
}

#[rstest]
fn test_receive_stream_data_removes_closed_stream(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.5),
        &mut Vec::new(),
    );
    fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(4),
        instant(2.0),
        &mut Vec::new(),
    );
    fixture_server_connection.reset_stream(
        StreamId(4),
        CommandId(101),
        ApplicationErrorCode(0),
        &mut Vec::new(),
    );
    fixture_server_connection.read_stream(StreamId(4), CommandId(102), 1024, &mut Vec::new());

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_stream_data(
        StreamId(4),
        Bytes::new(),
        true,
        &mut h3_effects,
    );

    assert!(!fixture_server_connection.has_stream(StreamId(4)));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::CompleteCommand {
                command_id: CommandId(102),
                result: CommandResult::StreamData(data),
            }),
            Effect::User(UserEffect::EmitStreamEvent {
                event: StreamEvent::Closed { .. },
                stream_id: StreamId(4),
            })
        ] if data.is_empty()
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_receive_stream_delegates(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.5),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(4),
        instant(2.0),
        &mut h3_effects,
    );

    assert_eq!(
        fixture_server_connection
            .stream_session_ids
            .get(&StreamId(4)),
        Some(&SessionId(0))
    );
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitStreamEvent {
                event: StreamEvent::Opened { .. },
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
fn test_receive_stream_early_buffer_full_bidirectional(mut fixture_server_connection: Connection) {
    fixture_server_connection.state = ConnectionState::Connected;
    for _ in 0..100 {
        fixture_server_connection.receive_datagram(
            SessionId(0),
            Bytes::from_static(b"d"),
            instant(1.0),
            instant(1.0),
        );
    }

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(4),
        instant(2.0),
        &mut h3_effects,
    );

    assert_eq!(fixture_server_connection.early_event_count, 100);
    assert_eq!(
        fixture_server_connection
            .early_streams_bidi_closed
            .get(&SessionId(0)),
        Some(&1)
    );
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
            })
        ]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_receive_stream_early_buffer_full_unidirectional(mut fixture_server_connection: Connection) {
    fixture_server_connection.state = ConnectionState::Connected;
    for _ in 0..100 {
        fixture_server_connection.receive_datagram(
            SessionId(0),
            Bytes::from_static(b"d"),
            instant(1.0),
            instant(1.0),
        );
    }

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(2),
        instant(2.0),
        &mut h3_effects,
    );

    assert_eq!(fixture_server_connection.early_event_count, 100);
    assert_eq!(
        fixture_server_connection
            .early_streams_uni_closed
            .get(&SessionId(0)),
        Some(&1)
    );
    assert!(matches!(
        effects.as_slice(),
        [Effect::Quic(QuicEffect::StopStream {
            error_code: ERR_WT_BUFFERED_STREAM_REJECTED,
            stream_id: StreamId(2),
        })]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_receive_stream_on_gone_session_rejected(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.5),
        &mut Vec::new(),
    );
    fixture_server_connection.close_session(
        SessionId(0),
        CommandId(101),
        ApplicationErrorCode(0),
        None,
        &mut Vec::new(),
    );
    fixture_server_connection.handle_request_stream_closed(
        StreamId(0),
        None,
        instant(2.5),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(4),
        instant(3.0),
        &mut h3_effects,
    );

    assert!(!fixture_server_connection.has_stream(StreamId(4)));
    assert_eq!(fixture_server_connection.early_event_count, 0);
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
            })
        ]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_receive_stream_on_rejected_session_rejected(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.reject_session(
        SessionId(0),
        CommandId(100),
        vec![],
        403,
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(4),
        instant(2.0),
        &mut h3_effects,
    );

    assert!(!fixture_server_connection.has_stream(StreamId(4)));
    assert_eq!(fixture_server_connection.early_event_count, 0);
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
            })
        ]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_reject_session_delegates(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    fixture_server_connection.reject_session(
        SessionId(0),
        CommandId(100),
        vec![],
        403,
        &mut h3_effects,
    );

    assert!(
        !fixture_server_connection
            .sessions
            .contains_key(&SessionId(0))
    );
    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::SendHeaders { .. },
            H3Effect::StopRequestStream {
                error_code: ERR_H3_GREASE,
                stream_id: StreamId(0),
            },
            ..,
        ]
    ));
}

#[rstest]
fn test_reject_session_field_section_exceeding_peer_limit_failure(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.peer_max_field_section_size =
        Some(utilities::field_size(b":status", b"403"));
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    let headers = vec![(Bytes::from_static(b"server"), Bytes::from_static(b"test"))];

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.reject_session(
        SessionId(0),
        CommandId(100),
        headers,
        403,
        &mut h3_effects,
    );

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            command_id: CommandId(100),
            error: CommandError::Invalid,
            reason,
        })] if reason == "h3_headers validate exceeded"
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_reject_session_not_found(mut fixture_server_connection: Connection) {
    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.reject_session(
        SessionId(999),
        CommandId(100),
        vec![],
        403,
        &mut h3_effects,
    );

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::ReturnCommand {
            command_id: CommandId(100)
        })]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_reset_stream_delegates(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.create_stream(SessionId(0), CommandId(101), false, &mut Vec::new());
    fixture_server_connection.handle_stream_created(
        SessionId(0),
        StreamId(1),
        CommandId(101),
        false,
        instant(2.0),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.reset_stream(
        StreamId(1),
        CommandId(102),
        ApplicationErrorCode(0),
        &mut h3_effects,
    );

    assert!(fixture_server_connection.has_stream(StreamId(1)));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::ResetStream {
                stream_id: StreamId(1),
                ..
            }),
            Effect::User(UserEffect::CompleteCommand {
                command_id: CommandId(102),
                ..
            })
        ]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_reset_stream_not_found(mut fixture_server_connection: Connection) {
    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.reset_stream(
        StreamId(4),
        CommandId(100),
        ApplicationErrorCode(0),
        &mut h3_effects,
    );

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::ReturnCommand {
            command_id: CommandId(100)
        })]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_reset_stream_removes_closed_stream(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.5),
        &mut Vec::new(),
    );
    fixture_server_connection.create_stream(SessionId(0), CommandId(101), true, &mut Vec::new());
    fixture_server_connection.handle_stream_created(
        SessionId(0),
        StreamId(3),
        CommandId(101),
        true,
        instant(2.0),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.reset_stream(
        StreamId(3),
        CommandId(102),
        ApplicationErrorCode(0),
        &mut h3_effects,
    );

    assert!(!fixture_server_connection.has_stream(StreamId(3)));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::ResetStream {
                stream_id: StreamId(3),
                ..
            }),
            Effect::User(UserEffect::CompleteCommand {
                command_id: CommandId(102),
                ..
            }),
            Effect::User(UserEffect::EmitStreamEvent {
                event: StreamEvent::Closed { .. },
                stream_id: StreamId(3),
            })
        ]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_send_datagram_delegates(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.5),
        &mut Vec::new(),
    );
    let data = Bytes::from_static(b"datagram");

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.send_datagram(
        SessionId(0),
        CommandId(101),
        data,
        &mut h3_effects,
    );

    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::SendDatagram {
            command_id: CommandId(101),
            session_id: SessionId(0),
            ..
        },]
    ));
    assert!(effects.is_empty());
}

#[rstest]
fn test_send_datagram_not_found(fixture_server_connection: Connection) {
    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.send_datagram(
        SessionId(999),
        CommandId(100),
        Bytes::from_static(b"d"),
        &mut h3_effects,
    );

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::ReturnCommand {
            command_id: CommandId(100)
        })]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_server_receive_headers_accepts_uppercase_scheme_and_protocol(
    mut fixture_server_connection: Connection,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    let headers = vec![
        (
            Bytes::from_static(b":method"),
            Bytes::from_static(b"CONNECT"),
        ),
        (
            Bytes::from_static(b":protocol"),
            Bytes::from_static(b"WebTransport-H3"),
        ),
        (Bytes::from_static(b":scheme"), Bytes::from_static(b"HTTPS")),
        (Bytes::from_static(b":path"), Bytes::from_static(b"/wt")),
        (
            Bytes::from_static(b":authority"),
            Bytes::from_static(b"example.com"),
        ),
    ];

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_headers(
        StreamId(0),
        headers,
        instant(1.0),
        &mut h3_effects,
    );

    assert!(
        fixture_server_connection
            .sessions
            .contains_key(&SessionId(0))
    );
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::EmitSessionEvent {
            event: SessionEvent::RequestReceived { .. },
            ..
        })]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_server_receive_headers_closed_early_streams_exceeding_limit_aborts_session(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_settings(
        &H3Settings {
            wt_initial_max_data: Some(4 * 1024 * 1024),
            wt_initial_max_streams_bidi: Some(10),
            wt_initial_max_streams_uni: Some(10),
            ..Default::default()
        },
        instant(0.5),
        &mut Vec::new(),
    );
    for index in 1..=11 {
        fixture_server_connection.receive_stream(
            SessionId(0),
            StreamId(index * 4),
            instant(1.0),
            &mut Vec::new(),
        );
    }
    fixture_server_connection.prune_early_events(instant(10.0));

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(11.0),
        &mut h3_effects,
    );

    assert!(
        !fixture_server_connection
            .sessions
            .contains_key(&SessionId(0))
    );
    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::ResetRequestStream {
                error_code: ERR_WT_FLOW_CONTROL_ERROR,
                stream_id: StreamId(0),
            },
            H3Effect::StopRequestStream {
                error_code: ERR_WT_FLOW_CONTROL_ERROR,
                stream_id: StreamId(0),
            },
        ]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::RequestReceived { .. },
                session_id: SessionId(0),
            }),
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Closed { .. },
                session_id: SessionId(0),
            }),
        ]
    ));
}

#[rstest]
fn test_server_receive_headers_combines_wt_available_protocols(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    let mut headers = fixture_headers;
    headers.push((
        Bytes::from_static(WT_AVAILABLE_PROTOCOLS),
        Bytes::from_static(b"\"h3\""),
    ));
    headers.push((
        Bytes::from_static(WT_AVAILABLE_PROTOCOLS),
        Bytes::from_static(b"\"p1\";q=1"),
    ));

    let effects = fixture_server_connection.receive_headers(
        StreamId(0),
        headers,
        instant(1.0),
        &mut Vec::new(),
    );

    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::RequestReceived {
                    wt_available_protocols: Some(protocols),
                    ..
                },
                ..
            }),
            ..
        ] if *protocols == ["h3", "p1"]
    ));
}

#[rstest]
fn test_server_receive_headers_counts_closed_early_streams(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(4),
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(2),
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.prune_early_events(instant(10.0));

    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(11.0),
        &mut Vec::new(),
    );

    assert!(
        fixture_server_connection
            .early_streams_bidi_closed
            .is_empty()
    );
    assert!(
        fixture_server_connection
            .early_streams_uni_closed
            .is_empty()
    );

    let effects = fixture_server_connection.get_session_diagnostics(SessionId(0), CommandId(100));

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::CompleteCommand {
            result: CommandResult::SessionDiagnostics(diagnostics),
            ..
        })] if diagnostics.peer_streams_bidi_closed == 1
            && diagnostics.peer_streams_bidi_opened == 1
            && diagnostics.peer_streams_uni_closed == 1
            && diagnostics.peer_streams_uni_opened == 1
    ));
}

#[rstest]
fn test_server_receive_headers_creates_session(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;

    let effects = fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );

    assert!(
        fixture_server_connection
            .sessions
            .contains_key(&SessionId(0))
    );
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::RequestReceived { .. },
                ..
            }),
            ..
        ]
    ));
}

#[rstest]
fn test_server_receive_headers_defaults_path(mut fixture_server_connection: Connection) {
    fixture_server_connection.state = ConnectionState::Connected;
    let headers = vec![
        (
            Bytes::from_static(b":method"),
            Bytes::from_static(b"CONNECT"),
        ),
        (
            Bytes::from_static(b":protocol"),
            Bytes::from_static(b"webtransport-h3"),
        ),
        (Bytes::from_static(b":scheme"), Bytes::from_static(b"https")),
    ];

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_headers(
        StreamId(0),
        headers,
        instant(1.0),
        &mut h3_effects,
    );

    assert!(
        fixture_server_connection
            .sessions
            .contains_key(&SessionId(0))
    );
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::EmitSessionEvent {
            event: SessionEvent::RequestReceived { path, .. },
            ..
        })] if path == "/"
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_server_receive_headers_drops_expired_early_datagram(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.pending_datagram_ttl = Some(Duration::from_secs_f64(2.0));
    fixture_server_connection.receive_datagram(
        SessionId(0),
        Bytes::from_static(b"early"),
        instant(1.0),
        instant(1.0),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(4.0),
        &mut h3_effects,
    );

    assert_eq!(fixture_server_connection.early_event_count, 0);
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::EmitSessionEvent {
            event: SessionEvent::RequestReceived { .. },
            ..
        })]
    ));
    assert!(h3_effects.is_empty());

    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(4.0),
        &mut Vec::new(),
    );

    let read_effects =
        fixture_server_connection.read_datagram(SessionId(0), CommandId(101), instant(4.0));

    assert!(read_effects.is_empty());
}

#[rstest]
fn test_server_receive_headers_max_sessions_excludes_terminated_session(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.peer_initial_max_data = 100;
    fixture_server_connection.max_sessions = 1;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers.clone(),
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.5),
        &mut Vec::new(),
    );
    fixture_server_connection.close_session(
        SessionId(0),
        CommandId(101),
        ApplicationErrorCode(0),
        None,
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_headers(
        StreamId(4),
        fixture_headers,
        instant(2.5),
        &mut h3_effects,
    );

    assert!(
        !fixture_server_connection
            .sessions
            .contains_key(&SessionId(0))
    );
    assert!(
        fixture_server_connection
            .sessions
            .contains_key(&SessionId(4))
    );
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::StopRequestStream {
            error_code: ERR_WT_SESSION_GONE,
            stream_id: StreamId(0),
        },]
    ));
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::EmitSessionEvent {
            event: SessionEvent::RequestReceived { .. },
            session_id: SessionId(4),
        }),]
    ));
}

#[rstest]
fn test_server_receive_headers_max_sessions_prunes_lowest_terminated_session(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.peer_initial_max_data = 100;
    fixture_server_connection.max_sessions = 2;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers.clone(),
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.5),
        &mut Vec::new(),
    );
    fixture_server_connection.close_session(
        SessionId(0),
        CommandId(101),
        ApplicationErrorCode(0),
        None,
        &mut Vec::new(),
    );
    fixture_server_connection.receive_headers(
        StreamId(4),
        fixture_headers.clone(),
        instant(2.5),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(4),
        CommandId(102),
        vec![],
        None,
        instant(3.0),
        &mut Vec::new(),
    );
    fixture_server_connection.close_session(
        SessionId(4),
        CommandId(103),
        ApplicationErrorCode(0),
        None,
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_headers(
        StreamId(8),
        fixture_headers,
        instant(4.0),
        &mut h3_effects,
    );

    assert!(
        !fixture_server_connection
            .sessions
            .contains_key(&SessionId(0))
    );
    assert!(
        fixture_server_connection
            .sessions
            .contains_key(&SessionId(4))
    );
    assert!(
        fixture_server_connection
            .sessions
            .contains_key(&SessionId(8))
    );
    assert!(matches!(
        h3_effects.as_slice(),
        [H3Effect::StopRequestStream {
            error_code: ERR_WT_SESSION_GONE,
            stream_id: StreamId(0),
        },]
    ));
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::EmitSessionEvent {
            event: SessionEvent::RequestReceived { .. },
            session_id: SessionId(8),
        }),]
    ));
}

#[rstest]
fn test_server_receive_headers_max_sessions_prunes_session_after_stop_sending(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.peer_initial_max_data = 100;
    fixture_server_connection.max_sessions = 1;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers.clone(),
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.5),
        &mut Vec::new(),
    );
    fixture_server_connection.receive_stop_sending(
        StreamId(0),
        ERR_H3_REQUEST_CANCELLED,
        instant(2.0),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_headers(
        StreamId(4),
        fixture_headers,
        instant(2.5),
        &mut h3_effects,
    );

    assert!(
        !fixture_server_connection
            .sessions
            .contains_key(&SessionId(0))
    );
    assert!(
        fixture_server_connection
            .sessions
            .contains_key(&SessionId(4))
    );
    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::ResetRequestStream {
                error_code: ERR_WT_SESSION_GONE,
                stream_id: StreamId(0),
            },
            H3Effect::StopRequestStream {
                error_code: ERR_WT_SESSION_GONE,
                stream_id: StreamId(0),
            },
        ]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Closed { error, .. },
                session_id: SessionId(0),
            }),
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::RequestReceived { .. },
                session_id: SessionId(4),
            }),
        ] if error.error_code.is_none()
    ));
}

#[rstest]
fn test_server_receive_headers_no_flow_control_limit_reached(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.initial_max_data = 0;
    fixture_server_connection.initial_max_streams_bidi = 0;
    fixture_server_connection.initial_max_streams_uni = 0;
    fixture_server_connection.peer_initial_max_data = 0;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers.clone(),
        instant(1.0),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_headers(
        StreamId(4),
        fixture_headers,
        instant(1.0),
        &mut h3_effects,
    );

    assert_eq!(fixture_server_connection.sessions.len(), 1);
    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::ResetRequestStream {
                error_code: ERR_H3_REQUEST_REJECTED,
                stream_id: StreamId(4),
            },
            H3Effect::StopRequestStream {
                error_code: ERR_H3_REQUEST_REJECTED,
                stream_id: StreamId(4),
            },
        ]
    ));
    assert!(effects.is_empty());
}

#[rstest]
fn test_server_receive_headers_non_utf8_path_defaults_path(
    mut fixture_server_connection: Connection,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    let headers = vec![
        (
            Bytes::from_static(b":method"),
            Bytes::from_static(b"CONNECT"),
        ),
        (
            Bytes::from_static(b":protocol"),
            Bytes::from_static(b"webtransport-h3"),
        ),
        (Bytes::from_static(b":scheme"), Bytes::from_static(b"https")),
        (Bytes::from_static(b":path"), Bytes::from_static(b"/\xff")),
    ];

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_headers(
        StreamId(0),
        headers,
        instant(1.0),
        &mut h3_effects,
    );

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::EmitSessionEvent {
            event: SessionEvent::RequestReceived { path, .. },
            ..
        })] if path == "/"
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_server_receive_headers_rejects_expired_early_events(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_datagram(
        SessionId(0),
        Bytes::from_static(b"early"),
        instant(1.0),
        instant(1.0),
    );
    fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(4),
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(8),
        instant(5.0),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(8.0),
        &mut h3_effects,
    );

    assert_eq!(fixture_server_connection.early_event_count, 0);
    assert_eq!(fixture_server_connection.earliest_early_event_at, None);
    assert_eq!(
        fixture_server_connection
            .stream_session_ids
            .get(&StreamId(8)),
        Some(&SessionId(0))
    );
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::RequestReceived { .. },
                ..
            }),
            Effect::Quic(QuicEffect::ResetStream {
                error_code: ERR_WT_BUFFERED_STREAM_REJECTED,
                stream_id: StreamId(4),
            }),
            Effect::Quic(QuicEffect::StopStream {
                error_code: ERR_WT_BUFFERED_STREAM_REJECTED,
                stream_id: StreamId(4),
            }),
            Effect::Quic(QuicEffect::ReceiveStopSending {
                stream_id: StreamId(8)
            })
        ]
    ));
    assert!(h3_effects.is_empty());

    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(8.5),
        &mut Vec::new(),
    );

    let read_effects =
        fixture_server_connection.read_datagram(SessionId(0), CommandId(101), instant(8.5));

    assert!(read_effects.is_empty());
}

#[rstest]
fn test_server_receive_headers_rejects_insufficient_peer_field_section_limit(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.peer_max_field_section_size =
        Some(utilities::field_size(b":status", b"200") - 1);
    fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(4),
        instant(0.5),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut h3_effects,
    );

    assert!(
        !fixture_server_connection
            .sessions
            .contains_key(&SessionId(0))
    );
    assert_eq!(fixture_server_connection.early_event_count, 0);
    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::ResetRequestStream {
                error_code: ERR_H3_REQUEST_REJECTED,
                stream_id: StreamId(0),
            },
            H3Effect::StopRequestStream {
                error_code: ERR_H3_REQUEST_REJECTED,
                stream_id: StreamId(0),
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
        ]
    ));
}

#[rstest]
fn test_server_receive_headers_rejects_max_sessions(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.peer_initial_max_data = 100;
    fixture_server_connection.max_sessions = 1;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers.clone(),
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.receive_stream(
        SessionId(4),
        StreamId(8),
        instant(0.5),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_headers(
        StreamId(4),
        fixture_headers,
        instant(1.0),
        &mut h3_effects,
    );

    assert_eq!(fixture_server_connection.sessions.len(), 1);
    assert_eq!(fixture_server_connection.early_event_count, 0);
    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::SendHeaders { .. },
            H3Effect::StopRequestStream {
                error_code: ERR_H3_GREASE,
                stream_id: StreamId(4),
            },
        ]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::ResetStream {
                error_code: ERR_WT_BUFFERED_STREAM_REJECTED,
                stream_id: StreamId(8),
            }),
            Effect::Quic(QuicEffect::StopStream {
                error_code: ERR_WT_BUFFERED_STREAM_REJECTED,
                stream_id: StreamId(8),
            }),
        ]
    ));
}

#[rstest]
fn test_server_receive_headers_rejects_missing_requirements(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.peer_h3_datagram = 0;
    fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(4),
        instant(0.5),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut h3_effects,
    );

    assert!(
        !fixture_server_connection
            .sessions
            .contains_key(&SessionId(0))
    );
    assert_eq!(fixture_server_connection.early_event_count, 0);
    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::ResetRequestStream {
                error_code: ERR_H3_MESSAGE_ERROR,
                stream_id: StreamId(0),
            },
            H3Effect::StopRequestStream {
                error_code: ERR_H3_MESSAGE_ERROR,
                stream_id: StreamId(0),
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
        ]
    ));
}

#[rstest]
fn test_server_receive_headers_rejects_non_https_scheme_before_session_limit(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    let headers = vec![
        (
            Bytes::from_static(b":method"),
            Bytes::from_static(b"CONNECT"),
        ),
        (
            Bytes::from_static(b":protocol"),
            Bytes::from_static(b"webtransport-h3"),
        ),
        (Bytes::from_static(b":scheme"), Bytes::from_static(b"http")),
        (Bytes::from_static(b":path"), Bytes::from_static(b"/wt")),
        (
            Bytes::from_static(b":authority"),
            Bytes::from_static(b"example.com"),
        ),
    ];
    fixture_server_connection.receive_stream(
        SessionId(4),
        StreamId(8),
        instant(0.5),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_headers(
        StreamId(4),
        headers,
        instant(1.0),
        &mut h3_effects,
    );

    assert_eq!(fixture_server_connection.sessions.len(), 1);
    assert_eq!(fixture_server_connection.early_event_count, 0);
    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::SendHeaders {
                end_stream: true,
                headers,
                stream_id: StreamId(4),
            },
            H3Effect::StopRequestStream {
                error_code: ERR_H3_GREASE,
                stream_id: StreamId(4),
            },
        ] if headers.as_slice() == [(Bytes::from_static(b":status"), Bytes::from_static(b"421"))]
    ));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::ResetStream {
                error_code: ERR_WT_BUFFERED_STREAM_REJECTED,
                stream_id: StreamId(8),
            }),
            Effect::Quic(QuicEffect::StopStream {
                error_code: ERR_WT_BUFFERED_STREAM_REJECTED,
                stream_id: StreamId(8),
            }),
        ]
    ));
}

#[rstest]
#[case(vec![
    (
        Bytes::from_static(b":method"),
        Bytes::from_static(b"CONNECT"),
    ),
    (
        Bytes::from_static(b":authority"),
        Bytes::from_static(b"example.com"),
    ),
])]
#[case(vec![
    (
        Bytes::from_static(b":method"),
        Bytes::from_static(b"CONNECT"),
    ),
    (
        Bytes::from_static(b":protocol"),
        Bytes::from_static(b"websocket"),
    ),
    (Bytes::from_static(b":scheme"), Bytes::from_static(b"https")),
    (Bytes::from_static(b":path"), Bytes::from_static(b"/wt")),
    (
        Bytes::from_static(b":authority"),
        Bytes::from_static(b"example.com"),
    ),
])]
#[case(vec![
    (Bytes::from_static(b":method"), Bytes::from_static(b"GET")),
    (Bytes::from_static(b":scheme"), Bytes::from_static(b"https")),
    (Bytes::from_static(b":path"), Bytes::from_static(b"/wt")),
    (
        Bytes::from_static(b":authority"),
        Bytes::from_static(b"example.com"),
    ),
])]
fn test_server_receive_headers_rejects_unsupported_request(
    mut fixture_server_connection: Connection,
    #[case] headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(4),
        instant(0.5),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_headers(
        StreamId(0),
        headers,
        instant(1.0),
        &mut h3_effects,
    );

    assert!(
        !fixture_server_connection
            .sessions
            .contains_key(&SessionId(0))
    );
    assert_eq!(fixture_server_connection.early_event_count, 0);
    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::SendHeaders {
                end_stream: true,
                headers,
                stream_id: StreamId(0),
            },
            H3Effect::StopRequestStream {
                error_code: ERR_H3_GREASE,
                stream_id: StreamId(0),
            },
        ] if headers.as_slice() == [(Bytes::from_static(b":status"), Bytes::from_static(b"501"))]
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
        ]
    ));
}

#[rstest]
fn test_server_receive_headers_replay_aborted_session_rejects_early_events(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_settings(
        &H3Settings {
            wt_initial_max_data: Some(4 * 1024 * 1024),
            wt_initial_max_streams_bidi: Some(10),
            wt_initial_max_streams_uni: Some(10),
            ..Default::default()
        },
        instant(0.5),
        &mut Vec::new(),
    );
    for index in 1..=12 {
        fixture_server_connection.receive_stream(
            SessionId(0),
            StreamId(index * 4),
            instant(0.5),
            &mut Vec::new(),
        );
    }

    let effects = fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );

    assert!(
        !fixture_server_connection
            .sessions
            .contains_key(&SessionId(0))
    );
    assert_eq!(fixture_server_connection.early_event_count, 0);
    assert!(!fixture_server_connection.has_stream(StreamId(48)));
    assert!(matches!(
        effects.as_slice(),
        [
            ..,
            Effect::Quic(QuicEffect::ResetStream {
                error_code: ERR_WT_BUFFERED_STREAM_REJECTED,
                stream_id: StreamId(48),
            }),
            Effect::Quic(QuicEffect::StopStream {
                error_code: ERR_WT_BUFFERED_STREAM_REJECTED,
                stream_id: StreamId(48),
            })
        ]
    ));
}

#[rstest]
fn test_server_receive_headers_replays_early_events(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_datagram(
        SessionId(0),
        Bytes::from_static(b"early"),
        instant(0.5),
        instant(0.5),
    );
    fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(4),
        instant(0.5),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut h3_effects,
    );

    assert_eq!(fixture_server_connection.early_event_count, 0);
    assert_eq!(
        fixture_server_connection
            .stream_session_ids
            .get(&StreamId(4)),
        Some(&SessionId(0))
    );
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::RequestReceived { .. },
                ..
            }),
            Effect::Quic(QuicEffect::ReceiveStopSending {
                stream_id: StreamId(4)
            })
        ]
    ));
    assert!(h3_effects.is_empty());

    let accept_effects = fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.5),
        &mut Vec::new(),
    );

    assert!(accept_effects.iter().any(|effect| matches!(
        effect,
        Effect::User(UserEffect::EmitStreamEvent {
            event: StreamEvent::Opened { .. },
            stream_id: StreamId(4),
        })
    )));
}

#[rstest]
fn test_server_receive_headers_wrong_state_rejects(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Closed;
    fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(4),
        instant(0.5),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut h3_effects,
    );

    assert_eq!(fixture_server_connection.early_event_count, 0);
    assert!(matches!(
        h3_effects.as_slice(),
        [
            H3Effect::ResetRequestStream {
                error_code: ERR_H3_REQUEST_REJECTED,
                stream_id: StreamId(0),
            },
            H3Effect::StopRequestStream {
                error_code: ERR_H3_REQUEST_REJECTED,
                stream_id: StreamId(0),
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
        ]
    ));
}

#[rstest]
fn test_stop_stream_delegates(mut fixture_server_connection: Connection, fixture_headers: Headers) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.create_stream(SessionId(0), CommandId(101), false, &mut Vec::new());
    fixture_server_connection.handle_stream_created(
        SessionId(0),
        StreamId(1),
        CommandId(101),
        false,
        instant(2.0),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.stop_stream(
        StreamId(1),
        CommandId(102),
        ApplicationErrorCode(0),
        &mut h3_effects,
    );

    assert!(fixture_server_connection.has_stream(StreamId(1)));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::StopStream {
                stream_id: StreamId(1),
                ..
            }),
            Effect::User(UserEffect::CompleteCommand {
                command_id: CommandId(102),
                ..
            })
        ]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_stop_stream_not_found(mut fixture_server_connection: Connection) {
    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.stop_stream(
        StreamId(4),
        CommandId(100),
        ApplicationErrorCode(0),
        &mut h3_effects,
    );

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::ReturnCommand {
            command_id: CommandId(100)
        })]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_stop_stream_removes_closed_stream(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.5),
        &mut Vec::new(),
    );
    fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(2),
        instant(2.0),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.stop_stream(
        StreamId(2),
        CommandId(101),
        ApplicationErrorCode(0),
        &mut h3_effects,
    );

    assert!(!fixture_server_connection.has_stream(StreamId(2)));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::StopStream {
                stream_id: StreamId(2),
                ..
            }),
            Effect::User(UserEffect::CompleteCommand {
                command_id: CommandId(101),
                ..
            }),
            Effect::User(UserEffect::EmitStreamEvent {
                event: StreamEvent::Closed { .. },
                stream_id: StreamId(2),
            })
        ]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_write_stream_delegates(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.peer_initial_max_data = 1000;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.5),
        &mut Vec::new(),
    );
    fixture_server_connection.create_stream(SessionId(0), CommandId(101), false, &mut Vec::new());
    fixture_server_connection.handle_stream_created(
        SessionId(0),
        StreamId(1),
        CommandId(101),
        false,
        instant(2.0),
        &mut Vec::new(),
    );

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.write_stream(
        StreamId(1),
        CommandId(102),
        Bytes::from_static(b"data"),
        false,
        &mut h3_effects,
    );

    assert!(fixture_server_connection.has_stream(StreamId(1)));
    assert!(matches!(
        effects.as_slice(),
        [Effect::Quic(QuicEffect::SendStreamData {
            command_id: Some(CommandId(102)),
            data,
            end_stream: false,
            stream_id: StreamId(1),
        })] if data.as_ref() == b"data"
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_write_stream_not_found(mut fixture_server_connection: Connection) {
    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.write_stream(
        StreamId(4),
        CommandId(100),
        Bytes::new(),
        true,
        &mut h3_effects,
    );

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::ReturnCommand {
            command_id: CommandId(100)
        })]
    ));
    assert!(h3_effects.is_empty());
}

#[rstest]
fn test_write_stream_removes_stale_stream(
    mut fixture_server_connection: Connection,
    fixture_headers: Headers,
) {
    fixture_server_connection.state = ConnectionState::Connected;
    fixture_server_connection.receive_headers(
        StreamId(0),
        fixture_headers,
        instant(1.0),
        &mut Vec::new(),
    );
    fixture_server_connection.accept_session(
        SessionId(0),
        CommandId(100),
        vec![],
        None,
        instant(1.5),
        &mut Vec::new(),
    );
    fixture_server_connection.receive_stream(
        SessionId(0),
        StreamId(4),
        instant(2.0),
        &mut Vec::new(),
    );
    fixture_server_connection.close_session(
        SessionId(0),
        CommandId(101),
        ApplicationErrorCode(0),
        None,
        &mut Vec::new(),
    );
    assert!(fixture_server_connection.has_stream(StreamId(4)));

    let mut h3_effects = Vec::new();
    let effects = fixture_server_connection.write_stream(
        StreamId(4),
        CommandId(102),
        Bytes::from_static(b"data"),
        false,
        &mut h3_effects,
    );

    assert!(!fixture_server_connection.has_stream(StreamId(4)));
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::ReturnCommand {
            command_id: CommandId(102)
        })]
    ));
    assert!(h3_effects.is_empty());
}
