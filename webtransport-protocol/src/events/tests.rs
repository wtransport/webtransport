//! Unit tests for the `crate::events` module.

use std::borrow::Cow;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use rstest::{fixture, rstest};

use super::*;
use crate::types::{
    ApplicationErrorCode, CommandError, CommandId, CommandResult, ConnectionDiagnostics,
    ConnectionError, ConnectionState, ConnectionTermination, H3ErrorCode, H3Settings, Headers,
    SessionDiagnostics, SessionError, SessionId, SessionState, StreamDiagnostics, StreamDirection,
    StreamId, StreamReceiveState, StreamSendState,
};

fn instant(seconds: f64) -> Instant {
    static ORIGIN: LazyLock<Instant> = LazyLock::new(Instant::now);

    *ORIGIN + Duration::from_secs_f64(seconds)
}

#[fixture]
fn fixture_application_error_code() -> ApplicationErrorCode {
    ApplicationErrorCode(404)
}

#[fixture]
fn fixture_command_id() -> CommandId {
    CommandId(100)
}

#[fixture]
fn fixture_data() -> Bytes {
    Bytes::from_static(b"payload_data")
}

#[fixture]
fn fixture_error_code() -> H3ErrorCode {
    H3ErrorCode(404)
}

#[fixture]
fn fixture_header() -> Bytes {
    Bytes::from_static(b"header_data")
}

#[fixture]
fn fixture_headers() -> Headers {
    vec![
        (Bytes::from("content-type"), Bytes::from("application/json")),
        (Bytes::from("user-agent"), Bytes::from("rust-client")),
    ]
}

#[fixture]
fn fixture_session_id() -> SessionId {
    SessionId(2)
}

#[fixture]
fn fixture_stream_id() -> StreamId {
    StreamId(4)
}

#[rstest]
fn test_command_result_stream_data_content_success(fixture_data: Bytes) {
    let result = CommandResult::StreamData(fixture_data.clone());

    assert!(matches!(result, CommandResult::StreamData(_)));

    if let CommandResult::StreamData(data) = result {
        assert_eq!(data, fixture_data);
    }
}

#[rstest]
#[case::connection_diagnostics(CommandResult::ConnectionDiagnostics(Box::new(ConnectionDiagnostics {
    connected_at: None,
    error: None,
    is_client: true,
    local_goaway_sent: false,
    peer_enable_connect_protocol: 1,
    peer_goaway_received: false,
    peer_h3_datagram: 1,
    peer_initial_max_data: 0,
    peer_initial_max_streams_bidi: 0,
    peer_initial_max_streams_uni: 0,
    peer_max_datagram_frame_size_received: true,
    peer_max_field_section_size: None,
    peer_settings_received: true,
    peer_wt_enabled: 1,
    state: ConnectionState::Connected,
})))]
#[case::datagram(CommandResult::Datagram(Bytes::from_static(b"datagram")))]
#[case::keying_material(CommandResult::KeyingMaterial(Bytes::from_static(b"key")))]
#[case::none(CommandResult::None)]
#[case::session_diagnostics(CommandResult::SessionDiagnostics(Box::new(SessionDiagnostics {
    created_at: instant(0.0),
    data_consumed: 0,
    data_received: 0,
    data_sent: 0,
    flow_control_negotiated: true,
    headers: vec![],
    is_client: false,
    local_max_data: 0,
    local_max_streams_bidi: 0,
    local_max_streams_uni: 0,
    local_streams_bidi_opened: 0,
    local_streams_uni_opened: 0,
    path: "/".to_owned(),
    peer_max_data: 0,
    peer_max_streams_bidi: 0,
    peer_max_streams_uni: 0,
    peer_streams_bidi_closed: 0,
    peer_streams_bidi_opened: 0,
    peer_streams_uni_closed: 0,
    peer_streams_uni_opened: 0,
    ready_at: None,
    response_headers: None,
    session_id: SessionId(1),
    state: SessionState::Connected,
    status_code: None,
    wt_available_protocols: None,
    wt_protocol: None,
})))]
#[case::session_id(CommandResult::SessionId(SessionId(1)))]
#[case::stream_data(CommandResult::StreamData(Bytes::from_static(b"data")))]
#[case::stream_diagnostics(CommandResult::StreamDiagnostics(Box::new(StreamDiagnostics {
    created_at: instant(0.0),
    direction: StreamDirection::Bidirectional,
    is_peer_initiated: false,
    receive_error: None,
    receive_state: Some(StreamReceiveState::Receive),
    send_error: None,
    send_state: Some(StreamSendState::Ready),
    session_id: SessionId(1),
    stream_id: StreamId(1),
})))]
#[case::stream_id(CommandResult::StreamId(StreamId(2)))]
fn test_command_result_variants_instantiation_success(#[case] result: CommandResult) {
    let debug_output = format!("{result:?}");

    assert!(!debug_output.is_empty());
}

#[test]
fn test_effect_from_class_success() {
    let quic_effect = Effect::from(QuicEffect::GetRemoteAddress {
        command_id: CommandId(100),
    });
    let tls_effect = Effect::from(TlsEffect::GetPeerCertificates {
        command_id: CommandId(100),
    });
    let user_effect = Effect::from(UserEffect::ReturnCommand {
        command_id: CommandId(100),
    });

    assert!(matches!(quic_effect, Effect::Quic(_)));
    assert!(matches!(tls_effect, Effect::Tls(_)));
    assert!(matches!(user_effect, Effect::User(_)));
}

#[rstest]
fn test_event_clone_integrity_success(fixture_session_id: SessionId, fixture_data: Bytes) {
    let original = H3Event::DatagramReceived {
        data: fixture_data.clone(),
        session_id: fixture_session_id,
    };

    let cloned = original.clone();

    assert!(matches!(
        (&original, &cloned),
        (
            H3Event::DatagramReceived { .. },
            H3Event::DatagramReceived { .. }
        )
    ));

    if let (
        H3Event::DatagramReceived {
            data: original_data,
            session_id: original_session_id,
        },
        H3Event::DatagramReceived {
            data: cloned_data,
            session_id: cloned_session_id,
        },
    ) = (original, cloned)
    {
        assert_eq!(original_session_id, cloned_session_id);
        assert_eq!(original_data, cloned_data);
    }
}

#[test]
fn test_event_from_class_success() {
    let internal_event = Event::from(InternalEvent::PruneEarlyEvents);
    let quic_event = Event::from(QuicEvent::StreamReceived {
        stream_id: StreamId(4),
    });
    let user_event = Event::from(UserEvent::GetRemoteAddress {
        command_id: CommandId(100),
    });

    assert!(matches!(internal_event, Event::Internal(_)));
    assert!(matches!(quic_event, Event::Quic(_)));
    assert!(matches!(user_event, Event::User(_)));
}

#[rstest]
fn test_h3_effect_create_request_stream_success(fixture_command_id: CommandId) {
    let effect = H3Effect::CreateRequestStream {
        command_id: fixture_command_id,
    };

    let debug_output = format!("{effect:?}");
    assert!(debug_output.contains("CreateRequestStream"));
    assert!(debug_output.contains(&fixture_command_id.to_string()));
}

#[rstest]
fn test_h3_effect_send_headers_lifecycle_success(
    fixture_stream_id: StreamId,
    fixture_headers: Headers,
) {
    let effect = H3Effect::SendHeaders {
        end_stream: true,
        headers: fixture_headers.clone(),
        stream_id: fixture_stream_id,
    };

    let cloned = effect.clone();

    assert!(matches!(
        (&effect, &cloned),
        (H3Effect::SendHeaders { .. }, H3Effect::SendHeaders { .. })
    ));

    if let (
        H3Effect::SendHeaders {
            end_stream: original_end_stream,
            headers: original_headers,
            stream_id: original_stream_id,
        },
        H3Effect::SendHeaders {
            end_stream: cloned_end_stream,
            headers: cloned_headers,
            stream_id: cloned_stream_id,
        },
    ) = (effect, cloned)
    {
        assert_eq!(original_stream_id, cloned_stream_id);
        assert_eq!(original_headers, cloned_headers);
        assert_eq!(original_end_stream, cloned_end_stream);
    }
}

#[rstest]
fn test_h3_event_settings_received_instantiation_success() {
    let event = H3Event::SettingsReceived {
        settings: H3Settings::default(),
    };

    assert!(matches!(event, H3Event::SettingsReceived { .. }));
}

#[rstest]
fn test_h3_event_webtransport_stream_created_debug_formatting_success(
    fixture_command_id: CommandId,
    fixture_stream_id: StreamId,
    fixture_session_id: SessionId,
) {
    let event = H3Event::WebTransportStreamCreated {
        command_id: fixture_command_id,
        is_unidirectional: true,
        session_id: fixture_session_id,
        stream_id: fixture_stream_id,
    };

    let debug_output = format!("{event:?}");

    assert!(debug_output.contains("WebTransportStreamCreated"));
    assert!(debug_output.contains("is_unidirectional: true"));
}

#[rstest]
fn test_quic_effect_send_datagram_structure_success(
    fixture_command_id: CommandId,
    fixture_header: Bytes,
    fixture_data: Bytes,
) {
    let effect = Effect::Quic(QuicEffect::SendDatagram {
        command_id: fixture_command_id,
        header: fixture_header.clone(),
        payload: fixture_data.clone(),
    });

    assert!(matches!(
        effect,
        Effect::Quic(QuicEffect::SendDatagram { .. })
    ));

    if let Effect::Quic(QuicEffect::SendDatagram {
        command_id,
        header,
        payload,
    }) = effect
    {
        assert_eq!(command_id, fixture_command_id);
        assert_eq!(header, fixture_header);
        assert_eq!(payload, fixture_data);
    }
}

#[rstest]
fn test_quic_event_connection_closed_properties_success(fixture_error_code: H3ErrorCode) {
    let reason: Cow<'static, str> = Cow::Owned("closed by peer".to_owned());
    let event = Event::Quic(QuicEvent::ConnectionClosed {
        error: Arc::new(ConnectionError {
            h3_error_code: Some(fixture_error_code),
            quic_error_code: None,
            reason: Some(reason.clone()),
            termination: ConnectionTermination::PeerClose,
        }),
    });

    assert!(matches!(
        event,
        Event::Quic(QuicEvent::ConnectionClosed { .. })
    ));

    if let Event::Quic(QuicEvent::ConnectionClosed { error }) = event {
        assert_eq!(error.h3_error_code, Some(fixture_error_code));
        assert_eq!(error.reason, Some(reason));
    }
}

#[rstest]
fn test_quic_event_stop_sending_received_success(
    fixture_stream_id: StreamId,
    fixture_error_code: H3ErrorCode,
) {
    let event = Event::Quic(QuicEvent::StopSendingReceived {
        error_code: fixture_error_code,
        stream_id: fixture_stream_id,
    });

    let debug_output = format!("{event:?}");
    assert!(debug_output.contains("StopSendingReceived"));
    assert!(debug_output.contains(&fixture_stream_id.to_string()));
}

#[rstest]
fn test_tls_effect_get_keying_material_success(fixture_command_id: CommandId, fixture_data: Bytes) {
    let effect = Effect::Tls(TlsEffect::GetKeyingMaterial {
        command_id: fixture_command_id,
        context: fixture_data,
        label: "EXPORTER-test".to_owned(),
        length: 32,
    });

    let debug_output = format!("{effect:?}");
    assert!(debug_output.contains("GetKeyingMaterial"));
    assert!(debug_output.contains("EXPORTER-test"));
}

#[rstest]
fn test_user_effect_emit_session_event_optional_fields_none_success(fixture_session_id: SessionId) {
    let effect = Effect::User(UserEffect::EmitSessionEvent {
        event: SessionEvent::Closed {
            connection_error: None,
            error: Arc::new(SessionError {
                error_code: None,
                reason: None,
                response_headers: None,
                status_code: None,
            }),
        },
        session_id: fixture_session_id,
    });

    assert!(matches!(
        effect,
        Effect::User(UserEffect::EmitSessionEvent { .. })
    ));

    if let Effect::User(UserEffect::EmitSessionEvent {
        event: SessionEvent::Closed {
            connection_error,
            error,
        },
        ..
    }) = effect
    {
        assert!(connection_error.is_none());
        assert!(error.error_code.is_none());
        assert!(error.reason.is_none());
        assert!(error.response_headers.is_none());
        assert!(error.status_code.is_none());
    }
}

#[rstest]
fn test_user_effect_emit_session_event_optional_fields_some_success(
    fixture_session_id: SessionId,
    fixture_headers: Headers,
    fixture_application_error_code: ApplicationErrorCode,
) {
    let effect = Effect::User(UserEffect::EmitSessionEvent {
        event: SessionEvent::Closed {
            connection_error: Some(Arc::new(ConnectionError {
                h3_error_code: None,
                quic_error_code: None,
                reason: None,
                termination: ConnectionTermination::IdleTimeout,
            })),
            error: Arc::new(SessionError {
                error_code: Some(fixture_application_error_code),
                reason: Some("OK".to_owned()),
                response_headers: Some(fixture_headers.clone()),
                status_code: Some(403),
            }),
        },
        session_id: fixture_session_id,
    });

    assert!(matches!(
        effect,
        Effect::User(UserEffect::EmitSessionEvent { .. })
    ));

    if let Effect::User(UserEffect::EmitSessionEvent {
        event: SessionEvent::Closed {
            connection_error,
            error,
        },
        ..
    }) = effect
    {
        assert!(connection_error.is_some());
        assert_eq!(error.error_code, Some(fixture_application_error_code));
        assert_eq!(error.reason, Some("OK".to_owned()));
        assert_eq!(error.response_headers, Some(fixture_headers));
        assert_eq!(error.status_code, Some(403));
    }
}

#[rstest]
fn test_user_effect_emit_stream_event_full_fields_success(
    fixture_stream_id: StreamId,
    fixture_session_id: SessionId,
) {
    let effect = Effect::User(UserEffect::EmitStreamEvent {
        event: StreamEvent::Opened {
            direction: StreamDirection::Bidirectional,
            is_peer_initiated: true,
            session_id: fixture_session_id,
        },
        stream_id: fixture_stream_id,
    });

    assert!(matches!(
        effect,
        Effect::User(UserEffect::EmitStreamEvent { .. })
    ));

    if let Effect::User(UserEffect::EmitStreamEvent {
        event:
            StreamEvent::Opened {
                direction,
                is_peer_initiated,
                session_id,
            },
        ..
    }) = effect
    {
        assert_eq!(direction, StreamDirection::Bidirectional);
        assert!(is_peer_initiated);
        assert_eq!(session_id, fixture_session_id);
    }
}

#[rstest]
fn test_user_effect_fail_command_structure_success(
    fixture_command_id: CommandId,
    fixture_application_error_code: ApplicationErrorCode,
) {
    let effect = Effect::User(UserEffect::FailCommand {
        command_id: fixture_command_id,
        error: CommandError::StreamTerminated {
            error_code: Some(fixture_application_error_code),
        },
        reason: Cow::Borrowed("failed"),
    });

    assert!(matches!(
        effect,
        Effect::User(UserEffect::FailCommand { .. })
    ));

    if let Effect::User(UserEffect::FailCommand {
        error: CommandError::StreamTerminated { error_code },
        ..
    }) = effect
    {
        assert_eq!(error_code, Some(fixture_application_error_code));
    }
}

#[rstest]
fn test_user_event_accept_session_success(
    fixture_command_id: CommandId,
    fixture_session_id: SessionId,
    fixture_headers: Headers,
) {
    let event = Event::User(UserEvent::AcceptSession {
        command_id: fixture_command_id,
        headers: fixture_headers,
        session_id: fixture_session_id,
        wt_protocol: Some("webtransport".to_owned()),
    });

    let debug_output = format!("{event:?}");
    assert!(debug_output.contains("AcceptSession"));
    assert!(debug_output.contains("user-agent"));
    assert!(debug_output.contains("webtransport"));
}

#[rstest]
fn test_user_event_create_session_success(fixture_command_id: CommandId, fixture_headers: Headers) {
    let event = Event::User(UserEvent::CreateSession {
        command_id: fixture_command_id,
        headers: fixture_headers,
        path: "/path".to_owned(),
        wt_available_protocols: Some(vec!["p1".to_owned()]),
    });

    let debug_output = format!("{event:?}");
    assert!(debug_output.contains("CreateSession"));
    assert!(debug_output.contains("/path"));
    assert!(debug_output.contains("p1"));
}

#[rstest]
#[case::session(UserEvent::CancelCreateSessionCommand { command_id: CommandId(100) })]
#[case::stream(UserEvent::CancelCreateStreamCommand { command_id: CommandId(100), session_id: SessionId(2) })]
fn test_user_event_dispatched_command_id_cancel_returns_none(#[case] event: UserEvent) {
    let command_id = event.dispatched_command_id();

    assert_eq!(command_id, None);
}

#[rstest]
#[case::close_connection(UserEvent::CloseConnection { command_id: CommandId(100), error_code: H3ErrorCode(0), reason: None })]
#[case::create_session(UserEvent::CreateSession { command_id: CommandId(100), headers: vec![], path: "/".to_owned(), wt_available_protocols: None })]
#[case::create_stream(UserEvent::CreateStream { command_id: CommandId(100), is_unidirectional: false, session_id: SessionId(2) })]
#[case::get_remote_address(UserEvent::GetRemoteAddress { command_id: CommandId(100) })]
#[case::read_stream(UserEvent::ReadStream { command_id: CommandId(100), max_size: 1, stream_id: StreamId(4) })]
fn test_user_event_dispatched_command_id_returns_command_id(#[case] event: UserEvent) {
    let command_id = event.dispatched_command_id();

    assert_eq!(command_id, Some(CommandId(100)));
}

#[rstest]
fn test_user_event_get_keying_material_success(
    fixture_command_id: CommandId,
    fixture_session_id: SessionId,
    fixture_data: Bytes,
) {
    let event = Event::User(UserEvent::GetKeyingMaterial {
        command_id: fixture_command_id,
        context: fixture_data,
        label: "EXPORTER-test".to_owned(),
        length: 32,
        session_id: fixture_session_id,
    });

    let debug_output = format!("{event:?}");
    assert!(debug_output.contains("GetKeyingMaterial"));
    assert!(debug_output.contains("EXPORTER-test"));
}

#[rstest]
fn test_user_event_reject_session_success(
    fixture_command_id: CommandId,
    fixture_session_id: SessionId,
    fixture_headers: Headers,
) {
    let event = Event::User(UserEvent::RejectSession {
        command_id: fixture_command_id,
        headers: fixture_headers,
        session_id: fixture_session_id,
        status_code: 403,
    });

    let debug_output = format!("{event:?}");
    assert!(debug_output.contains("RejectSession"));
    assert!(debug_output.contains("user-agent"));
    assert!(debug_output.contains("403"));
}

#[rstest]
fn test_user_event_stop_stream_success(
    fixture_command_id: CommandId,
    fixture_stream_id: StreamId,
    fixture_application_error_code: ApplicationErrorCode,
) {
    let event = Event::User(UserEvent::StopStream {
        command_id: fixture_command_id,
        error_code: fixture_application_error_code,
        stream_id: fixture_stream_id,
    });

    let debug_output = format!("{event:?}");
    assert!(debug_output.contains("StopStream"));
    assert!(debug_output.contains(&fixture_command_id.to_string()));
}
