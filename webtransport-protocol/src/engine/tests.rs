//! Unit tests for the `crate::engine` module.

use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use rstest::{fixture, rstest};

use super::*;
use crate::configuration::{Configuration, EarlyEventConfiguration};
use crate::constants::{
    ERR_H3_GENERAL_PROTOCOL_ERROR, ERR_H3_GREASE, ERR_H3_MESSAGE_ERROR, ERR_H3_REQUEST_CANCELLED,
    ERR_H3_REQUEST_REJECTED, ERR_WT_ALPN_ERROR, ERR_WT_BUFFERED_STREAM_REJECTED,
    ERR_WT_REQUIREMENTS_NOT_MET, ERR_WT_SESSION_GONE, H3_FRAME_TYPE_SETTINGS,
    H3_STREAM_TYPE_CONTROL, QUIC_VARINT_LIMIT, SETTINGS_ENABLE_CONNECT_PROTOCOL,
    SETTINGS_H3_DATAGRAM, SETTINGS_WT_ENABLED,
};
use crate::events::{
    ConnectionEvent, Effect, Event, H3Event, InternalEvent, QuicEffect, QuicEvent, SessionEvent,
    StreamEvent, TlsEffect, UserEffect, UserEvent,
};
use crate::h3::H3;
use crate::types::{
    ApplicationErrorCode, CommandError, CommandId, CommandResult, ConnectionError,
    ConnectionTermination, H3Capsule, H3ErrorCode, H3Settings, SessionId, StreamId,
};
use crate::utilities;

fn accept_session(engine: &mut Engine) {
    let headers = vec![
        (
            Bytes::from_static(b":method"),
            Bytes::from_static(b"CONNECT"),
        ),
        (Bytes::from_static(b":scheme"), Bytes::from_static(b"https")),
        (
            Bytes::from_static(b":authority"),
            Bytes::from_static(b"localhost"),
        ),
        (Bytes::from_static(b":path"), Bytes::from_static(b"/")),
        (
            Bytes::from_static(b":protocol"),
            Bytes::from_static(b"webtransport-h3"),
        ),
    ];
    let request_effects = H3::send_headers(StreamId(0), &headers, false);
    let mut request = BytesMut::new();
    for effect in request_effects {
        if let QuicEffect::SendStreamData { data, .. } = effect {
            request.extend_from_slice(&data);
        }
    }
    let request = request.freeze();

    engine.handle_event(
        Event::Quic(QuicEvent::ConnectionEstablished {
            max_datagram_frame_size_received: true,
        }),
        instant(0.0),
    );
    engine.handle_h3_event(
        H3Event::SettingsReceived {
            settings: create_client_settings(),
        },
        instant(0.0),
    );
    engine.handle_event(
        Event::Quic(QuicEvent::StreamReceived {
            stream_id: StreamId(0),
        }),
        instant(0.0),
    );
    for data in [request.slice(..1), request.slice(1..)] {
        engine.handle_event(
            Event::Quic(QuicEvent::StreamDataReceived {
                data,
                stream_ended: false,
                stream_id: StreamId(0),
            }),
            instant(0.0),
        );
    }
    let effects = engine.handle_event(
        Event::User(UserEvent::AcceptSession {
            command_id: CommandId(1),
            headers: vec![],
            session_id: SessionId(0),
            wt_protocol: None,
        }),
        instant(0.0),
    );

    assert!(effects.iter().any(|effect| matches!(
        effect,
        Effect::User(UserEffect::EmitSessionEvent {
            event: SessionEvent::Ready { .. },
            ..
        })
    )));
}

fn create_client_settings() -> H3Settings {
    H3Settings {
        h3_datagram: Some(1),
        ..Default::default()
    }
}

fn create_local_streams(engine: &mut Engine) -> Vec<Effect> {
    let control_stream_id = if engine.connection.is_client() { 2 } else { 3 };
    let effects: Vec<Effect> = [
        control_stream_id,
        control_stream_id + 4,
        control_stream_id + 8,
    ]
    .into_iter()
    .flat_map(|stream_id| {
        engine.handle_event(
            Event::Quic(QuicEvent::StreamCreated {
                command_id: None,
                is_unidirectional: true,
                session_id: None,
                stream_id: StreamId(stream_id),
            }),
            instant(0.0),
        )
    })
    .collect();

    assert_eq!(effects.len(), 3);

    effects
}

fn create_server_settings() -> H3Settings {
    H3Settings {
        enable_connect_protocol: Some(1),
        h3_datagram: Some(1),
        wt_enabled: Some(1),
        ..Default::default()
    }
}

fn create_test_engine(authority: Option<String>) -> Engine {
    let early_event_configuration = authority.is_none().then(EarlyEventConfiguration::default);

    Engine::new(
        authority,
        &Configuration::default(),
        early_event_configuration,
        100,
        0,
    )
}

fn instant(seconds: f64) -> Instant {
    static ORIGIN: LazyLock<Instant> = LazyLock::new(Instant::now);

    *ORIGIN + Duration::from_secs_f64(seconds)
}

#[fixture]
fn fixture_engine_client() -> Engine {
    create_test_engine(Some("localhost".into()))
}

#[fixture]
fn fixture_engine_server() -> Engine {
    create_test_engine(None)
}

#[rstest]
fn test_buffer_create_stream_when_connecting(mut fixture_engine_client: Engine) {
    let event = Event::User(UserEvent::CreateStream {
        command_id: CommandId(100),
        is_unidirectional: true,
        session_id: SessionId(0),
    });

    let effects = fixture_engine_client.handle_event(event, instant(0.0));

    assert!(
        !effects
            .iter()
            .any(|effect| matches!(effect, Effect::Quic(QuicEffect::CreateStream { .. })))
    );
    assert_eq!(fixture_engine_client.pending_user_events.len(), 1);
}

#[rstest]
fn test_buffer_user_events_when_connecting(mut fixture_engine_client: Engine) {
    fixture_engine_client.handle_event(
        Event::Quic(QuicEvent::ConnectionEstablished {
            max_datagram_frame_size_received: true,
        }),
        instant(0.0),
    );
    let event = Event::User(UserEvent::CreateSession {
        command_id: CommandId(100),
        headers: vec![],
        path: "/".into(),
        wt_available_protocols: None,
    });

    let effects = fixture_engine_client.handle_event(event, instant(0.0));

    assert!(
        !effects
            .iter()
            .any(|effect| matches!(effect, Effect::Quic(QuicEffect::CreateStream { .. })))
    );

    assert_eq!(fixture_engine_client.pending_user_events.len(), 1);
}

#[rstest]
fn test_buffer_user_events_when_idle(mut fixture_engine_client: Engine) {
    let event = Event::User(UserEvent::CreateSession {
        command_id: CommandId(100),
        headers: vec![],
        path: "/".into(),
        wt_available_protocols: None,
    });

    let effects = fixture_engine_client.handle_event(event, instant(0.0));

    assert_eq!(fixture_engine_client.pending_user_events.len(), 1);
    assert!(
        !effects
            .iter()
            .any(|effect| matches!(effect, Effect::Quic(QuicEffect::CreateStream { .. })))
    );
}

#[rstest]
fn test_client_immediate_actions_when_connected(mut fixture_engine_client: Engine) {
    fixture_engine_client.handle_event(
        Event::Quic(QuicEvent::ConnectionEstablished {
            max_datagram_frame_size_received: true,
        }),
        instant(0.0),
    );
    fixture_engine_client.handle_h3_event(
        H3Event::SettingsReceived {
            settings: create_server_settings(),
        },
        instant(0.0),
    );

    let session_event = Event::User(UserEvent::CreateSession {
        command_id: CommandId(100),
        headers: vec![],
        path: "/".into(),
        wt_available_protocols: None,
    });
    let effects = fixture_engine_client.handle_event(session_event, instant(0.0));
    assert!(fixture_engine_client.pending_user_events.is_empty());
    assert!(
        effects
            .iter()
            .any(|effect| matches!(effect, Effect::Quic(QuicEffect::CreateStream { .. })))
    );

    let stream_event = Event::User(UserEvent::CreateStream {
        command_id: CommandId(101),
        is_unidirectional: true,
        session_id: SessionId(0),
    });
    let effects_stream = fixture_engine_client.handle_event(stream_event, instant(0.0));

    assert!(fixture_engine_client.pending_user_events.is_empty());
    assert!(!effects_stream.is_empty());
}

#[rstest]
fn test_client_receives_settings_via_raw_data(mut fixture_engine_client: Engine) {
    create_local_streams(&mut fixture_engine_client);

    let mut payload = BytesMut::new();
    for identifier in [
        SETTINGS_ENABLE_CONNECT_PROTOCOL,
        SETTINGS_H3_DATAGRAM,
        SETTINGS_WT_ENABLED,
    ] {
        utilities::write_varint(&mut payload, identifier);
        utilities::write_varint(&mut payload, 1);
    }
    let mut frame = BytesMut::new();
    utilities::write_varint(&mut frame, H3_FRAME_TYPE_SETTINGS);
    utilities::write_varint(&mut frame, payload.len() as u64);
    frame.extend_from_slice(&payload);

    let mut stream_type = BytesMut::new();
    utilities::write_varint(&mut stream_type, H3_STREAM_TYPE_CONTROL);
    fixture_engine_client.handle_event(
        Event::Quic(QuicEvent::StreamReceived {
            stream_id: StreamId(3),
        }),
        instant(0.0),
    );
    fixture_engine_client.handle_event(
        Event::Quic(QuicEvent::StreamDataReceived {
            data: stream_type.freeze(),
            stream_ended: false,
            stream_id: StreamId(3),
        }),
        instant(0.0),
    );
    let effects = fixture_engine_client.handle_event(
        Event::Quic(QuicEvent::StreamDataReceived {
            data: frame.freeze(),
            stream_ended: false,
            stream_id: StreamId(3),
        }),
        instant(0.0),
    );

    assert!(matches!(
        effects.as_slice(),
        [Effect::Quic(QuicEffect::ReceiveStreamData {
            max_size: u64::MAX,
            stream_id: StreamId(3),
        })]
    ));

    let established_effects = fixture_engine_client.handle_event(
        Event::Quic(QuicEvent::ConnectionEstablished {
            max_datagram_frame_size_received: true,
        }),
        instant(1.0),
    );

    assert!(fixture_engine_client.connection.is_connected());
    assert!(established_effects.iter().any(|effect| matches!(
        effect,
        Effect::User(UserEffect::EmitConnectionEvent {
            event: ConnectionEvent::Established,
        })
    )));
}

#[rstest]
fn test_client_requirements_not_met_closes_connection(mut fixture_engine_client: Engine) {
    fixture_engine_client.handle_h3_event(
        H3Event::SettingsReceived {
            settings: create_server_settings(),
        },
        instant(0.0),
    );

    let effects = fixture_engine_client.handle_event(
        Event::Quic(QuicEvent::ConnectionEstablished {
            max_datagram_frame_size_received: false,
        }),
        instant(1.0),
    );

    assert!(!fixture_engine_client.connection.is_connected());
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::CreateStream { .. }),
            Effect::Quic(QuicEffect::CreateStream { .. }),
            Effect::Quic(QuicEffect::CreateStream { .. }),
            Effect::Quic(QuicEffect::CloseConnection {
                error_code: ERR_WT_REQUIREMENTS_NOT_MET,
                ..
            })
        ]
    ));
}

#[rstest]
fn test_client_settings_before_connection_established_replays_pending_user_events(
    mut fixture_engine_client: Engine,
) {
    let create_stream_event = Event::User(UserEvent::CreateStream {
        command_id: CommandId(1),
        is_unidirectional: true,
        session_id: SessionId(0),
    });
    fixture_engine_client.handle_event(create_stream_event, instant(0.0));
    assert_eq!(fixture_engine_client.pending_user_events.len(), 1);

    fixture_engine_client.handle_h3_event(
        H3Event::SettingsReceived {
            settings: create_server_settings(),
        },
        instant(0.0),
    );
    assert_eq!(fixture_engine_client.pending_user_events.len(), 1);

    let effects = fixture_engine_client.handle_event(
        Event::Quic(QuicEvent::ConnectionEstablished {
            max_datagram_frame_size_received: true,
        }),
        instant(1.0),
    );

    assert!(fixture_engine_client.pending_user_events.is_empty());
    assert!(!effects.is_empty());
}

#[rstest]
fn test_connection_close_event_replays_pending_user_events(mut fixture_engine_client: Engine) {
    let create_stream_event = Event::User(UserEvent::CreateStream {
        command_id: CommandId(1),
        is_unidirectional: true,
        session_id: SessionId(0),
    });
    fixture_engine_client.handle_event(create_stream_event, instant(0.0));
    assert_eq!(fixture_engine_client.pending_user_events.len(), 1);

    let create_session_event = Event::User(UserEvent::CreateSession {
        command_id: CommandId(2),
        headers: vec![],
        path: "/".into(),
        wt_available_protocols: None,
    });
    fixture_engine_client.handle_event(create_session_event, instant(0.0));
    assert_eq!(fixture_engine_client.pending_user_events.len(), 2);

    let close_event = Event::User(UserEvent::CloseConnection {
        command_id: CommandId(4),
        error_code: H3ErrorCode(0),
        reason: None,
    });

    let effects = fixture_engine_client.handle_event(close_event, instant(1.0));

    assert!(fixture_engine_client.pending_user_events.is_empty());
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::CloseConnection { .. }),
            Effect::User(UserEffect::CompleteCommand {
                command_id: CommandId(4),
                ..
            }),
            Effect::User(UserEffect::ReturnCommand {
                command_id: CommandId(1)
            }),
            Effect::User(UserEffect::FailCommand {
                command_id: CommandId(2),
                error: CommandError::ConnectionTerminated { error: Some(_) },
                ..
            })
        ]
    ));
}

#[rstest]
fn test_connection_closed_event_replays_pending_user_events(mut fixture_engine_client: Engine) {
    let create_event = Event::User(UserEvent::CreateSession {
        command_id: CommandId(100),
        headers: vec![],
        path: "/".into(),
        wt_available_protocols: None,
    });
    fixture_engine_client.handle_event(create_event, instant(0.0));

    let closed_event = Event::Quic(QuicEvent::ConnectionClosed {
        error: Arc::new(ConnectionError {
            h3_error_code: Some(H3ErrorCode(0)),
            quic_error_code: None,
            reason: Some("Stop".into()),
            termination: ConnectionTermination::PeerClose,
        }),
    });
    let effects = fixture_engine_client.handle_event(closed_event, instant(1.0));

    assert!(fixture_engine_client.pending_user_events.is_empty());

    let has_fail = effects.iter().any(|effect| {
        matches!(
            effect,
            Effect::User(UserEffect::FailCommand {
                error: CommandError::ConnectionTerminated { error: Some(_) },
                ..
            })
        )
    });
    assert!(has_fail);
}

#[rstest]
fn test_handle_connection_established_unexpected_state(mut fixture_engine_server: Engine) {
    fixture_engine_server.handle_event(
        Event::Quic(QuicEvent::ConnectionClosed {
            error: Arc::new(ConnectionError {
                h3_error_code: Some(H3ErrorCode(0)),
                quic_error_code: None,
                reason: Some("".into()),
                termination: ConnectionTermination::PeerClose,
            }),
        }),
        instant(0.0),
    );

    let event = Event::Quic(QuicEvent::ConnectionEstablished {
        max_datagram_frame_size_received: true,
    });
    let effects = fixture_engine_server.handle_event(event, instant(1.0));

    assert!(
        !effects
            .iter()
            .any(|effect| matches!(effect, Effect::User(UserEffect::EmitConnectionEvent { .. })))
    );
    assert!(!fixture_engine_server.connection.is_connected());
}

#[rstest]
fn test_handle_event_server_connection_established(mut fixture_engine_server: Engine) {
    let established_effects = fixture_engine_server.handle_event(
        Event::Quic(QuicEvent::ConnectionEstablished {
            max_datagram_frame_size_received: true,
        }),
        instant(1.0),
    );
    let effects = fixture_engine_server.handle_h3_event(
        H3Event::SettingsReceived {
            settings: Default::default(),
        },
        instant(1.0),
    );

    assert!(
        !established_effects
            .iter()
            .any(|effect| matches!(effect, Effect::User(UserEffect::EmitConnectionEvent { .. })))
    );
    assert!(fixture_engine_server.connection.is_connected());
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::EmitConnectionEvent {
            event: ConnectionEvent::Established,
        })]
    ));
}

#[rstest]
#[case::reset_stream_received(Event::Quic(QuicEvent::ResetStreamReceived {
    error_code: H3ErrorCode(0),
    stream_id: StreamId(0),
}))]
#[case::stop_sending_received(Event::Quic(QuicEvent::StopSendingReceived {
    error_code: H3ErrorCode(0),
    stream_id: StreamId(0),
}))]
#[case::stream_data_acknowledged(Event::Quic(QuicEvent::StreamDataAcknowledged { stream_id: StreamId(4) }))]
fn test_handle_events_without_sessions(mut fixture_engine_server: Engine, #[case] event: Event) {
    let effects = fixture_engine_server.handle_event(event, instant(0.0));

    assert!(effects.is_empty());
}

#[rstest]
#[case::capsule_received(H3Event::CapsuleReceived {
    capsule: H3Capsule::DrainSession,
    stream_id: StreamId(0),
})]
#[case::datagram_received(H3Event::DatagramReceived {
    data: Bytes::from_static(b"datagram"),
    session_id: SessionId(0),
})]
#[case::goaway_received(H3Event::GoawayReceived)]
#[case::request_stream_closed(H3Event::RequestStreamClosed {
    error_code: None,
    stream_id: StreamId(0),
})]
#[case::webtransport_stream_received(H3Event::WebTransportStreamReceived {
    session_id: SessionId(0),
    stream_id: StreamId(4),
})]
fn test_handle_h3_events_without_sessions(
    mut fixture_engine_server: Engine,
    #[case] event: H3Event,
) {
    let effects = fixture_engine_server.handle_h3_event(event, instant(0.0));

    assert!(effects.is_empty());
}

#[rstest]
fn test_handle_h3_headers_aborted_session_not_resumed(mut fixture_engine_client: Engine) {
    fixture_engine_client.handle_event(
        Event::Quic(QuicEvent::ConnectionEstablished {
            max_datagram_frame_size_received: true,
        }),
        instant(0.0),
    );
    fixture_engine_client.handle_h3_event(
        H3Event::SettingsReceived {
            settings: create_server_settings(),
        },
        instant(0.0),
    );
    fixture_engine_client.handle_event(
        Event::User(UserEvent::CreateSession {
            command_id: CommandId(100),
            headers: vec![],
            path: "/".into(),
            wt_available_protocols: Some(vec!["h3".into()]),
        }),
        instant(0.0),
    );
    fixture_engine_client.handle_event(
        Event::Quic(QuicEvent::StreamCreated {
            command_id: Some(CommandId(100)),
            is_unidirectional: false,
            session_id: None,
            stream_id: StreamId(0),
        }),
        instant(0.0),
    );

    let effects = fixture_engine_client.handle_h3_event(
        H3Event::HeadersReceived {
            headers: vec![(Bytes::from_static(b":status"), Bytes::from_static(b"200"))],
            stream_id: StreamId(0),
        },
        instant(1.0),
    );

    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::ResetStream {
                error_code: ERR_WT_ALPN_ERROR,
                stream_id: StreamId(0),
            }),
            Effect::Quic(QuicEffect::StopStream {
                error_code: ERR_WT_ALPN_ERROR,
                stream_id: StreamId(0),
            }),
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Closed { .. },
                ..
            })
        ]
    ));
}

#[rstest]
fn test_handle_h3_headers_accepted_session_resumed(mut fixture_engine_client: Engine) {
    fixture_engine_client.handle_event(
        Event::Quic(QuicEvent::ConnectionEstablished {
            max_datagram_frame_size_received: true,
        }),
        instant(0.0),
    );
    fixture_engine_client.handle_h3_event(
        H3Event::SettingsReceived {
            settings: create_server_settings(),
        },
        instant(0.0),
    );
    fixture_engine_client.handle_event(
        Event::User(UserEvent::CreateSession {
            command_id: CommandId(100),
            headers: vec![],
            path: "/".into(),
            wt_available_protocols: None,
        }),
        instant(0.0),
    );
    fixture_engine_client.handle_event(
        Event::Quic(QuicEvent::StreamCreated {
            command_id: Some(CommandId(100)),
            is_unidirectional: false,
            session_id: None,
            stream_id: StreamId(0),
        }),
        instant(0.0),
    );

    let effects = fixture_engine_client.handle_h3_event(
        H3Event::HeadersReceived {
            headers: vec![(Bytes::from_static(b":status"), Bytes::from_static(b"200"))],
            stream_id: StreamId(0),
        },
        instant(1.0),
    );

    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::ReceiveStreamData {
                max_size: 1,
                stream_id: StreamId(0),
            }),
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Ready { .. },
                ..
            })
        ]
    ));
}

#[rstest]
fn test_handle_quic_capsule_close_session_stops_request_stream(mut fixture_engine_server: Engine) {
    accept_session(&mut fixture_engine_server);
    let capsule_effects = H3::send_capsule(
        StreamId(0),
        &H3Capsule::CloseSession {
            error_code: ApplicationErrorCode(0),
            reason: String::new(),
        },
        false,
    );
    let mut data = BytesMut::new();
    for effect in capsule_effects {
        if let QuicEffect::SendStreamData { data: chunk, .. } = effect {
            data.extend_from_slice(&chunk);
        }
    }

    let effects = fixture_engine_server.handle_event(
        Event::Quic(QuicEvent::StreamDataReceived {
            data: data.freeze(),
            stream_ended: false,
            stream_id: StreamId(0),
        }),
        instant(1.0),
    );

    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::SendStreamData {
                end_stream: true,
                stream_id: StreamId(0),
                ..
            }),
            Effect::Quic(QuicEffect::StopStream {
                error_code: ERR_WT_SESSION_GONE,
                stream_id: StreamId(0),
            }),
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Closed { .. },
                ..
            })
        ]
    ));
}

#[rstest]
fn test_handle_quic_request_stream_ended_closes_session(mut fixture_engine_client: Engine) {
    fixture_engine_client.handle_event(
        Event::Quic(QuicEvent::ConnectionEstablished {
            max_datagram_frame_size_received: true,
        }),
        instant(0.0),
    );
    fixture_engine_client.handle_h3_event(
        H3Event::SettingsReceived {
            settings: create_server_settings(),
        },
        instant(0.0),
    );
    fixture_engine_client.handle_event(
        Event::User(UserEvent::CreateSession {
            command_id: CommandId(100),
            headers: vec![],
            path: "/".into(),
            wt_available_protocols: None,
        }),
        instant(0.0),
    );
    fixture_engine_client.handle_event(
        Event::Quic(QuicEvent::StreamCreated {
            command_id: Some(CommandId(100)),
            is_unidirectional: false,
            session_id: None,
            stream_id: StreamId(0),
        }),
        instant(0.0),
    );

    let effects = fixture_engine_client.handle_event(
        Event::Quic(QuicEvent::StreamDataReceived {
            data: Bytes::new(),
            stream_ended: true,
            stream_id: StreamId(0),
        }),
        instant(1.0),
    );

    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Closed { error, .. },
                ..
            }),
            Effect::Quic(QuicEffect::ResetStream {
                error_code: ERR_H3_MESSAGE_ERROR,
                stream_id: StreamId(0),
            })
        ] if error.error_code.is_none()
    ));
}

#[rstest]
fn test_handle_quic_session_stream_reset_aborts_session(mut fixture_engine_server: Engine) {
    accept_session(&mut fixture_engine_server);

    let effects = fixture_engine_server.handle_event(
        Event::Quic(QuicEvent::ResetStreamReceived {
            error_code: ERR_H3_REQUEST_REJECTED,
            stream_id: StreamId(0),
        }),
        instant(1.0),
    );

    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::ResetStream {
                error_code: ERR_H3_REQUEST_CANCELLED,
                stream_id: StreamId(0),
            }),
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Closed { error, .. },
                ..
            })
        ] if error.error_code.is_none()
    ));
}

#[rstest]
fn test_handle_quic_session_stream_stop_sending_aborts_session(mut fixture_engine_server: Engine) {
    accept_session(&mut fixture_engine_server);

    let effects = fixture_engine_server.handle_event(
        Event::Quic(QuicEvent::StopSendingReceived {
            error_code: ERR_H3_REQUEST_REJECTED,
            stream_id: StreamId(0),
        }),
        instant(1.0),
    );

    assert!(matches!(
        effects.as_slice(),
        [Effect::Quic(QuicEffect::ResetStream {
            error_code: ERR_H3_REQUEST_REJECTED,
            stream_id: StreamId(0),
        })]
    ));
}

#[rstest]
fn test_handle_quic_stream_abort_delegates_to_stream(mut fixture_engine_server: Engine) {
    accept_session(&mut fixture_engine_server);
    fixture_engine_server.handle_event(
        Event::User(UserEvent::CreateStream {
            command_id: CommandId(2),
            is_unidirectional: false,
            session_id: SessionId(0),
        }),
        instant(1.0),
    );
    fixture_engine_server.handle_event(
        Event::Quic(QuicEvent::StreamCreated {
            command_id: Some(CommandId(2)),
            is_unidirectional: false,
            session_id: Some(SessionId(0)),
            stream_id: StreamId(1),
        }),
        instant(1.0),
    );

    let stop_effects = fixture_engine_server.handle_event(
        Event::Quic(QuicEvent::StopSendingReceived {
            error_code: H3ErrorCode(0),
            stream_id: StreamId(1),
        }),
        instant(1.0),
    );
    let reset_effects = fixture_engine_server.handle_event(
        Event::Quic(QuicEvent::ResetStreamReceived {
            error_code: H3ErrorCode(0),
            stream_id: StreamId(1),
        }),
        instant(1.0),
    );

    assert!(matches!(
        stop_effects.as_slice(),
        [
            Effect::User(UserEffect::EmitStreamEvent {
                event: StreamEvent::StopSendingReceived { .. },
                stream_id: StreamId(1),
            }),
            Effect::Quic(QuicEffect::ResetStream {
                stream_id: StreamId(1),
                ..
            })
        ]
    ));
    assert!(matches!(
        reset_effects.as_slice(),
        [
            Effect::User(UserEffect::EmitStreamEvent {
                event: StreamEvent::ResetReceived { .. },
                stream_id: StreamId(1),
            }),
            Effect::User(UserEffect::EmitStreamEvent {
                event: StreamEvent::Closed { .. },
                stream_id: StreamId(1),
            })
        ]
    ));
}

#[rstest]
fn test_handle_quic_stream_blocked_local_stream_fails(mut fixture_engine_client: Engine) {
    let effects = fixture_engine_client.handle_event(
        Event::Quic(QuicEvent::StreamBlocked {
            command_id: None,
            is_unidirectional: true,
            session_id: None,
        }),
        instant(0.0),
    );

    assert!(matches!(
        effects.as_slice(),
        [Effect::Quic(QuicEffect::CloseConnection {
            error_code: ERR_H3_GENERAL_PROTOCOL_ERROR,
            ..
        })]
    ));
}

#[rstest]
fn test_handle_quic_stream_blocked_request_stream_released_on_max_streams(
    mut fixture_engine_client: Engine,
) {
    fixture_engine_client.handle_event(
        Event::Quic(QuicEvent::ConnectionEstablished {
            max_datagram_frame_size_received: true,
        }),
        instant(0.0),
    );
    fixture_engine_client.handle_h3_event(
        H3Event::SettingsReceived {
            settings: create_server_settings(),
        },
        instant(0.0),
    );
    fixture_engine_client.handle_event(
        Event::User(UserEvent::CreateSession {
            command_id: CommandId(100),
            headers: vec![],
            path: "/".into(),
            wt_available_protocols: None,
        }),
        instant(0.0),
    );

    let blocked_effects = fixture_engine_client.handle_event(
        Event::Quic(QuicEvent::StreamBlocked {
            command_id: Some(CommandId(100)),
            is_unidirectional: false,
            session_id: None,
        }),
        instant(0.0),
    );
    let released_effects = fixture_engine_client.handle_event(
        Event::Quic(QuicEvent::MaxStreamsReceived {
            is_unidirectional: false,
        }),
        instant(0.0),
    );

    assert!(blocked_effects.is_empty());
    assert!(matches!(
        released_effects.as_slice(),
        [
            Effect::Quic(QuicEffect::CreateStream {
                command_id: Some(CommandId(100)),
                is_unidirectional: false,
                session_id: None,
            }),
            Effect::User(UserEffect::EmitConnectionEvent {
                event: ConnectionEvent::MaxStreamsBidiUpdated,
            })
        ]
    ));
}

#[rstest]
fn test_handle_quic_stream_blocked_webtransport_stream_session_not_found(
    mut fixture_engine_server: Engine,
) {
    let event = Event::Quic(QuicEvent::StreamBlocked {
        command_id: Some(CommandId(100)),
        is_unidirectional: false,
        session_id: Some(SessionId(0)),
    });

    let effects = fixture_engine_server.handle_event(event, instant(0.0));

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::ReturnCommand {
            command_id: CommandId(100)
        })]
    ));
}

#[rstest]
fn test_handle_quic_stream_created_local_streams(mut fixture_engine_client: Engine) {
    let effects = create_local_streams(&mut fixture_engine_client);

    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::SendStreamData {
                stream_id: StreamId(2),
                ..
            }),
            Effect::Quic(QuicEffect::SendStreamData {
                stream_id: StreamId(6),
                ..
            }),
            Effect::Quic(QuicEffect::SendStreamData {
                stream_id: StreamId(10),
                ..
            }),
        ]
    ));
}

#[rstest]
fn test_handle_quic_stream_created_request_stream(mut fixture_engine_client: Engine) {
    let event = Event::Quic(QuicEvent::StreamCreated {
        command_id: Some(CommandId(100)),
        is_unidirectional: false,
        session_id: None,
        stream_id: StreamId(0),
    });

    let effects = fixture_engine_client.handle_event(event, instant(0.0));

    assert!(matches!(
        effects.as_slice(),
        [Effect::Quic(QuicEffect::ReceiveStreamData {
            max_size: 1,
            stream_id: StreamId(0),
        })]
    ));
}

#[rstest]
fn test_handle_quic_stream_created_request_stream_rejected_after_goaway(
    mut fixture_engine_client: Engine,
) {
    let mut server_engine = create_test_engine(None);
    let Some(Effect::Quic(QuicEffect::SendStreamData {
        data: control_data, ..
    })) = create_local_streams(&mut server_engine).into_iter().next()
    else {
        assert_eq!("some", "none");
        unreachable!()
    };
    let Some(QuicEffect::SendStreamData {
        data: goaway_frame, ..
    }) = server_engine.h3.send_goaway().into_iter().next()
    else {
        assert_eq!("some", "none");
        unreachable!()
    };
    fixture_engine_client.handle_event(
        Event::Quic(QuicEvent::ConnectionEstablished {
            max_datagram_frame_size_received: true,
        }),
        instant(0.0),
    );
    fixture_engine_client.handle_event(
        Event::Quic(QuicEvent::StreamReceived {
            stream_id: StreamId(3),
        }),
        instant(0.0),
    );
    for data in [control_data.slice(..1), control_data.slice(1..)] {
        fixture_engine_client.handle_event(
            Event::Quic(QuicEvent::StreamDataReceived {
                data,
                stream_ended: false,
                stream_id: StreamId(3),
            }),
            instant(0.0),
        );
    }
    fixture_engine_client.handle_event(
        Event::User(UserEvent::CreateSession {
            command_id: CommandId(100),
            headers: vec![],
            path: "/".into(),
            wt_available_protocols: None,
        }),
        instant(0.0),
    );
    fixture_engine_client.handle_event(
        Event::Quic(QuicEvent::StreamDataReceived {
            data: goaway_frame,
            stream_ended: false,
            stream_id: StreamId(3),
        }),
        instant(0.0),
    );

    let effects = fixture_engine_client.handle_event(
        Event::Quic(QuicEvent::StreamCreated {
            command_id: Some(CommandId(100)),
            is_unidirectional: false,
            session_id: None,
            stream_id: StreamId(0),
        }),
        instant(1.0),
    );

    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::SendStreamData {
                end_stream: false,
                stream_id: StreamId(0),
                ..
            }),
            Effect::Quic(QuicEffect::SendStreamData {
                end_stream: false,
                stream_id: StreamId(0),
                ..
            }),
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Pending { .. },
                ..
            }),
            Effect::User(UserEffect::CompleteCommand {
                command_id: CommandId(100),
                result: CommandResult::SessionId(SessionId(0)),
            }),
            Effect::Quic(QuicEffect::ResetStream {
                error_code: ERR_H3_REQUEST_CANCELLED,
                stream_id: StreamId(0),
            }),
            Effect::Quic(QuicEffect::StopStream {
                error_code: ERR_H3_REQUEST_CANCELLED,
                stream_id: StreamId(0),
            }),
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Closed { error, .. },
                ..
            })
        ] if error.error_code.is_none()
    ));
}

#[rstest]
fn test_handle_quic_stream_created_webtransport_stream_session_not_found(
    mut fixture_engine_server: Engine,
) {
    let event = Event::Quic(QuicEvent::StreamCreated {
        command_id: Some(CommandId(100)),
        is_unidirectional: false,
        session_id: Some(SessionId(0)),
        stream_id: StreamId(4),
    });

    let effects = fixture_engine_server.handle_event(event, instant(0.0));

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
            Effect::User(UserEffect::ReturnCommand { command_id: CommandId(100) }),
            Effect::Quic(QuicEffect::SendStreamData {
                command_id: None,
                data,
                end_stream: false,
                stream_id: StreamId(4),
            })
        ] if data.as_ref() == [0x40, 0x41, 0x00]
    ));
}

#[rstest]
fn test_handle_quic_stream_data_acknowledged_closes_stream(mut fixture_engine_server: Engine) {
    accept_session(&mut fixture_engine_server);
    fixture_engine_server.handle_event(
        Event::User(UserEvent::CreateStream {
            command_id: CommandId(2),
            is_unidirectional: true,
            session_id: SessionId(0),
        }),
        instant(1.0),
    );
    fixture_engine_server.handle_event(
        Event::Quic(QuicEvent::StreamCreated {
            command_id: Some(CommandId(2)),
            is_unidirectional: true,
            session_id: Some(SessionId(0)),
            stream_id: StreamId(3),
        }),
        instant(1.0),
    );
    fixture_engine_server.handle_event(
        Event::User(UserEvent::WriteStream {
            command_id: CommandId(3),
            data: Bytes::new(),
            end_stream: true,
            stream_id: StreamId(3),
        }),
        instant(1.0),
    );
    fixture_engine_server.handle_event(
        Event::Quic(QuicEvent::StreamDataSent {
            stream_id: StreamId(3),
        }),
        instant(1.0),
    );

    let effects = fixture_engine_server.handle_event(
        Event::Quic(QuicEvent::StreamDataAcknowledged {
            stream_id: StreamId(3),
        }),
        instant(1.0),
    );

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
}

#[rstest]
fn test_handle_quic_stream_data_acknowledged_marks_request_stream_send_terminal(
    mut fixture_engine_server: Engine,
) {
    accept_session(&mut fixture_engine_server);
    fixture_engine_server.handle_event(
        Event::User(UserEvent::CloseSession {
            command_id: CommandId(2),
            error_code: ApplicationErrorCode(0),
            reason: None,
            session_id: SessionId(0),
        }),
        instant(1.0),
    );
    fixture_engine_server.handle_event(
        Event::Quic(QuicEvent::StreamDataAcknowledged {
            stream_id: StreamId(0),
        }),
        instant(1.0),
    );

    let effects = fixture_engine_server.handle_event(
        Event::Quic(QuicEvent::StopSendingReceived {
            error_code: ERR_H3_REQUEST_REJECTED,
            stream_id: StreamId(0),
        }),
        instant(1.0),
    );

    assert!(effects.is_empty());
}

#[rstest]
fn test_handle_quic_stream_data_blocked_resumes_on_unblocked(mut fixture_engine_server: Engine) {
    accept_session(&mut fixture_engine_server);
    fixture_engine_server.handle_event(
        Event::User(UserEvent::CreateStream {
            command_id: CommandId(2),
            is_unidirectional: false,
            session_id: SessionId(0),
        }),
        instant(1.0),
    );
    fixture_engine_server.handle_event(
        Event::Quic(QuicEvent::StreamCreated {
            command_id: Some(CommandId(2)),
            is_unidirectional: false,
            session_id: Some(SessionId(0)),
            stream_id: StreamId(1),
        }),
        instant(1.0),
    );
    fixture_engine_server.handle_event(
        Event::User(UserEvent::WriteStream {
            command_id: CommandId(3),
            data: Bytes::from_static(b"data"),
            end_stream: false,
            stream_id: StreamId(1),
        }),
        instant(1.0),
    );

    let blocked_effects = fixture_engine_server.handle_event(
        Event::Quic(QuicEvent::StreamDataBlocked {
            stream_id: StreamId(1),
            unsent_length: 3,
        }),
        instant(1.0),
    );
    let effects = fixture_engine_server.handle_event(
        Event::Quic(QuicEvent::StreamDataUnblocked {
            stream_id: StreamId(1),
        }),
        instant(1.0),
    );

    assert!(blocked_effects.is_empty());
    assert!(matches!(
        effects.as_slice(),
        [Effect::Quic(QuicEffect::SendStreamData {
            command_id: Some(CommandId(3)),
            data,
            end_stream: false,
            stream_id: StreamId(1),
        })] if data.as_ref() == b"ata"
    ));
}

#[rstest]
fn test_handle_quic_stream_data_sent_finishes_write(mut fixture_engine_server: Engine) {
    accept_session(&mut fixture_engine_server);
    fixture_engine_server.handle_event(
        Event::User(UserEvent::CreateStream {
            command_id: CommandId(2),
            is_unidirectional: false,
            session_id: SessionId(0),
        }),
        instant(1.0),
    );
    fixture_engine_server.handle_event(
        Event::Quic(QuicEvent::StreamCreated {
            command_id: Some(CommandId(2)),
            is_unidirectional: false,
            session_id: Some(SessionId(0)),
            stream_id: StreamId(1),
        }),
        instant(1.0),
    );
    let write_effects = fixture_engine_server.handle_event(
        Event::User(UserEvent::WriteStream {
            command_id: CommandId(3),
            data: Bytes::from_static(b"data"),
            end_stream: false,
            stream_id: StreamId(1),
        }),
        instant(1.0),
    );

    let effects = fixture_engine_server.handle_event(
        Event::Quic(QuicEvent::StreamDataSent {
            stream_id: StreamId(1),
        }),
        instant(1.0),
    );

    assert!(matches!(
        write_effects.as_slice(),
        [Effect::Quic(QuicEffect::SendStreamData {
            command_id: Some(CommandId(3)),
            data,
            end_stream: false,
            stream_id: StreamId(1),
        })] if data.as_ref() == b"data"
    ));
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::CompleteCommand {
            command_id: CommandId(3),
            result: CommandResult::None,
        })]
    ));
}

#[rstest]
fn test_handle_quic_stream_received_delivers_data(mut fixture_engine_server: Engine) {
    accept_session(&mut fixture_engine_server);
    fixture_engine_server.handle_event(
        Event::Quic(QuicEvent::StreamReceived {
            stream_id: StreamId(4),
        }),
        instant(1.0),
    );
    for byte in [0x40, 0x41] {
        fixture_engine_server.handle_event(
            Event::Quic(QuicEvent::StreamDataReceived {
                data: Bytes::from(vec![byte]),
                stream_ended: false,
                stream_id: StreamId(4),
            }),
            instant(1.0),
        );
    }

    let opened_effects = fixture_engine_server.handle_event(
        Event::Quic(QuicEvent::StreamDataReceived {
            data: Bytes::from(vec![0x00]),
            stream_ended: false,
            stream_id: StreamId(4),
        }),
        instant(1.0),
    );
    let read_effects = fixture_engine_server.handle_event(
        Event::User(UserEvent::ReadStream {
            command_id: CommandId(2),
            max_size: 1024,
            stream_id: StreamId(4),
        }),
        instant(1.0),
    );
    let data_effects = fixture_engine_server.handle_event(
        Event::Quic(QuicEvent::StreamDataReceived {
            data: Bytes::from_static(b"hello"),
            stream_ended: false,
            stream_id: StreamId(4),
        }),
        instant(1.0),
    );

    assert!(matches!(
        opened_effects.as_slice(),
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
    assert!(matches!(
        read_effects.as_slice(),
        [Effect::Quic(QuicEffect::ReceiveStreamData {
            max_size: 1024,
            stream_id: StreamId(4),
        })]
    ));
    assert!(matches!(
        data_effects.as_slice(),
        [
            Effect::User(UserEffect::CompleteCommand {
                command_id: CommandId(2),
                result: CommandResult::StreamData(data),
            }),
            Effect::Quic(QuicEffect::ReceiveResetStream { stream_id: StreamId(4) })
        ] if data.as_ref() == b"hello"
    ));
}

#[rstest]
fn test_handle_user_cancel_create_session_command_fails_blocked_command(
    mut fixture_engine_client: Engine,
) {
    fixture_engine_client.handle_event(
        Event::Quic(QuicEvent::ConnectionEstablished {
            max_datagram_frame_size_received: true,
        }),
        instant(0.0),
    );
    fixture_engine_client.handle_h3_event(
        H3Event::SettingsReceived {
            settings: create_server_settings(),
        },
        instant(0.0),
    );
    fixture_engine_client.handle_event(
        Event::User(UserEvent::CreateSession {
            command_id: CommandId(100),
            headers: vec![],
            path: "/".into(),
            wt_available_protocols: None,
        }),
        instant(0.0),
    );
    fixture_engine_client.handle_event(
        Event::Quic(QuicEvent::StreamBlocked {
            command_id: Some(CommandId(100)),
            is_unidirectional: false,
            session_id: None,
        }),
        instant(0.0),
    );

    let effects = fixture_engine_client.handle_event(
        Event::User(UserEvent::CancelCreateSessionCommand {
            command_id: CommandId(100),
        }),
        instant(1.0),
    );
    let released_effects = fixture_engine_client.handle_event(
        Event::Quic(QuicEvent::MaxStreamsReceived {
            is_unidirectional: false,
        }),
        instant(1.0),
    );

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
    assert!(matches!(
        released_effects.as_slice(),
        [Effect::User(UserEffect::EmitConnectionEvent {
            event: ConnectionEvent::MaxStreamsBidiUpdated,
        })]
    ));
}

#[rstest]
fn test_handle_user_cancel_create_session_command_fails_pending_user_event(
    mut fixture_engine_client: Engine,
) {
    fixture_engine_client.handle_event(
        Event::User(UserEvent::CreateSession {
            command_id: CommandId(100),
            headers: vec![],
            path: "/".into(),
            wt_available_protocols: None,
        }),
        instant(0.0),
    );

    let effects = fixture_engine_client.handle_event(
        Event::User(UserEvent::CancelCreateSessionCommand {
            command_id: CommandId(100),
        }),
        instant(1.0),
    );

    assert!(fixture_engine_client.pending_user_events.is_empty());
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            command_id: CommandId(100),
            error: CommandError::Cancelled,
            reason,
        })] if reason == "wt_session create failed"
    ));
}

#[rstest]
fn test_handle_user_cancel_create_stream_command_fails_blocked_command(
    mut fixture_engine_server: Engine,
) {
    accept_session(&mut fixture_engine_server);
    fixture_engine_server.handle_event(
        Event::User(UserEvent::CreateStream {
            command_id: CommandId(2),
            is_unidirectional: true,
            session_id: SessionId(0),
        }),
        instant(1.0),
    );
    fixture_engine_server.handle_event(
        Event::Quic(QuicEvent::StreamBlocked {
            command_id: Some(CommandId(2)),
            is_unidirectional: true,
            session_id: Some(SessionId(0)),
        }),
        instant(1.0),
    );

    let effects = fixture_engine_server.handle_event(
        Event::User(UserEvent::CancelCreateStreamCommand {
            command_id: CommandId(2),
            session_id: SessionId(0),
        }),
        instant(2.0),
    );
    let released_effects = fixture_engine_server.handle_event(
        Event::Quic(QuicEvent::MaxStreamsReceived {
            is_unidirectional: true,
        }),
        instant(2.0),
    );

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            command_id: CommandId(2),
            error: CommandError::Cancelled,
            reason,
        })] if reason == "wt_stream create failed"
    ));
    assert!(matches!(
        released_effects.as_slice(),
        [Effect::User(UserEffect::EmitConnectionEvent {
            event: ConnectionEvent::MaxStreamsUniUpdated,
        })]
    ));
}

#[rstest]
fn test_handle_user_cancel_create_stream_command_fails_pending_user_event(
    mut fixture_engine_client: Engine,
) {
    fixture_engine_client.handle_event(
        Event::User(UserEvent::CreateSession {
            command_id: CommandId(100),
            headers: vec![],
            path: "/".into(),
            wt_available_protocols: None,
        }),
        instant(0.0),
    );
    fixture_engine_client.handle_event(
        Event::User(UserEvent::CreateStream {
            command_id: CommandId(101),
            is_unidirectional: true,
            session_id: SessionId(0),
        }),
        instant(0.0),
    );

    let effects = fixture_engine_client.handle_event(
        Event::User(UserEvent::CancelCreateStreamCommand {
            command_id: CommandId(101),
            session_id: SessionId(0),
        }),
        instant(1.0),
    );

    assert_eq!(fixture_engine_client.pending_user_events.len(), 1);
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            command_id: CommandId(101),
            error: CommandError::Cancelled,
            reason,
        })] if reason == "wt_stream create failed"
    ));
}

#[rstest]
fn test_handle_user_close_connection_invalid_error_code_keeps_pending_user_events(
    mut fixture_engine_client: Engine,
) {
    fixture_engine_client.handle_event(
        Event::User(UserEvent::CreateSession {
            command_id: CommandId(100),
            headers: vec![],
            path: "/".into(),
            wt_available_protocols: None,
        }),
        instant(0.0),
    );

    let effects = fixture_engine_client.handle_event(
        Event::User(UserEvent::CloseConnection {
            command_id: CommandId(101),
            error_code: H3ErrorCode(QUIC_VARINT_LIMIT + 1),
            reason: None,
        }),
        instant(0.0),
    );

    assert_eq!(fixture_engine_client.pending_user_events.len(), 1);
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            command_id: CommandId(101),
            error: CommandError::Invalid,
            ..
        })]
    ));
}

#[rstest]
fn test_handle_user_create_stream_requests_quic_stream(mut fixture_engine_server: Engine) {
    accept_session(&mut fixture_engine_server);

    let effects = fixture_engine_server.handle_event(
        Event::User(UserEvent::CreateStream {
            command_id: CommandId(2),
            is_unidirectional: true,
            session_id: SessionId(0),
        }),
        instant(1.0),
    );

    assert!(matches!(
        effects.as_slice(),
        [Effect::Quic(QuicEffect::CreateStream {
            command_id: Some(CommandId(2)),
            is_unidirectional: true,
            session_id: Some(SessionId(0)),
        })]
    ));
}

#[rstest]
fn test_handle_user_drain_connection_encodes_h3_frames(mut fixture_engine_server: Engine) {
    create_local_streams(&mut fixture_engine_server);
    accept_session(&mut fixture_engine_server);

    let effects = fixture_engine_server.handle_event(
        Event::User(UserEvent::DrainConnection {
            command_id: CommandId(2),
        }),
        instant(1.0),
    );

    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::SendStreamData {
                command_id: None,
                data: goaway_frame,
                end_stream: false,
                stream_id: StreamId(3),
            }),
            Effect::Quic(QuicEffect::SendStreamData { stream_id: StreamId(0), .. }),
            Effect::Quic(QuicEffect::SendStreamData {
                data: frame_payload,
                stream_id: StreamId(0),
                ..
            }),
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Draining,
                ..
            }),
            Effect::User(UserEffect::CompleteCommand { command_id: CommandId(2), .. })
        ] if goaway_frame.as_ref() == [0x07, 0x01, 0x04]
            && frame_payload.as_ref() == [0x80, 0x00, 0x78, 0xAE, 0x00]
    ));
}

#[rstest]
fn test_handle_user_drain_session_encodes_capsule(mut fixture_engine_server: Engine) {
    accept_session(&mut fixture_engine_server);

    let effects = fixture_engine_server.handle_event(
        Event::User(UserEvent::DrainSession {
            command_id: CommandId(2),
            session_id: SessionId(0),
        }),
        instant(1.0),
    );

    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::SendStreamData { stream_id: StreamId(0), .. }),
            Effect::Quic(QuicEffect::SendStreamData {
                data: frame_payload,
                stream_id: StreamId(0),
                ..
            }),
            Effect::User(UserEffect::EmitSessionEvent {
                event: SessionEvent::Draining,
                ..
            }),
            Effect::User(UserEffect::CompleteCommand { command_id: CommandId(2), .. })
        ] if frame_payload.as_ref() == [0x80, 0x00, 0x78, 0xAE, 0x00]
    ));
}

#[rstest]
fn test_handle_user_get_max_datagram_size_resolves_header_length(
    mut fixture_engine_server: Engine,
) {
    accept_session(&mut fixture_engine_server);

    let effects = fixture_engine_server.handle_event(
        Event::User(UserEvent::GetMaxDatagramSize {
            command_id: CommandId(2),
            session_id: SessionId(0),
        }),
        instant(1.0),
    );

    assert!(matches!(
        effects.as_slice(),
        [Effect::Quic(QuicEffect::GetMaxDatagramSize {
            command_id: CommandId(2),
            header_length: 1,
        })]
    ));
}

#[rstest]
fn test_handle_user_get_peer_certificates_requests_tls_peer_certificates(
    mut fixture_engine_server: Engine,
) {
    fixture_engine_server.handle_event(
        Event::Quic(QuicEvent::ConnectionEstablished {
            max_datagram_frame_size_received: true,
        }),
        instant(0.0),
    );

    let effects = fixture_engine_server.handle_event(
        Event::User(UserEvent::GetPeerCertificates {
            command_id: CommandId(1),
        }),
        instant(1.0),
    );

    assert!(matches!(
        effects.as_slice(),
        [Effect::Tls(TlsEffect::GetPeerCertificates {
            command_id: CommandId(1)
        })]
    ));
}

#[rstest]
fn test_handle_user_get_remote_address_requests_quic_remote_address(
    mut fixture_engine_server: Engine,
) {
    let effects = fixture_engine_server.handle_event(
        Event::User(UserEvent::GetRemoteAddress {
            command_id: CommandId(1),
        }),
        instant(0.0),
    );

    assert!(matches!(
        effects.as_slice(),
        [Effect::Quic(QuicEffect::GetRemoteAddress {
            command_id: CommandId(1)
        })]
    ));
}

#[rstest]
fn test_handle_user_passthrough_events(mut fixture_engine_server: Engine) {
    let events = vec![
        Event::User(UserEvent::AcceptSession {
            command_id: CommandId(1),
            headers: vec![],
            session_id: SessionId(0),
            wt_protocol: None,
        }),
        Event::User(UserEvent::CloseConnection {
            command_id: CommandId(16),
            error_code: H3ErrorCode(0),
            reason: None,
        }),
        Event::User(UserEvent::DrainConnection {
            command_id: CommandId(3),
        }),
        Event::User(UserEvent::CloseSession {
            command_id: CommandId(2),
            error_code: ApplicationErrorCode(0),
            reason: None,
            session_id: SessionId(0),
        }),
        Event::User(UserEvent::GetKeyingMaterial {
            command_id: CommandId(15),
            context: Bytes::from_static(b"context"),
            label: "test".into(),
            length: 32,
            session_id: SessionId(0),
        }),
        Event::User(UserEvent::GetConnectionDiagnostics {
            command_id: CommandId(4),
        }),
        Event::User(UserEvent::GetSessionDiagnostics {
            command_id: CommandId(5),
            session_id: SessionId(0),
        }),
        Event::User(UserEvent::GetStreamDiagnostics {
            command_id: CommandId(6),
            stream_id: StreamId(4),
        }),
        Event::User(UserEvent::ReadDatagram {
            command_id: CommandId(17),
            session_id: SessionId(0),
        }),
        Event::User(UserEvent::ReadStream {
            command_id: CommandId(14),
            max_size: 100,
            stream_id: StreamId(4),
        }),
        Event::User(UserEvent::RejectSession {
            command_id: CommandId(9),
            headers: vec![],
            session_id: SessionId(0),
            status_code: 403,
        }),
        Event::User(UserEvent::ResetStream {
            command_id: CommandId(10),
            error_code: ApplicationErrorCode(0),
            stream_id: StreamId(4),
        }),
        Event::User(UserEvent::SendDatagram {
            command_id: CommandId(11),
            data: Bytes::from_static(b"d"),
            session_id: SessionId(0),
        }),
        Event::User(UserEvent::WriteStream {
            command_id: CommandId(12),
            data: Bytes::from_static(b"s"),
            end_stream: false,
            stream_id: StreamId(4),
        }),
        Event::User(UserEvent::StopStream {
            command_id: CommandId(13),
            error_code: ApplicationErrorCode(0),
            stream_id: StreamId(4),
        }),
    ];

    for event in events {
        let effects = fixture_engine_server.handle_event(event, instant(0.0));
        assert!(!effects.is_empty());
    }

    let diagnose_event = Event::User(UserEvent::GetStreamDiagnostics {
        command_id: CommandId(99),
        stream_id: StreamId(999),
    });
    let effects = fixture_engine_server.handle_event(diagnose_event, instant(0.0));
    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::ReturnCommand {
            command_id: CommandId(99)
        })]
    ));
}

#[rstest]
fn test_handle_user_send_datagram_encodes_datagram(mut fixture_engine_server: Engine) {
    accept_session(&mut fixture_engine_server);

    let effects = fixture_engine_server.handle_event(
        Event::User(UserEvent::SendDatagram {
            command_id: CommandId(2),
            data: Bytes::from_static(b"datagram"),
            session_id: SessionId(0),
        }),
        instant(1.0),
    );

    assert!(matches!(
        effects.as_slice(),
        [Effect::Quic(QuicEffect::SendDatagram {
            command_id: CommandId(2),
            header,
            payload
        })] if header.as_ref() == [0x00] && payload.as_ref() == b"datagram"
    ));
}

#[rstest]
fn test_initialization(fixture_engine_client: Engine) {
    assert!(fixture_engine_client.connection.is_client());
    assert!(fixture_engine_client.pending_user_events.is_empty());
}

#[rstest]
fn test_internal_close_connection(mut fixture_engine_client: Engine) {
    fixture_engine_client.handle_event(
        Event::User(UserEvent::CreateSession {
            command_id: CommandId(100),
            headers: vec![],
            path: "/".into(),
            wt_available_protocols: None,
        }),
        instant(0.0),
    );

    let effects = fixture_engine_client.handle_event(
        Event::Internal(InternalEvent::CloseConnection),
        instant(0.0),
    );

    assert!(fixture_engine_client.pending_user_events.is_empty());
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::CloseConnection {
                error_code: ERR_H3_GREASE,
                ..
            }),
            Effect::User(UserEffect::FailCommand {
                command_id: CommandId(100),
                error: CommandError::ConnectionTerminated { error: Some(_) },
                ..
            })
        ]
    ));
}

#[rstest]
fn test_internal_prune_early_events(mut fixture_engine_server: Engine) {
    let event = H3Event::WebTransportStreamReceived {
        session_id: SessionId(0),
        stream_id: StreamId(4),
    };
    fixture_engine_server.handle_h3_event(event, instant(0.0));

    let prune_event = Event::Internal(InternalEvent::PruneEarlyEvents);
    let effects = fixture_engine_server.handle_event(prune_event, instant(15.0));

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
fn test_replay_user_events_on_connection_established(mut fixture_engine_client: Engine) {
    let create_event = Event::User(UserEvent::CreateSession {
        command_id: CommandId(100),
        headers: vec![],
        path: "/".into(),
        wt_available_protocols: None,
    });
    fixture_engine_client.handle_event(create_event, instant(0.0));
    assert_eq!(fixture_engine_client.pending_user_events.len(), 1);

    let established_event = Event::Quic(QuicEvent::ConnectionEstablished {
        max_datagram_frame_size_received: true,
    });
    fixture_engine_client.handle_event(established_event, instant(0.1));
    assert!(fixture_engine_client.connection.is_pre_connected());

    let settings_event = H3Event::SettingsReceived {
        settings: create_server_settings(),
    };
    let effects = fixture_engine_client.handle_h3_event(settings_event, instant(0.2));

    assert!(fixture_engine_client.connection.is_connected());
    assert!(fixture_engine_client.pending_user_events.is_empty());

    assert!(
        effects
            .iter()
            .any(|effect| matches!(effect, Effect::Quic(QuicEffect::CreateStream { .. })))
    );
}

#[rstest]
fn test_server_immediate_actions(mut fixture_engine_server: Engine) {
    let event = Event::User(UserEvent::CreateSession {
        command_id: CommandId(100),
        headers: vec![],
        path: "/".into(),
        wt_available_protocols: None,
    });

    fixture_engine_server.handle_event(event, instant(0.0));

    assert!(fixture_engine_server.pending_user_events.is_empty());
}

#[rstest]
#[case::read(Event::User(UserEvent::ReadStream { command_id: CommandId(1), max_size: 10, stream_id: StreamId(999) }))]
#[case::reset(Event::User(UserEvent::ResetStream { command_id: CommandId(1), error_code: ApplicationErrorCode(0), stream_id: StreamId(999) }))]
#[case::stop(Event::User(UserEvent::StopStream { command_id: CommandId(1), error_code: ApplicationErrorCode(0), stream_id: StreamId(999) }))]
#[case::write(Event::User(UserEvent::WriteStream { command_id: CommandId(1), data: Bytes::new(), end_stream: false, stream_id: StreamId(999) }))]
fn test_user_stream_actions_not_found(mut fixture_engine_server: Engine, #[case] event: Event) {
    let effects = fixture_engine_server.handle_event(event, instant(0.0));

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::ReturnCommand {
            command_id: CommandId(1)
        })]
    ));
}

#[rstest]
fn test_user_stream_operations_success(mut fixture_engine_server: Engine) {
    fixture_engine_server.handle_event(
        Event::Quic(QuicEvent::ConnectionEstablished {
            max_datagram_frame_size_received: true,
        }),
        instant(0.0),
    );

    let settings_event = H3Event::SettingsReceived {
        settings: H3Settings {
            wt_initial_max_data: Some(4 * 1024 * 1024),
            ..create_client_settings()
        },
    };
    fixture_engine_server.handle_h3_event(settings_event, instant(0.0));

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
        (
            Bytes::from_static(b":authority"),
            Bytes::from_static(b"localhost"),
        ),
        (Bytes::from_static(b":path"), Bytes::from_static(b"/")),
    ];

    let header_event = H3Event::HeadersReceived {
        headers,
        stream_id: StreamId(0),
    };
    fixture_engine_server.handle_h3_event(header_event, instant(0.0));

    let stream_ids = vec![4, 5, 6, 7];
    for stream_id in &stream_ids {
        fixture_engine_server.handle_event(
            Event::User(UserEvent::CreateStream {
                command_id: CommandId(100),
                is_unidirectional: false,
                session_id: SessionId(0),
            }),
            instant(0.0),
        );
        let created_event = Event::Quic(QuicEvent::StreamCreated {
            command_id: Some(CommandId(100)),
            is_unidirectional: false,
            session_id: Some(SessionId(0)),
            stream_id: StreamId(*stream_id),
        });
        fixture_engine_server.handle_event(created_event, instant(0.0));
    }

    let operations = vec![
        Event::User(UserEvent::ReadStream {
            command_id: CommandId(3),
            max_size: 1024,
            stream_id: StreamId(6),
        }),
        Event::User(UserEvent::ResetStream {
            command_id: CommandId(1),
            error_code: ApplicationErrorCode(100),
            stream_id: StreamId(4),
        }),
        Event::User(UserEvent::WriteStream {
            command_id: CommandId(4),
            data: Bytes::from_static(b"ok"),
            end_stream: false,
            stream_id: StreamId(7),
        }),
        Event::User(UserEvent::StopStream {
            command_id: CommandId(2),
            error_code: ApplicationErrorCode(200),
            stream_id: StreamId(5),
        }),
    ];

    for event in operations {
        let effects = fixture_engine_server.handle_event(event, instant(0.0));

        assert!(!effects.iter().any(|effect| matches!(
            effect,
            Effect::User(UserEffect::FailCommand { .. } | UserEffect::ReturnCommand { .. })
        )));
        assert!(!effects.is_empty());
    }
}
