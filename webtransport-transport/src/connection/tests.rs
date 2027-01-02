//! Unit tests for the `crate::connection` module.

use std::borrow::Cow;
use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};
use quinn_proto::crypto::rustls::{
    QuicClientConfig as QuicCryptoClientConfig, QuicServerConfig as QuicCryptoServerConfig,
};
use quinn_proto::{
    ApplicationClose as QuicApplicationClose, ClientConfig as QuicClientConfig,
    Connection as QuicConnection, ConnectionClose as QuicConnectionClose,
    ConnectionError as QuicConnectionError, ConnectionHandle as QuicConnectionHandle,
    DatagramEvent as QuicDatagramEvent, Dir as QuicDir, Endpoint as QuicEndpoint,
    EndpointConfig as QuicEndpointConfig, ServerConfig as QuicServerConfig,
    StreamId as QuicStreamId, Transmit as QuicTransmit, TransportConfig as QuicTransportConfig,
    TransportError as QuicTransportError, TransportErrorCode as QuicTransportErrorCode,
    VarInt as QuicVarInt,
};
use rstest::rstest;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::version::TLS13;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use webpki_roots::TLS_SERVER_ROOTS;
use webtransport_protocol::constants::{ERR_H3_DATAGRAM_ERROR, ERR_WT_REQUIREMENTS_NOT_MET};
use webtransport_protocol::{
    ApplicationErrorCode, CommandError, CommandId, CommandResult, Configuration, ConnectionEvent,
    ConnectionTermination, EarlyEventConfiguration, Effect, Engine, Event, H3ErrorCode,
    InternalEvent, QuicEffect, QuicErrorCode, QuicEvent, SessionId, StreamId, TlsEffect,
    UserEffect, UserEvent,
};

use super::*;
use crate::certificate::NoCertificateVerification;
use crate::constants::{QUIC_MIN_UDP_PAYLOAD_SIZE_LIMIT, UDP_IPV4_PAYLOAD_SIZE_LIMIT};

struct ConnectedPair {
    client: Connection,
    client_endpoint: QuicEndpoint,
    now: Instant,
    server: Connection,
    server_endpoint: QuicEndpoint,
}

impl ConnectedPair {
    fn drive(&mut self) {
        let mut workspace = Vec::new();

        loop {
            let mut is_progressed = false;

            while let Some(transmit) =
                self.client
                    .poll_transmit(&mut workspace, usize::MAX, self.now)
            {
                is_progressed = true;
                deliver(
                    &workspace,
                    &transmit,
                    client_address(),
                    &mut self.server_endpoint,
                    &mut self.server,
                    self.now,
                );
                workspace.clear();
            }

            while let Some(transmit) =
                self.server
                    .poll_transmit(&mut workspace, usize::MAX, self.now)
            {
                is_progressed = true;
                deliver(
                    &workspace,
                    &transmit,
                    server_address(),
                    &mut self.client_endpoint,
                    &mut self.client,
                    self.now,
                );
                workspace.clear();
            }

            for (connection, endpoint) in [
                (&mut self.client, &mut self.client_endpoint),
                (&mut self.server, &mut self.server_endpoint),
            ] {
                while let Some(event) = connection.poll_endpoint_events() {
                    if let Some(event) = endpoint.handle_event(connection.quic_handle(), event) {
                        connection.handle_quic_connection_event(event);
                    }
                }
            }

            if is_progressed {
                continue;
            }

            let deadline = self.now + Duration::from_millis(100);
            let Some(timeout) = [self.client.poll_timeout(), self.server.poll_timeout()]
                .into_iter()
                .flatten()
                .filter(|&timeout| timeout <= deadline)
                .min()
            else {
                break;
            };
            self.now = self.now.max(timeout);
            self.client.handle_timeout(self.now);
            self.server.handle_timeout(self.now);
        }
    }
}

fn client_address() -> SocketAddr {
    SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 50000)
}

fn create_client_configuration() -> QuicClientConfig {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let Ok(builder) = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&TLS13])
    else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let root_store = RootCertStore::empty();
    let mut crypto = builder
        .with_root_certificates(root_store)
        .with_no_client_auth();
    crypto
        .dangerous()
        .set_certificate_verifier(Arc::new(NoCertificateVerification::new(&provider)));
    let Ok(crypto) = QuicCryptoClientConfig::try_from(crypto) else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let mut client_configuration = QuicClientConfig::new(Arc::new(crypto));
    client_configuration.transport_config(Arc::new(QuicTransportConfig::default()));

    client_configuration
}

fn create_connected_pair(server_transport_configuration: QuicTransportConfig) -> ConnectedPair {
    let mut pair = create_pair(
        create_client_configuration(),
        server_transport_configuration,
    );

    assert!(!pair.client.quic.is_handshaking());
    assert!(!pair.server.quic.is_handshaking());
    for connection in [&mut pair.client, &mut pair.server] {
        assert!(matches!(
            drain_effects(connection).as_slice(),
            [UserEffect::EmitConnectionEvent {
                event: ConnectionEvent::Established,
            }]
        ));
    }

    pair
}

fn create_connection(
    quic_handle: QuicConnectionHandle,
    authority: Option<String>,
    quic: QuicConnection,
    now: Instant,
) -> Connection {
    let early_event_ttl = authority.is_none().then_some(Duration::from_secs(5));

    Connection::new(
        quic_handle,
        quic,
        create_test_engine(authority),
        early_event_ttl,
        now,
    )
}

fn create_dummy_quic_connection() -> (QuicConnectionHandle, QuicConnection) {
    let mut endpoint =
        QuicEndpoint::new(Arc::new(QuicEndpointConfig::default()), None, false, None);

    let Ok((handle, connection)) = endpoint.connect(
        Instant::now(),
        create_client_configuration(),
        server_address(),
        "localhost",
    ) else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    (handle, connection)
}

fn create_pair(
    client_configuration: QuicClientConfig,
    server_transport_configuration: QuicTransportConfig,
) -> ConnectedPair {
    let now = Instant::now();
    let mut client_endpoint =
        QuicEndpoint::new(Arc::new(QuicEndpointConfig::default()), None, false, None);
    let mut server_endpoint = QuicEndpoint::new(
        Arc::new(QuicEndpointConfig::default()),
        Some(Arc::new(create_server_configuration(
            server_transport_configuration,
        ))),
        false,
        None,
    );

    let Ok((client_handle, quic)) =
        client_endpoint.connect(now, client_configuration, server_address(), "localhost")
    else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let mut client = create_connection(client_handle, Some("localhost".to_owned()), quic, now);

    let mut workspace = Vec::new();
    let Some(transmit) = client.poll_transmit(&mut workspace, 1, now) else {
        assert_eq!("some", "none");
        unreachable!()
    };
    let mut response = Vec::new();
    let Some(QuicDatagramEvent::NewConnection(incoming)) = server_endpoint.handle(
        now,
        client_address(),
        None,
        None,
        BytesMut::from(workspace.get(..transmit.size).unwrap_or_default()),
        &mut response,
    ) else {
        assert_eq!("some", "none");
        unreachable!()
    };
    let Ok((server_handle, quic)) = server_endpoint.accept(incoming, now, &mut response, None)
    else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let server = create_connection(server_handle, None, quic, now);

    let mut pair = ConnectedPair {
        client,
        client_endpoint,
        now,
        server,
        server_endpoint,
    };
    pair.drive();

    pair
}

fn create_server_configuration(transport_configuration: QuicTransportConfig) -> QuicServerConfig {
    let Ok(certified_key) = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]) else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let certificate = certified_key.cert.der().clone();
    let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified_key.signing_key.serialize_der(),
    ));
    let provider = Arc::new(aws_lc_rs::default_provider());
    let Ok(builder) =
        ServerConfig::builder_with_provider(provider).with_protocol_versions(&[&TLS13])
    else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(crypto) = builder
        .with_no_client_auth()
        .with_single_cert(vec![certificate], private_key)
    else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(crypto) = QuicCryptoServerConfig::try_from(crypto) else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let mut server_configuration = QuicServerConfig::with_crypto(Arc::new(crypto));
    server_configuration.transport_config(Arc::new(transport_configuration));

    server_configuration
}

fn create_test_connection() -> Connection {
    let (quic_handle, quic) = create_dummy_quic_connection();
    let now = Instant::now();

    create_connection(quic_handle, Some("localhost".to_owned()), quic, now)
}

fn create_test_engine(authority: Option<String>) -> Engine {
    let configuration = Configuration::default();

    match authority {
        None => Engine::server(&configuration, &EarlyEventConfiguration::default(), 100, 0),
        Some(authority) => Engine::client(authority, &configuration, 100, 0),
    }
}

fn deliver(
    workspace: &[u8],
    transmit: &QuicTransmit,
    source_address: SocketAddr,
    endpoint: &mut QuicEndpoint,
    connection: &mut Connection,
    now: Instant,
) {
    let payload = workspace.get(..transmit.size).unwrap_or_default();
    let segment_size = transmit.segment_size.unwrap_or(transmit.size);

    for datagram in payload.chunks(segment_size) {
        let mut response = Vec::new();
        if let Some(QuicDatagramEvent::ConnectionEvent(_, event)) = endpoint.handle(
            now,
            source_address,
            None,
            None,
            BytesMut::from(datagram),
            &mut response,
        ) {
            connection.handle_quic_connection_event(event);
            connection.process_quic_events(now);
        }
    }
}

fn drain_effects(connection: &mut Connection) -> Vec<UserEffect> {
    let mut effects = Vec::new();

    while let Some(effect) = connection.poll_effect() {
        effects.push(effect);
    }

    effects
}

fn open_client_webtransport_streams(pair: &mut ConnectedPair, writes: &[(CommandId, usize)]) {
    pair.client.handle_event(
        Event::User(UserEvent::CreateSession {
            command_id: CommandId::new(0),
            headers: vec![],
            path: "/".to_owned(),
            wt_available_protocols: None,
        }),
        pair.now,
    );
    for (command_id, _) in (1..).zip(writes) {
        pair.client.handle_event(
            Event::User(UserEvent::CreateStream {
                command_id: CommandId::new(command_id),
                is_unidirectional: false,
                session_id: SessionId::new(0),
            }),
            pair.now,
        );
    }
    for (stream_id, &(command_id, data_length)) in (4..).step_by(4).zip(writes) {
        pair.client.handle_event(
            Event::User(UserEvent::WriteStream {
                command_id,
                data: Bytes::from(vec![0; data_length]),
                end_stream: false,
                stream_id: StreamId::new(stream_id),
            }),
            pair.now,
        );
    }
    pair.drive();
    drain_effects(&mut pair.client);
}

fn open_server_webtransport_stream(pair: &mut ConnectedPair, payload: &[u8]) -> QuicStreamId {
    pair.client.handle_event(
        Event::User(UserEvent::CreateSession {
            command_id: CommandId::new(1),
            headers: vec![],
            path: "/".to_owned(),
            wt_available_protocols: None,
        }),
        pair.now,
    );
    pair.drive();
    let Some(stream_id) = pair.server.quic.streams().open(QuicDir::Uni) else {
        assert_eq!("some", "none");
        unreachable!()
    };
    let mut data = vec![0x40, 0x54, 0x00];
    data.extend_from_slice(payload);
    let mut send_stream = pair.server.quic.send_stream(stream_id);
    assert!(
        send_stream
            .write(&data)
            .is_ok_and(|written| written == data.len())
    );
    pair.drive();

    stream_id
}

fn raise_server_receive_window(pair: &mut ConnectedPair, receive_window: u32) {
    pair.server
        .quic
        .set_receive_window(QuicVarInt::from_u32(receive_window));
    let mut workspace = Vec::new();
    let Some(transmit) = pair.server.poll_transmit(&mut workspace, 1, pair.now) else {
        assert_eq!("some", "none");
        unreachable!()
    };
    deliver(
        &workspace,
        &transmit,
        server_address(),
        &mut pair.client_endpoint,
        &mut pair.client,
        pair.now,
    );
}

fn server_address() -> SocketAddr {
    SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443)
}

#[rstest]
#[case::application_closed(
    QuicConnectionError::ApplicationClosed(QuicApplicationClose {
        error_code: QuicVarInt::from_u32(7),
        reason: Bytes::from_static(b"bye"),
    }),
    Some(H3ErrorCode::new(7)),
    None,
    Some("bye"),
    ConnectionTermination::PeerClose
)]
#[case::cids_exhausted(
    QuicConnectionError::CidsExhausted,
    None,
    None,
    None,
    ConnectionTermination::LocalClose
)]
#[case::connection_closed(
    QuicConnectionError::ConnectionClosed(QuicConnectionClose {
        error_code: QuicTransportErrorCode::CONNECTION_REFUSED,
        frame_type: None,
        reason: Bytes::from_static(b"bye"),
    }),
    None,
    Some(QuicErrorCode::new(0x2)),
    Some("bye"),
    ConnectionTermination::PeerClose
)]
#[case::locally_closed(
    QuicConnectionError::LocallyClosed,
    None,
    None,
    None,
    ConnectionTermination::LocalClose
)]
#[case::reset(
    QuicConnectionError::Reset,
    None,
    None,
    None,
    ConnectionTermination::StatelessReset
)]
#[case::timed_out(
    QuicConnectionError::TimedOut,
    None,
    None,
    None,
    ConnectionTermination::IdleTimeout
)]
#[case::transport_error(
    QuicConnectionError::TransportError(QuicTransportError {
        code: QuicTransportErrorCode::PROTOCOL_VIOLATION,
        frame: None,
        reason: "bye".to_owned(),
    }),
    None,
    Some(QuicErrorCode::new(0xA)),
    Some("bye"),
    ConnectionTermination::LocalClose
)]
#[case::version_mismatch(
    QuicConnectionError::VersionMismatch,
    None,
    None,
    None,
    ConnectionTermination::VersionNegotiation
)]
fn test_connection_error_mapping(
    #[case] quic_connection_error: QuicConnectionError,
    #[case] h3_error_code: Option<H3ErrorCode>,
    #[case] quic_error_code: Option<QuicErrorCode>,
    #[case] reason: Option<&str>,
    #[case] termination: ConnectionTermination,
) {
    let error = connection_error(quic_connection_error);

    assert_eq!(error.h3_error_code, h3_error_code);
    assert_eq!(error.quic_error_code, quic_error_code);
    assert_eq!(error.reason.as_deref(), reason);
    assert_eq!(error.termination, termination);
}

#[test]
fn test_error_reflects_connection_close() {
    let mut connection = create_test_connection();
    let event = InternalEvent::CloseConnection;

    assert!(connection.error().is_none());

    connection.handle_event(Event::Internal(event), Instant::now());

    assert!(
        connection
            .error()
            .is_some_and(|error| error.termination == ConnectionTermination::LocalClose)
    );
}

#[test]
fn test_flush_stream_blocked_resumes_on_writable() {
    let mut pair = create_connected_pair(QuicTransportConfig::default());
    let Some(stream_id) = pair.client.quic.streams().open(QuicDir::Uni) else {
        assert_eq!("some", "none");
        unreachable!()
    };
    let mut payload = BytesMut::new();
    payload.put_slice(&[0x40, 0x54, 0x00]);
    payload.put_slice(&vec![0u8; 4 * 1024 * 1024]);
    let mut event_queue = VecDeque::new();

    pair.client.process_effects(
        vec![Effect::Quic(QuicEffect::SendStreamData {
            command_id: None,
            data: payload.freeze(),
            end_stream: true,
            stream_id: StreamId::new(u64::from(stream_id)),
        })],
        &mut event_queue,
        pair.now,
    );

    assert!(event_queue.is_empty());
    assert!(pair.client.send_buffers.contains_key(&stream_id));

    let mut received = 0;
    let mut stream_ended = false;
    while !stream_ended {
        pair.drive();
        let mut stream = pair.server.quic.recv_stream(stream_id);
        let Ok(mut chunks) = stream.read(true) else {
            assert_eq!("ok", "err");
            unreachable!()
        };
        loop {
            match chunks.next(usize::MAX) {
                Err(_) => break,
                Ok(None) => {
                    stream_ended = true;
                    break;
                }
                Ok(Some(chunk)) => received += chunk.bytes.len(),
            }
        }
        let _transmit = chunks.finalize();
    }
    pair.drive();

    assert_eq!(received, 4 * 1024 * 1024);
    assert!(!pair.client.send_buffers.contains_key(&stream_id));
}

#[test]
fn test_flush_stream_closed_stream_discards_buffer() {
    let mut pair = create_connected_pair(QuicTransportConfig::default());
    let Some(stream_id) = pair.client.quic.streams().open(QuicDir::Uni) else {
        assert_eq!("some", "none");
        unreachable!()
    };
    let mut event_queue = VecDeque::new();
    pair.client.process_effects(
        vec![Effect::Quic(QuicEffect::ResetStream {
            error_code: H3ErrorCode::new(0),
            stream_id: StreamId::new(u64::from(stream_id)),
        })],
        &mut event_queue,
        pair.now,
    );
    let mut buffer = SendBuffer::default();
    buffer.chunks.push_back(Bytes::from_static(b"data"));
    pair.client.send_buffers.insert(stream_id, buffer);

    pair.client.flush_stream(stream_id);

    assert!(!pair.client.send_buffers.contains_key(&stream_id));
}

#[test]
fn test_flush_stream_end_stream_buffer_removes_from_map() {
    let mut connection = create_test_connection();
    let stream_id = QuicStreamId::from(QuicVarInt::from_u32(1));
    let buffer = SendBuffer {
        end_stream: true,
        ..Default::default()
    };
    connection.send_buffers.insert(stream_id, buffer);

    connection.flush_stream(stream_id);

    assert!(!connection.send_buffers.contains_key(&stream_id));
}

#[test]
fn test_handle_event_dispatches_cleanly() {
    let mut connection = create_test_connection();
    let event = InternalEvent::PruneEarlyEvents;

    connection.handle_event(Event::Internal(event), Instant::now());

    assert!(connection.pending_effects.is_empty());
}

#[test]
fn test_handle_timeout_due_close_time_closes_connection() {
    let mut connection = create_test_connection();
    let mut event_queue = VecDeque::new();
    let now = Instant::now();
    let effects = vec![Effect::Quic(QuicEffect::CloseConnection {
        error_code: H3ErrorCode::new(7),
        reason: None,
        timeout: Some(Duration::from_secs_f64(0.001)),
    })];
    connection.process_effects(effects, &mut event_queue, now);

    connection.handle_timeout(now + Duration::from_millis(1));

    assert!(connection.error().is_some());
    assert!(connection.pending_close.is_none());
}

#[test]
fn test_handle_timeout_past_early_event_prune_time_updates_next_ttl() {
    let (quic_handle, quic) = create_dummy_quic_connection();
    let engine = create_test_engine(None);
    let now = Instant::now();
    let interval = Duration::from_secs(2);
    let Some(past_time) = now.checked_sub(Duration::from_secs(3)) else {
        assert_eq!("valid", "underflow");
        unreachable!()
    };
    let mut connection = Connection::new(quic_handle, quic, engine, Some(interval), past_time);

    connection.handle_timeout(now);

    assert_eq!(
        connection.early_event_prune,
        Some((now + interval, interval))
    );
}

#[test]
fn test_handle_timeout_with_unrepresentable_prune_time_stops_pruning() {
    let (quic_handle, quic) = create_dummy_quic_connection();
    let engine = create_test_engine(None);
    let now = Instant::now();
    let mut connection = Connection::new(quic_handle, quic, engine, Some(Duration::ZERO), now);
    connection.early_event_prune = Some((now, Duration::MAX));

    connection.handle_timeout(now);

    assert!(connection.early_event_prune.is_none());
}

#[test]
fn test_is_drained_reflects_expired_close() {
    let mut connection = create_test_connection();
    let event = InternalEvent::CloseConnection;
    let now = Instant::now();
    connection.handle_event(Event::Internal(event), now);

    assert!(!connection.is_drained());

    connection.handle_timeout(now + Duration::from_mins(1));

    assert!(connection.is_drained());
}

#[test]
fn test_is_handshaking_reflects_handshake_completion() {
    let connection = create_test_connection();
    let pair = create_connected_pair(QuicTransportConfig::default());

    assert!(connection.is_handshaking());
    assert!(!pair.client.is_handshaking());
}

#[test]
fn test_new_initialization_sets_correct_timer_states() {
    let (quic_handle, quic) = create_dummy_quic_connection();
    let engine = create_test_engine(None);
    let now = Instant::now();
    let early_event_ttl = Duration::from_secs(10);

    let connection = Connection::new(quic_handle, quic, engine, Some(early_event_ttl), now);

    assert_eq!(
        connection.early_event_prune,
        Some((now + early_event_ttl, early_event_ttl))
    );
}

#[test]
fn test_new_with_unrepresentable_prune_time_schedules_no_prune() {
    let (quic_handle, quic) = create_dummy_quic_connection();
    let engine = create_test_engine(None);

    let connection = Connection::new(
        quic_handle,
        quic,
        engine,
        Some(Duration::MAX),
        Instant::now(),
    );

    assert!(connection.early_event_prune.is_none());
}

#[test]
fn test_poll_effect_returns_none_initially() {
    let mut connection = create_test_connection();

    assert!(connection.poll_effect().is_none());
}

#[test]
fn test_poll_endpoint_events_initially_returns_none() {
    let mut connection = create_test_connection();

    let endpoint_event = connection.poll_endpoint_events();

    assert!(endpoint_event.is_none());
}

#[test]
fn test_poll_timeout_connection_timer_precedes_timers() {
    let mut pair = create_connected_pair(QuicTransportConfig::default());
    let Some(connection_timeout) = pair.server.quic.poll_timeout() else {
        assert_eq!("some", "none");
        unreachable!()
    };
    pair.server.early_event_prune = Some((
        connection_timeout + Duration::from_hours(1),
        Duration::from_secs(5),
    ));

    let result = pair.server.poll_timeout();

    assert_eq!(result, Some(connection_timeout));
}

#[test]
fn test_poll_timeout_returns_early_event_prune_time() {
    let (quic_handle, quic) = create_dummy_quic_connection();
    let engine = create_test_engine(None);
    let now = Instant::now();
    let early_event_ttl = Duration::from_secs(5);
    let mut connection = Connection::new(quic_handle, quic, engine, Some(early_event_ttl), now);

    let result = connection.poll_timeout();

    assert_eq!(result, Some(now + early_event_ttl));
}

#[test]
fn test_poll_transmit_limits_batch_to_udp_payload_size() {
    let mut connection = create_test_connection();
    let mut workspace = Vec::new();

    let transmit = connection.poll_transmit(&mut workspace, usize::MAX, Instant::now());

    assert!(transmit.is_some());
    assert!(
        u64::try_from(workspace.capacity())
            .is_ok_and(|capacity| capacity <= UDP_IPV4_PAYLOAD_SIZE_LIMIT)
    );
}

#[test]
fn test_poll_transmit_returns_padded_initial_packet() {
    let mut connection = create_test_connection();
    let mut workspace = Vec::new();

    let transmit = connection.poll_transmit(&mut workspace, usize::MAX, Instant::now());

    assert!(transmit.is_some());
    assert!(
        u64::try_from(workspace.len())
            .is_ok_and(|length| length >= QUIC_MIN_UDP_PAYLOAD_SIZE_LIMIT)
    );
}

#[test]
fn test_process_effects_user_effect_is_queued() {
    let mut connection = create_test_connection();
    let mut event_queue = VecDeque::new();
    let effects = vec![Effect::User(UserEffect::ReturnCommand {
        command_id: CommandId::new(1),
    })];

    connection.process_effects(effects, &mut event_queue, Instant::now());

    assert!(event_queue.is_empty());
    assert!(matches!(
        drain_effects(&mut connection).as_slice(),
        [UserEffect::ReturnCommand { command_id }] if *command_id == CommandId::new(1)
    ));
}

#[test]
fn test_process_quic_effect_close_connection_already_closed_skipped() {
    let mut connection = create_test_connection();
    let mut event_queue = VecDeque::new();
    let effects = vec![
        Effect::Quic(QuicEffect::CloseConnection {
            error_code: H3ErrorCode::new(0),
            reason: None,
            timeout: None,
        }),
        Effect::Quic(QuicEffect::CloseConnection {
            error_code: H3ErrorCode::new(1),
            reason: None,
            timeout: None,
        }),
    ];

    connection.process_effects(effects, &mut event_queue, Instant::now());

    assert!(matches!(
        event_queue.pop_front(),
        Some(QuicEvent::ConnectionClosed { error })
            if error.h3_error_code == Some(H3ErrorCode::new(0))
    ));
    assert!(event_queue.is_empty());
}

#[test]
fn test_process_quic_effect_close_connection_replaces_deferred_close() {
    let mut connection = create_test_connection();
    let mut event_queue = VecDeque::new();
    let effects = vec![
        Effect::Quic(QuicEffect::CloseConnection {
            error_code: H3ErrorCode::new(7),
            reason: None,
            timeout: Some(Duration::from_secs_f64(5.0)),
        }),
        Effect::Quic(QuicEffect::CloseConnection {
            error_code: H3ErrorCode::new(7),
            reason: None,
            timeout: None,
        }),
    ];

    connection.process_effects(effects, &mut event_queue, Instant::now());

    assert!(connection.error().is_some());
    assert!(connection.pending_close.is_none());
    assert!(matches!(
        event_queue.pop_front(),
        Some(QuicEvent::ConnectionClosed { error })
            if error.h3_error_code == Some(H3ErrorCode::new(7))
    ));
}

#[test]
fn test_process_quic_effect_close_connection_reports_termination() {
    let mut connection = create_test_connection();
    let mut event_queue = VecDeque::new();
    let effects = vec![Effect::Quic(QuicEffect::CloseConnection {
        error_code: H3ErrorCode::new(0),
        reason: None,
        timeout: None,
    })];

    connection.process_effects(effects, &mut event_queue, Instant::now());

    assert!(connection.pending_effects.is_empty());
    assert!(matches!(
        event_queue.pop_front(),
        Some(QuicEvent::ConnectionClosed { error })
            if error.h3_error_code == Some(H3ErrorCode::new(0))
                && error.quic_error_code.is_none()
                && error.reason.as_deref() == Some("")
                && error.termination == ConnectionTermination::LocalClose
    ));
}

#[rstest]
#[case::borrowed(Cow::Borrowed("shutdown"))]
#[case::owned(Cow::Owned("shutdown".to_owned()))]
fn test_process_quic_effect_close_connection_with_reason_reports_termination(
    #[case] reason: Cow<'static, str>,
) {
    let mut connection = create_test_connection();
    let mut event_queue = VecDeque::new();
    let effects = vec![Effect::Quic(QuicEffect::CloseConnection {
        error_code: H3ErrorCode::new(0),
        reason: Some(reason),
        timeout: None,
    })];

    connection.process_effects(effects, &mut event_queue, Instant::now());

    assert!(connection.pending_effects.is_empty());
    assert!(matches!(
        event_queue.pop_front(),
        Some(QuicEvent::ConnectionClosed { error })
            if error.h3_error_code == Some(H3ErrorCode::new(0))
                && error.reason.as_deref() == Some("shutdown")
    ));
}

#[test]
fn test_process_quic_effect_close_connection_with_timeout_defers_close() {
    let mut connection = create_test_connection();
    let mut event_queue = VecDeque::new();
    let now = Instant::now();
    let effects = vec![Effect::Quic(QuicEffect::CloseConnection {
        error_code: H3ErrorCode::new(7),
        reason: None,
        timeout: Some(Duration::from_secs_f64(0.001)),
    })];

    connection.process_effects(effects, &mut event_queue, now);

    assert!(connection.error().is_none());
    assert!(event_queue.is_empty());
    assert!(matches!(
        connection.pending_close,
        Some((
                close_time,
                QuicEffect::CloseConnection {
                    error_code,
                    reason: None,
                    timeout: None,
                },
        )) if error_code == H3ErrorCode::new(7) && close_time == now + Duration::from_millis(1)
    ));
    assert_eq!(
        connection.poll_timeout(),
        Some(now + Duration::from_millis(1))
    );
}

#[test]
fn test_process_quic_effect_close_connection_with_unrepresentable_close_time_defers_nothing() {
    let mut connection = create_test_connection();
    let mut event_queue = VecDeque::new();
    let effects = vec![Effect::Quic(QuicEffect::CloseConnection {
        error_code: H3ErrorCode::new(7),
        reason: None,
        timeout: Some(Duration::MAX),
    })];

    connection.process_effects(effects, &mut event_queue, Instant::now());

    assert!(connection.error().is_none());
    assert!(event_queue.is_empty());
    assert!(connection.pending_close.is_none());
}

#[rstest]
#[case::bidirectional(false, 0)]
#[case::unidirectional(true, 14)]
fn test_process_quic_effect_create_stream_opens_stream(
    #[case] is_unidirectional: bool,
    #[case] expected_stream_id: u64,
) {
    let mut pair = create_connected_pair(QuicTransportConfig::default());
    let mut event_queue = VecDeque::new();
    let effects = vec![Effect::Quic(QuicEffect::CreateStream {
        command_id: Some(CommandId::new(1)),
        is_unidirectional,
        session_id: Some(SessionId::new(0)),
    })];

    pair.client
        .process_effects(effects, &mut event_queue, pair.now);

    assert!(matches!(
        event_queue.pop_front(),
        Some(QuicEvent::StreamCreated {
                command_id: Some(command_id),
                is_unidirectional: bound_unidirectional,
                session_id: Some(session_id),
                stream_id,
        }) if session_id == SessionId::new(0)
            && command_id == CommandId::new(1)
            && stream_id == StreamId::new(expected_stream_id)
            && bound_unidirectional == is_unidirectional
    ));

    assert!(pair.client.send_buffers.is_empty());
}

#[test]
fn test_process_quic_effect_create_stream_unconnected_reports_blocked() {
    let mut connection = create_test_connection();
    let mut event_queue = VecDeque::new();
    let effects = vec![Effect::Quic(QuicEffect::CreateStream {
        command_id: Some(CommandId::new(1)),
        is_unidirectional: false,
        session_id: Some(SessionId::new(2)),
    })];

    connection.process_effects(effects, &mut event_queue, Instant::now());

    assert!(matches!(
        event_queue.pop_front(),
        Some(QuicEvent::StreamBlocked {
                command_id: Some(command_id),
                is_unidirectional: false,
                session_id: Some(session_id),
        }) if session_id == SessionId::new(2) && command_id == CommandId::new(1)
    ));
    assert!(event_queue.is_empty());
}

#[test]
fn test_process_quic_effect_create_stream_waits_for_stream_available() {
    let mut server_transport_configuration = QuicTransportConfig::default();
    server_transport_configuration.max_concurrent_bidi_streams(QuicVarInt::from_u32(0));
    let mut pair = create_connected_pair(server_transport_configuration);
    let mut event_queue = VecDeque::new();
    let effects = vec![Effect::Quic(QuicEffect::CreateStream {
        command_id: Some(CommandId::new(1)),
        is_unidirectional: false,
        session_id: None,
    })];
    pair.client
        .process_effects(effects.clone(), &mut event_queue, pair.now);
    pair.server
        .quic
        .set_max_concurrent_streams(QuicDir::Bi, QuicVarInt::from_u32(1));
    let mut workspace = Vec::new();
    let Some(transmit) = pair.server.poll_transmit(&mut workspace, 1, pair.now) else {
        assert_eq!("some", "none");
        unreachable!()
    };
    let mut response = Vec::new();
    let Some(QuicDatagramEvent::ConnectionEvent(_, event)) = pair.client_endpoint.handle(
        pair.now,
        server_address(),
        None,
        None,
        BytesMut::from(workspace.get(..transmit.size).unwrap_or_default()),
        &mut response,
    ) else {
        assert_eq!("some", "none");
        unreachable!()
    };
    pair.client.handle_quic_connection_event(event);

    pair.client
        .process_effects(effects.clone(), &mut event_queue, pair.now);
    pair.client.process_quic_events(pair.now);
    pair.client
        .process_effects(effects, &mut event_queue, pair.now);

    assert!(matches!(
        event_queue.make_contiguous(),
        [
            QuicEvent::StreamBlocked { .. },
            QuicEvent::StreamBlocked { .. },
            QuicEvent::StreamCreated { stream_id, .. }
        ] if *stream_id == StreamId::new(0)
    ));
}

#[test]
fn test_process_quic_effect_get_max_datagram_size_connected_succeeds() {
    let mut pair = create_connected_pair(QuicTransportConfig::default());
    let Some(max_size) = pair.client.quic.datagrams().max_size() else {
        assert_eq!("some", "none");
        unreachable!()
    };
    let mut event_queue = VecDeque::new();
    let effects = vec![Effect::Quic(QuicEffect::GetMaxDatagramSize {
        command_id: CommandId::new(1),
        header_length: 1,
    })];

    pair.client
        .process_effects(effects, &mut event_queue, pair.now);

    assert!(event_queue.is_empty());
    assert!(matches!(
        drain_effects(&mut pair.client).as_slice(),
        [UserEffect::CompleteCommand {
                command_id,
                result: CommandResult::MaxDatagramSize(max_datagram_size),
        }] if *command_id == CommandId::new(1)
            && u64::try_from(max_size - 1).is_ok_and(|expected| expected == *max_datagram_size)
    ));
}

#[test]
fn test_process_quic_effect_get_max_datagram_size_header_exceeded_returns_zero() {
    let mut server_transport_configuration = QuicTransportConfig::default();
    server_transport_configuration.datagram_receive_buffer_size(Some(1));
    let mut pair = create_connected_pair(server_transport_configuration);
    let mut event_queue = VecDeque::new();
    let effects = vec![Effect::Quic(QuicEffect::GetMaxDatagramSize {
        command_id: CommandId::new(1),
        header_length: 1,
    })];

    pair.client
        .process_effects(effects, &mut event_queue, pair.now);

    assert!(event_queue.is_empty());
    assert!(matches!(
        drain_effects(&mut pair.client).as_slice(),
        [UserEffect::CompleteCommand {
            command_id,
            result: CommandResult::MaxDatagramSize(0),
        }] if *command_id == CommandId::new(1)
    ));
}

#[test]
fn test_process_quic_effect_get_max_datagram_size_limited_by_send_buffer() {
    let mut server_transport_configuration = QuicTransportConfig::default();
    server_transport_configuration.datagram_send_buffer_size(600);
    let mut pair = create_connected_pair(server_transport_configuration);
    let max_size = pair.server.quic.datagrams().send_buffer_space();
    let mut event_queue = VecDeque::new();
    let effects = vec![
        Effect::Quic(QuicEffect::SendDatagram {
            command_id: CommandId::new(1),
            header: Bytes::from_static(&[0x00]),
            payload: Bytes::from_static(b"datagram"),
        }),
        Effect::Quic(QuicEffect::GetMaxDatagramSize {
            command_id: CommandId::new(2),
            header_length: 1,
        }),
    ];

    pair.server
        .process_effects(effects, &mut event_queue, pair.now);

    assert!(event_queue.is_empty());
    assert!(matches!(
        drain_effects(&mut pair.server).as_slice(),
        [
            UserEffect::CompleteCommand {
                command_id: first_command_id,
                result: CommandResult::DatagramSent(true),
            },
            UserEffect::CompleteCommand {
                command_id: second_command_id,
                result: CommandResult::MaxDatagramSize(max_datagram_size),
            }
        ] if *first_command_id == CommandId::new(1)
            && *second_command_id == CommandId::new(2)
            && u64::try_from(max_size - 1).is_ok_and(|expected| expected == *max_datagram_size)
    ));
}

#[test]
fn test_process_quic_effect_get_remote_address_after_migration_returns_new_address() {
    let mut pair = create_connected_pair(QuicTransportConfig::default());
    let new_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 50001);
    let mut workspace = Vec::new();
    pair.client.quic.ping();
    let Some(transmit) = pair.client.poll_transmit(&mut workspace, 1, pair.now) else {
        assert_eq!("some", "none");
        unreachable!()
    };
    deliver(
        &workspace,
        &transmit,
        new_address,
        &mut pair.server_endpoint,
        &mut pair.server,
        pair.now,
    );
    let mut event_queue = VecDeque::new();
    let effects = vec![Effect::Quic(QuicEffect::GetRemoteAddress {
        command_id: CommandId::new(1),
    })];

    pair.server
        .process_effects(effects, &mut event_queue, pair.now);

    assert!(event_queue.is_empty());
    assert!(matches!(
        drain_effects(&mut pair.server).as_slice(),
        [UserEffect::CompleteCommand {
                command_id,
                result: CommandResult::RemoteAddress(remote_address),
        }] if *command_id == CommandId::new(1) && *remote_address == new_address
    ));
}

#[test]
fn test_process_quic_effect_receive_reset_stream_closed_stream_ignored() {
    let mut pair = create_connected_pair(QuicTransportConfig::default());
    let quic_stream_id = open_server_webtransport_stream(&mut pair, b"abc");
    let mut send_stream = pair.server.quic.send_stream(quic_stream_id);
    assert!(matches!(send_stream.finish(), Ok(())));
    pair.drive();
    let stream_id = u64::from(quic_stream_id);
    let mut event_queue = VecDeque::new();
    pair.client.process_effects(
        vec![Effect::Quic(QuicEffect::ReceiveStreamData {
            max_size: 100,
            stream_id: StreamId::new(stream_id),
        })],
        &mut event_queue,
        pair.now,
    );
    event_queue.clear();

    pair.client.process_effects(
        vec![Effect::Quic(QuicEffect::ReceiveResetStream {
            stream_id: StreamId::new(stream_id),
        })],
        &mut event_queue,
        pair.now,
    );

    assert!(event_queue.is_empty());
    assert!(
        !pair
            .client
            .pending_reset_stream_ids
            .contains(&quic_stream_id)
    );
}

#[test]
fn test_process_quic_effect_receive_reset_stream_reports_reset() {
    let mut pair = create_connected_pair(QuicTransportConfig::default());
    let stream_id = open_server_webtransport_stream(&mut pair, b"");
    let mut send_stream = pair.server.quic.send_stream(stream_id);
    assert!(matches!(send_stream.reset(QuicVarInt::from_u32(7)), Ok(())));
    pair.drive();
    let mut event_queue = VecDeque::new();

    pair.client.process_effects(
        vec![Effect::Quic(QuicEffect::ReceiveResetStream {
            stream_id: StreamId::new(u64::from(stream_id)),
        })],
        &mut event_queue,
        pair.now,
    );

    assert!(matches!(
        event_queue.pop_front(),
        Some(QuicEvent::ResetStreamReceived { error_code, .. }) if error_code == H3ErrorCode::new(7)
    ));
    assert!(!pair.client.pending_reset_stream_ids.contains(&stream_id));
}

#[test]
fn test_process_quic_effect_receive_reset_stream_waits_for_reset() {
    let mut pair = create_connected_pair(QuicTransportConfig::default());
    let stream_id = open_server_webtransport_stream(&mut pair, b"abc");
    let mut event_queue = VecDeque::new();

    pair.client.process_effects(
        vec![Effect::Quic(QuicEffect::ReceiveResetStream {
            stream_id: StreamId::new(u64::from(stream_id)),
        })],
        &mut event_queue,
        pair.now,
    );

    assert!(event_queue.is_empty());
    assert!(pair.client.pending_reset_stream_ids.contains(&stream_id));

    let mut send_stream = pair.server.quic.send_stream(stream_id);
    assert!(matches!(send_stream.reset(QuicVarInt::from_u32(7)), Ok(())));
    pair.drive();

    assert!(!pair.client.pending_reset_stream_ids.contains(&stream_id));
}

#[test]
fn test_process_quic_effect_receive_stop_sending_reports_stop_sending() {
    let mut pair = create_connected_pair(QuicTransportConfig::default());
    let Some(stream_id) = pair.client.quic.streams().open(QuicDir::Bi) else {
        assert_eq!("some", "none");
        unreachable!()
    };
    assert!(matches!(
        pair.client
            .quic
            .recv_stream(stream_id)
            .stop(QuicVarInt::from_u32(7)),
        Ok(())
    ));
    pair.drive();
    let mut event_queue = VecDeque::new();

    pair.server.process_effects(
        vec![Effect::Quic(QuicEffect::ReceiveStopSending {
            stream_id: StreamId::new(u64::from(stream_id)),
        })],
        &mut event_queue,
        pair.now,
    );

    assert!(matches!(
        event_queue.pop_front(),
        Some(QuicEvent::StopSendingReceived { error_code, .. }) if error_code == H3ErrorCode::new(7)
    ));
    assert!(event_queue.is_empty());
}

#[test]
fn test_process_quic_effect_receive_stop_sending_without_stop_sending_ignored() {
    let mut pair = create_connected_pair(QuicTransportConfig::default());
    let Some(stream_id) = pair.client.quic.streams().open(QuicDir::Bi) else {
        assert_eq!("some", "none");
        unreachable!()
    };
    let mut send_stream = pair.client.quic.send_stream(stream_id);
    assert!(matches!(send_stream.write(&[0x40]), Ok(1)));
    pair.drive();
    let mut event_queue = VecDeque::new();

    pair.server.process_effects(
        vec![Effect::Quic(QuicEffect::ReceiveStopSending {
            stream_id: StreamId::new(u64::from(stream_id)),
        })],
        &mut event_queue,
        pair.now,
    );

    assert!(event_queue.is_empty());
}

#[test]
fn test_process_quic_effect_receive_stream_data_closed_stream_ignored() {
    let mut pair = create_connected_pair(QuicTransportConfig::default());
    let quic_stream_id = open_server_webtransport_stream(&mut pair, b"abc");
    let mut send_stream = pair.server.quic.send_stream(quic_stream_id);
    assert!(matches!(send_stream.finish(), Ok(())));
    pair.drive();
    let stream_id = u64::from(quic_stream_id);
    let mut event_queue = VecDeque::new();
    pair.client.process_effects(
        vec![Effect::Quic(QuicEffect::ReceiveStreamData {
            max_size: 100,
            stream_id: StreamId::new(stream_id),
        })],
        &mut event_queue,
        pair.now,
    );
    event_queue.clear();

    pair.client.process_effects(
        vec![Effect::Quic(QuicEffect::ReceiveStreamData {
            max_size: 100,
            stream_id: StreamId::new(stream_id),
        })],
        &mut event_queue,
        pair.now,
    );

    assert!(event_queue.is_empty());
    assert!(!pair.client.pending_receives.contains_key(&quic_stream_id));
}

#[test]
fn test_process_quic_effect_receive_stream_data_concatenates_chunks() {
    let mut pair = create_connected_pair(QuicTransportConfig::default());
    let stream_id = open_server_webtransport_stream(&mut pair, b"abc");
    let mut send_stream = pair.server.quic.send_stream(stream_id);
    assert!(matches!(send_stream.write(b"def"), Ok(3)));
    assert!(matches!(send_stream.finish(), Ok(())));
    pair.drive();
    let mut event_queue = VecDeque::new();
    pair.client.pending_reset_stream_ids.insert(stream_id);

    pair.client.process_effects(
        vec![Effect::Quic(QuicEffect::ReceiveStreamData {
            max_size: 100,
            stream_id: StreamId::new(u64::from(stream_id)),
        })],
        &mut event_queue,
        pair.now,
    );

    assert!(matches!(
        event_queue.pop_front(),
        Some(QuicEvent::StreamDataReceived {
            data,
            stream_ended: true,
            ..
        }) if data.as_ref() == b"abcdef"
    ));
    assert!(!pair.client.pending_receives.contains_key(&stream_id));
    assert!(!pair.client.pending_reset_stream_ids.contains(&stream_id));
}

#[test]
fn test_process_quic_effect_receive_stream_data_reads_up_to_limit() {
    let mut pair = create_connected_pair(QuicTransportConfig::default());
    let quic_stream_id = open_server_webtransport_stream(&mut pair, b"hello");
    let stream_id = u64::from(quic_stream_id);
    let mut event_queue = VecDeque::new();
    pair.client.pending_reset_stream_ids.insert(quic_stream_id);

    pair.client.process_effects(
        vec![Effect::Quic(QuicEffect::ReceiveStreamData {
            max_size: 3,
            stream_id: StreamId::new(stream_id),
        })],
        &mut event_queue,
        pair.now,
    );
    pair.client.process_effects(
        vec![Effect::Quic(QuicEffect::ReceiveStreamData {
            max_size: 100,
            stream_id: StreamId::new(stream_id),
        })],
        &mut event_queue,
        pair.now,
    );

    assert!(matches!(
        event_queue.pop_front(),
        Some(QuicEvent::StreamDataReceived {
            data,
            stream_ended: false,
            ..
        }) if data.as_ref() == b"hel"
    ));
    assert!(matches!(
        event_queue.pop_front(),
        Some(QuicEvent::StreamDataReceived {
            data,
            stream_ended: false,
            ..
        }) if data.as_ref() == b"lo"
    ));
    assert!(!pair.client.pending_receives.contains_key(&quic_stream_id));
    assert!(
        pair.client
            .pending_reset_stream_ids
            .contains(&quic_stream_id)
    );
}

#[test]
fn test_process_quic_effect_receive_stream_data_reports_reset() {
    let mut pair = create_connected_pair(QuicTransportConfig::default());
    let stream_id = open_server_webtransport_stream(&mut pair, b"");
    let mut send_stream = pair.server.quic.send_stream(stream_id);
    assert!(matches!(send_stream.reset(QuicVarInt::from_u32(7)), Ok(())));
    pair.drive();
    let mut event_queue = VecDeque::new();
    pair.client.pending_reset_stream_ids.insert(stream_id);

    pair.client.process_effects(
        vec![Effect::Quic(QuicEffect::ReceiveStreamData {
            max_size: 100,
            stream_id: StreamId::new(u64::from(stream_id)),
        })],
        &mut event_queue,
        pair.now,
    );

    assert!(matches!(
        event_queue.pop_front(),
        Some(QuicEvent::ResetStreamReceived { error_code, .. }) if error_code == H3ErrorCode::new(7)
    ));
    assert!(!pair.client.pending_receives.contains_key(&stream_id));
    assert!(!pair.client.pending_reset_stream_ids.contains(&stream_id));
}

#[test]
fn test_process_quic_effect_receive_stream_data_waits_for_data() {
    let mut pair = create_connected_pair(QuicTransportConfig::default());
    let Some(stream_id) = pair.server.quic.streams().open(QuicDir::Uni) else {
        assert_eq!("some", "none");
        unreachable!()
    };
    let mut send_stream = pair.server.quic.send_stream(stream_id);
    assert!(matches!(send_stream.write(&[0x40]), Ok(1)));
    pair.drive();

    assert_eq!(pair.client.pending_receives.get(&stream_id), Some(&1));

    let mut send_stream = pair.server.quic.send_stream(stream_id);
    assert!(matches!(send_stream.write(&[0x54, 0x00]), Ok(2)));
    pair.drive();

    assert!(!pair.client.pending_receives.contains_key(&stream_id));
}

#[test]
fn test_process_quic_effect_reset_stream_removes_blocked_stream() {
    let mut server_transport_configuration = QuicTransportConfig::default();
    server_transport_configuration.receive_window(QuicVarInt::from_u32(1024));
    let mut pair = create_connected_pair(server_transport_configuration);
    open_client_webtransport_streams(
        &mut pair,
        &[
            (CommandId::new(100), 2048),
            (CommandId::new(101), 2048),
            (CommandId::new(102), 2048),
        ],
    );
    raise_server_receive_window(&mut pair, 2048);
    let stream_id = QuicStreamId::from(QuicVarInt::from_u32(12));
    assert!(pair.client.unblocked_stream_ids.values().eq([&stream_id]));

    pair.client.handle_event(
        Event::User(UserEvent::ResetStream {
            command_id: CommandId::new(103),
            error_code: ApplicationErrorCode::new(0),
            stream_id: StreamId::new(12),
        }),
        pair.now,
    );

    assert!(
        !pair
            .client
            .blocked_stream_sequence_numbers
            .contains_key(&stream_id)
    );
    assert!(pair.client.unblocked_stream_ids.is_empty());
}

#[test]
fn test_process_quic_effect_reset_stream_removes_send_buffer() {
    let mut connection = create_test_connection();
    let mut event_queue = VecDeque::new();
    let stream_id = QuicStreamId::from(QuicVarInt::from_u32(1));
    let effects = vec![Effect::Quic(QuicEffect::ResetStream {
        error_code: H3ErrorCode::new(0),
        stream_id: StreamId::new(1),
    })];
    connection
        .send_buffers
        .insert(stream_id, SendBuffer::default());

    connection.process_effects(effects, &mut event_queue, Instant::now());

    assert!(!connection.send_buffers.contains_key(&stream_id));
}

#[test]
fn test_process_quic_effect_send_datagram_buffer_full_drops_datagram() {
    let mut server_transport_configuration = QuicTransportConfig::default();
    server_transport_configuration.datagram_send_buffer_size(64);
    let mut pair = create_connected_pair(server_transport_configuration);
    let mut event_queue = VecDeque::new();
    let effects = vec![
        Effect::Quic(QuicEffect::SendDatagram {
            command_id: CommandId::new(1),
            header: Bytes::from_static(&[0x00]),
            payload: Bytes::from_static(b"datagram"),
        }),
        Effect::Quic(QuicEffect::SendDatagram {
            command_id: CommandId::new(2),
            header: Bytes::from_static(&[0x00]),
            payload: Bytes::from_static(b"datagram"),
        }),
    ];

    pair.server
        .process_effects(effects, &mut event_queue, pair.now);
    pair.drive();

    assert!(event_queue.is_empty());
    assert!(matches!(
        drain_effects(&mut pair.server).as_slice(),
        [
            UserEffect::CompleteCommand {
                command_id: first_command_id,
                result: CommandResult::DatagramSent(true),
            },
            UserEffect::CompleteCommand {
                command_id: second_command_id,
                result: CommandResult::DatagramSent(false),
            }
        ] if *first_command_id == CommandId::new(1) && *second_command_id == CommandId::new(2)
    ));
    assert_eq!(pair.server.quic.stats().frame_tx.datagram, 1);
}

#[test]
fn test_process_quic_effect_send_datagram_connected_succeeds() {
    let mut pair = create_connected_pair(QuicTransportConfig::default());
    let mut event_queue = VecDeque::new();
    let effects = vec![Effect::Quic(QuicEffect::SendDatagram {
        command_id: CommandId::new(1),
        header: Bytes::from_static(&[0x00]),
        payload: Bytes::from_static(b"datagram"),
    })];

    pair.client
        .process_effects(effects, &mut event_queue, pair.now);
    pair.drive();

    assert!(event_queue.is_empty());
    assert!(matches!(
        drain_effects(&mut pair.client).as_slice(),
        [UserEffect::CompleteCommand {
            command_id,
            result: CommandResult::DatagramSent(true),
        }] if *command_id == CommandId::new(1)
    ));
    assert_eq!(pair.client.quic.stats().frame_tx.datagram, 1);
    assert_eq!(pair.server.quic.stats().frame_rx.datagram, 1);
}

#[test]
fn test_process_quic_effect_send_datagram_oversized_fails() {
    let mut pair = create_connected_pair(QuicTransportConfig::default());
    let mut event_queue = VecDeque::new();
    let effects = vec![Effect::Quic(QuicEffect::SendDatagram {
        command_id: CommandId::new(1),
        header: Bytes::from_static(&[0x00]),
        payload: Bytes::from(vec![0u8; 65535]),
    })];

    pair.client
        .process_effects(effects, &mut event_queue, pair.now);

    assert!(event_queue.is_empty());
    assert!(matches!(
        drain_effects(&mut pair.client).as_slice(),
        [UserEffect::FailCommand {
                command_id,
                error: CommandError::Invalid,
                reason,
        }] if *command_id == CommandId::new(1) && reason == "wt_datagram send exceeded"
    ));
}

#[test]
fn test_process_quic_effect_send_stream_data_appends_to_send_buffer() {
    let mut connection = create_test_connection();
    let mut event_queue = VecDeque::new();
    let stream_id = 1u64;
    let data = Bytes::from_static(b"payload");
    let effects = vec![
        Effect::Quic(QuicEffect::SendStreamData {
            command_id: None,
            data,
            end_stream: false,
            stream_id: StreamId::new(stream_id),
        }),
        Effect::Quic(QuicEffect::SendStreamData {
            command_id: None,
            data: Bytes::new(),
            end_stream: true,
            stream_id: StreamId::new(stream_id),
        }),
    ];
    let quic_stream_id = QuicStreamId::from(QuicVarInt::from_u32(1));

    connection.process_effects(effects, &mut event_queue, Instant::now());

    let Some(buffer) = connection.send_buffers.get(&quic_stream_id) else {
        assert_eq!("found", "missing");
        unreachable!()
    };
    assert!(buffer.end_stream);
    assert_eq!(buffer.chunks.len(), 1);
}

#[test]
fn test_process_quic_effect_send_stream_data_reports_unsent() {
    let mut server_transport_configuration = QuicTransportConfig::default();
    server_transport_configuration.stream_receive_window(QuicVarInt::from_u32(16));
    let mut pair = create_connected_pair(server_transport_configuration);
    let Some(stream_id) = pair.client.quic.streams().open(QuicDir::Bi) else {
        assert_eq!("some", "none");
        unreachable!()
    };
    let mut event_queue = VecDeque::new();
    let effects = vec![Effect::Quic(QuicEffect::SendStreamData {
        command_id: Some(CommandId::new(1)),
        data: Bytes::from_static(&[0; 100]),
        end_stream: true,
        stream_id: StreamId::new(u64::from(stream_id)),
    })];

    pair.client
        .process_effects(effects, &mut event_queue, pair.now);

    assert!(matches!(
        event_queue.pop_front(),
        Some(QuicEvent::StreamDataBlocked {
            stream_id,
            unsent_length: 84,
        }) if stream_id == StreamId::new(0)
    ));
    assert!(event_queue.is_empty());
    assert!(pair.client.send_buffers.is_empty());

    let mut send_stream = pair.client.quic.send_stream(stream_id);
    assert!(matches!(send_stream.finish(), Ok(())));
}

#[test]
fn test_process_quic_effect_send_stream_data_waits_for_send_buffer() {
    let mut server_transport_configuration = QuicTransportConfig::default();
    server_transport_configuration.stream_receive_window(QuicVarInt::from_u32(2));
    let mut pair = create_connected_pair(server_transport_configuration);
    let Some(stream_id) = pair.client.quic.streams().open(QuicDir::Bi) else {
        assert_eq!("some", "none");
        unreachable!()
    };
    let mut event_queue = VecDeque::new();
    let effects = vec![
        Effect::Quic(QuicEffect::SendStreamData {
            command_id: None,
            data: Bytes::from_static(&[0x40, 0x41, 0x00]),
            end_stream: false,
            stream_id: StreamId::new(u64::from(stream_id)),
        }),
        Effect::Quic(QuicEffect::SendStreamData {
            command_id: Some(CommandId::new(1)),
            data: Bytes::new(),
            end_stream: true,
            stream_id: StreamId::new(u64::from(stream_id)),
        }),
    ];

    pair.client
        .process_effects(effects, &mut event_queue, pair.now);

    assert!(matches!(
        event_queue.pop_front(),
        Some(QuicEvent::StreamDataBlocked {
            stream_id,
            unsent_length: 0,
        }) if stream_id == StreamId::new(0)
    ));
    assert!(event_queue.is_empty());
    assert!(pair.client.send_buffers.contains_key(&stream_id));

    let mut send_stream = pair.client.quic.send_stream(stream_id);
    assert!(matches!(send_stream.finish(), Ok(())));
}

#[test]
fn test_process_quic_effect_send_stream_data_writes_stream() {
    let mut pair = create_connected_pair(QuicTransportConfig::default());
    let Some(stream_id) = pair.client.quic.streams().open(QuicDir::Bi) else {
        assert_eq!("some", "none");
        unreachable!()
    };
    let mut event_queue = VecDeque::new();
    let effects = vec![Effect::Quic(QuicEffect::SendStreamData {
        command_id: Some(CommandId::new(1)),
        data: Bytes::from_static(b"test"),
        end_stream: true,
        stream_id: StreamId::new(u64::from(stream_id)),
    })];

    pair.client
        .process_effects(effects, &mut event_queue, pair.now);

    assert!(matches!(
        event_queue.pop_front(),
        Some(QuicEvent::StreamDataSent { stream_id }) if stream_id == StreamId::new(0)
    ));
    assert!(event_queue.is_empty());
    assert!(pair.client.send_buffers.is_empty());

    let mut send_stream = pair.client.quic.send_stream(stream_id);
    assert!(send_stream.finish().is_err());
}

#[test]
fn test_process_quic_effect_stop_stream_removes_pending_receives() {
    let mut connection = create_test_connection();
    let mut event_queue = VecDeque::new();
    let stream_id = QuicStreamId::from(QuicVarInt::from_u32(1));
    let effects = vec![Effect::Quic(QuicEffect::StopStream {
        error_code: H3ErrorCode::new(0),
        stream_id: StreamId::new(1),
    })];
    connection.pending_receives.insert(stream_id, 100);
    connection.pending_reset_stream_ids.insert(stream_id);

    connection.process_effects(effects, &mut event_queue, Instant::now());

    assert!(!connection.pending_receives.contains_key(&stream_id));
    assert!(!connection.pending_reset_stream_ids.contains(&stream_id));
    assert!(connection.pending_effects.is_empty());
}

#[test]
fn test_process_quic_events_connected_without_peer_datagrams_closes_connection() {
    let mut server_transport_configuration = QuicTransportConfig::default();
    server_transport_configuration.datagram_receive_buffer_size(None);

    let mut pair = create_pair(
        create_client_configuration(),
        server_transport_configuration,
    );

    assert!(
        drain_effects(&mut pair.client)
            .iter()
            .any(|effect| matches!(
                effect,
                UserEffect::EmitConnectionEvent {
                    event: ConnectionEvent::Closed { error },
                } if error.h3_error_code == Some(ERR_WT_REQUIREMENTS_NOT_MET)
            ))
    );
}

#[test]
fn test_process_quic_events_connection_lost_discards_deferred_close() {
    let mut pair = create_connected_pair(QuicTransportConfig::default());
    let mut event_queue = VecDeque::new();
    let effects = vec![Effect::Quic(QuicEffect::CloseConnection {
        error_code: H3ErrorCode::new(0),
        reason: None,
        timeout: Some(Duration::from_secs_f64(10.0)),
    })];
    pair.client
        .process_effects(effects, &mut event_queue, pair.now);

    pair.server.handle_event(
        Event::User(UserEvent::CloseConnection {
            command_id: CommandId::new(1),
            error_code: H3ErrorCode::new(7),
            reason: None,
        }),
        pair.now,
    );
    pair.drive();

    assert!(pair.client.error().is_some());
    assert!(pair.client.pending_close.is_none());
}

#[test]
fn test_process_quic_events_connection_lost_reports_application_close() {
    let mut pair = create_connected_pair(QuicTransportConfig::default());

    pair.server.handle_event(
        Event::User(UserEvent::CloseConnection {
            command_id: CommandId::new(1),
            error_code: H3ErrorCode::new(7),
            reason: None,
        }),
        pair.now,
    );
    pair.drive();

    assert!(
        drain_effects(&mut pair.client)
            .iter()
            .any(|effect| matches!(
                effect,
                UserEffect::EmitConnectionEvent {
                    event: ConnectionEvent::Closed { error },
                } if error.h3_error_code == Some(H3ErrorCode::new(7))
                    && error.termination == ConnectionTermination::PeerClose
            ))
    );
}

#[test]
fn test_process_quic_events_connection_refused_reports_transport_close() {
    let now = Instant::now();
    let mut client_endpoint =
        QuicEndpoint::new(Arc::new(QuicEndpointConfig::default()), None, false, None);
    let mut server_endpoint = QuicEndpoint::new(
        Arc::new(QuicEndpointConfig::default()),
        Some(Arc::new(create_server_configuration(
            QuicTransportConfig::default(),
        ))),
        false,
        None,
    );
    let Ok((client_handle, quic)) = client_endpoint.connect(
        now,
        create_client_configuration(),
        server_address(),
        "localhost",
    ) else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let mut client = create_connection(client_handle, Some("localhost".to_owned()), quic, now);
    let mut workspace = Vec::new();
    let Some(transmit) = client.poll_transmit(&mut workspace, 1, now) else {
        assert_eq!("some", "none");
        unreachable!()
    };
    let mut response = Vec::new();
    let Some(QuicDatagramEvent::NewConnection(incoming)) = server_endpoint.handle(
        now,
        client_address(),
        None,
        None,
        BytesMut::from(workspace.get(..transmit.size).unwrap_or_default()),
        &mut response,
    ) else {
        assert_eq!("some", "none");
        unreachable!()
    };

    let refusal = server_endpoint.refuse(incoming, &mut response);
    deliver(
        &response,
        &refusal,
        server_address(),
        &mut client_endpoint,
        &mut client,
        now,
    );

    assert!(drain_effects(&mut client).iter().any(|effect| matches!(
        effect,
        UserEffect::EmitConnectionEvent {
            event: ConnectionEvent::Closed { error },
        } if error.quic_error_code == Some(QuicErrorCode::new(0x2))
            && error.termination == ConnectionTermination::PeerClose
    )));
}

#[test]
fn test_process_quic_events_handshake_failed_reports_transport_error() {
    let root_store: RootCertStore = TLS_SERVER_ROOTS.iter().cloned().collect();
    let Ok(client_configuration) = QuicClientConfig::with_root_certificates(Arc::new(root_store))
    else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    let mut pair = create_pair(client_configuration, QuicTransportConfig::default());

    assert!(
        drain_effects(&mut pair.client)
            .iter()
            .any(|effect| matches!(
                effect,
                UserEffect::EmitConnectionEvent {
                    event: ConnectionEvent::Closed { error },
                } if error.quic_error_code == Some(QuicErrorCode::new(0x130))
                    && error.termination == ConnectionTermination::LocalClose
            ))
    );
}

#[test]
fn test_process_quic_events_malformed_datagram_closes_connection() {
    let mut pair = create_connected_pair(QuicTransportConfig::default());
    assert!(matches!(
        pair.server.quic.datagrams().send(Bytes::new(), false),
        Ok(())
    ));

    pair.drive();

    assert!(
        drain_effects(&mut pair.client)
            .iter()
            .any(|effect| matches!(
                effect,
                UserEffect::EmitConnectionEvent {
                    event: ConnectionEvent::Closed { error },
                } if error.h3_error_code == Some(ERR_H3_DATAGRAM_ERROR)
            ))
    );
}

#[test]
fn test_process_quic_events_stream_available_opens_blocked_request_stream() {
    let mut server_transport_configuration = QuicTransportConfig::default();
    server_transport_configuration.max_concurrent_bidi_streams(QuicVarInt::from_u32(0));
    let mut pair = create_connected_pair(server_transport_configuration);
    let send_streams = pair.client.quic.streams().send_streams();

    pair.client.handle_event(
        Event::User(UserEvent::CreateSession {
            command_id: CommandId::new(1),
            headers: vec![],
            path: "/".to_owned(),
            wt_available_protocols: None,
        }),
        pair.now,
    );
    pair.drive();

    assert!(drain_effects(&mut pair.client).is_empty());
    assert_eq!(pair.client.quic.streams().send_streams(), send_streams);

    pair.server
        .quic
        .set_max_concurrent_streams(QuicDir::Bi, QuicVarInt::from_u32(1));
    pair.drive();

    assert_eq!(pair.client.quic.streams().send_streams(), send_streams + 1);
    assert!(pair.client.send_buffers.is_empty());
}

#[test]
fn test_process_quic_events_stream_stopped_discards_send_buffer() {
    let mut server_transport_configuration = QuicTransportConfig::default();
    server_transport_configuration.stream_receive_window(QuicVarInt::from_u32(16));
    let mut pair = create_connected_pair(server_transport_configuration);
    let Some(stream_id) = pair.client.quic.streams().open(QuicDir::Bi) else {
        assert_eq!("some", "none");
        unreachable!()
    };
    let mut data = vec![0x40, 0x41, 0x00];
    data.extend_from_slice(&[0u8; 1024]);
    let mut event_queue = VecDeque::new();
    let effects = vec![Effect::Quic(QuicEffect::SendStreamData {
        command_id: None,
        data: Bytes::from(data),
        end_stream: false,
        stream_id: StreamId::new(u64::from(stream_id)),
    })];
    pair.client
        .process_effects(effects, &mut event_queue, pair.now);
    pair.drive();
    assert!(pair.client.send_buffers.contains_key(&stream_id));

    assert!(matches!(
        pair.server
            .quic
            .recv_stream(stream_id)
            .stop(QuicVarInt::from_u32(0)),
        Ok(())
    ));
    pair.drive();

    assert!(!pair.client.send_buffers.contains_key(&stream_id));
    assert!(drain_effects(&mut pair.client).is_empty());
}

#[test]
fn test_process_quic_events_stream_writable_precedes_stream_available() {
    let mut server_transport_configuration = QuicTransportConfig::default();
    server_transport_configuration
        .max_concurrent_bidi_streams(QuicVarInt::from_u32(2))
        .receive_window(QuicVarInt::from_u32(1024));
    let mut pair = create_connected_pair(server_transport_configuration);
    open_client_webtransport_streams(&mut pair, &[(CommandId::new(100), 2048)]);
    pair.client.handle_event(
        Event::User(UserEvent::CreateStream {
            command_id: CommandId::new(101),
            is_unidirectional: false,
            session_id: SessionId::new(0),
        }),
        pair.now,
    );
    pair.server
        .quic
        .set_max_concurrent_streams(QuicDir::Bi, QuicVarInt::from_u32(3));

    raise_server_receive_window(&mut pair, 2048);

    assert!(matches!(
        drain_effects(&mut pair.client).as_slice(),
        [
            UserEffect::CompleteCommand {
                command_id: first_command_id,
                result: CommandResult::None,
            },
            ..,
            UserEffect::CompleteCommand {
                command_id: last_command_id,
                result: CommandResult::StreamId(stream_id),
            }
        ] if *first_command_id == CommandId::new(100)
            && *last_command_id == CommandId::new(101)
            && *stream_id == StreamId::new(8)
    ));
}

#[test]
fn test_process_quic_events_stream_writable_resumes_blocked_write() {
    let mut server_transport_configuration = QuicTransportConfig::default();
    server_transport_configuration.stream_receive_window(QuicVarInt::from_u32(16));
    let mut pair = create_connected_pair(server_transport_configuration);
    pair.client.handle_event(
        Event::User(UserEvent::CreateSession {
            command_id: CommandId::new(1),
            headers: vec![],
            path: "/".to_owned(),
            wt_available_protocols: None,
        }),
        pair.now,
    );
    pair.drive();
    pair.server.handle_event(
        Event::User(UserEvent::AcceptSession {
            command_id: CommandId::new(1),
            headers: vec![],
            session_id: SessionId::new(0),
            wt_protocol: None,
        }),
        pair.now,
    );
    pair.drive();
    pair.client.handle_event(
        Event::User(UserEvent::CreateStream {
            command_id: CommandId::new(2),
            is_unidirectional: false,
            session_id: SessionId::new(0),
        }),
        pair.now,
    );
    pair.client.handle_event(
        Event::User(UserEvent::WriteStream {
            command_id: CommandId::new(3),
            data: Bytes::from_static(&[0; 20]),
            end_stream: false,
            stream_id: StreamId::new(4),
        }),
        pair.now,
    );
    pair.drive();
    drain_effects(&mut pair.client);

    pair.server.handle_event(
        Event::User(UserEvent::ReadStream {
            command_id: CommandId::new(2),
            max_size: 20,
            stream_id: StreamId::new(4),
        }),
        pair.now,
    );
    pair.drive();

    assert!(matches!(
        drain_effects(&mut pair.client).as_slice(),
        [UserEffect::CompleteCommand {
            command_id,
            result: CommandResult::None,
        }] if *command_id == CommandId::new(3)
    ));
}

#[test]
fn test_process_quic_events_stream_writable_resumes_writes_in_blocked_order() {
    let mut server_transport_configuration = QuicTransportConfig::default();
    server_transport_configuration.receive_window(QuicVarInt::from_u32(1024));
    let mut pair = create_connected_pair(server_transport_configuration);
    open_client_webtransport_streams(
        &mut pair,
        &[
            (CommandId::new(100), 1536),
            (CommandId::new(101), 1536),
            (CommandId::new(102), 1024),
        ],
    );

    for (receive_window, completed_command_id) in [(2048, 100), (3072, 102), (4096, 101)] {
        raise_server_receive_window(&mut pair, receive_window);

        assert!(matches!(
            drain_effects(&mut pair.client).as_slice(),
            [UserEffect::CompleteCommand {
                command_id,
                result: CommandResult::None,
            }] if *command_id == CommandId::new(completed_command_id)
        ));
    }

    assert!(pair.client.blocked_stream_sequence_numbers.is_empty());
}

#[test]
fn test_process_quic_events_stream_writable_without_session_credit_removes_blocked_stream() {
    let mut server_transport_configuration = QuicTransportConfig::default();
    server_transport_configuration.stream_receive_window(QuicVarInt::from_u32(3 * 1024 * 1024));
    let mut pair = create_connected_pair(server_transport_configuration);
    open_client_webtransport_streams(
        &mut pair,
        &[
            (CommandId::new(100), 3 * 1024 * 1024),
            (CommandId::new(101), 3 * 1024 * 1024),
        ],
    );
    let stream_id = QuicStreamId::from(QuicVarInt::from_u32(4));
    assert!(
        pair.client
            .blocked_stream_sequence_numbers
            .contains_key(&stream_id)
    );

    let mut stream = pair.server.quic.recv_stream(stream_id);
    let Ok(mut chunks) = stream.read(true) else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    while let Ok(Some(_)) = chunks.next(usize::MAX) {}
    let _transmit = chunks.finalize();
    pair.drive();

    assert!(drain_effects(&mut pair.client).is_empty());
    assert!(pair.client.blocked_stream_sequence_numbers.is_empty());
}

#[test]
fn test_process_tls_effect_get_keying_material_connected_succeeds() {
    let mut pair = create_connected_pair(QuicTransportConfig::default());
    let mut event_queue = VecDeque::new();
    let effects = vec![Effect::Tls(TlsEffect::GetKeyingMaterial {
        command_id: CommandId::new(1),
        context: Bytes::from_static(b"context"),
        label: "label".to_owned(),
        length: 32,
    })];

    pair.client
        .process_effects(effects, &mut event_queue, pair.now);

    assert!(matches!(
        pair.client.pending_effects.pop_front(),
        Some(UserEffect::CompleteCommand {
                command_id,
                result: CommandResult::KeyingMaterial(material),
        }) if command_id == CommandId::new(1) && material.len() == 32
    ));
}

#[test]
fn test_process_tls_effect_get_keying_material_invalid_length_fails() {
    let mut pair = create_connected_pair(QuicTransportConfig::default());
    let mut event_queue = VecDeque::new();
    let effects = vec![Effect::Tls(TlsEffect::GetKeyingMaterial {
        command_id: CommandId::new(1),
        context: Bytes::from_static(b"context"),
        label: "label".to_owned(),
        length: 0,
    })];

    pair.client
        .process_effects(effects, &mut event_queue, pair.now);

    assert!(event_queue.is_empty());
    assert!(matches!(
        drain_effects(&mut pair.client).as_slice(),
        [UserEffect::FailCommand {
                command_id,
                error: CommandError::Invalid,
                reason,
        }] if *command_id == CommandId::new(1) && reason == "tls_keying_material resolve invalid"
    ));
}

#[test]
fn test_process_tls_effect_get_peer_certificates_with_peer_identity_returns_certificates() {
    let mut pair = create_connected_pair(QuicTransportConfig::default());
    let mut event_queue = VecDeque::new();
    let effects = vec![Effect::Tls(TlsEffect::GetPeerCertificates {
        command_id: CommandId::new(1),
    })];

    pair.client
        .process_effects(effects, &mut event_queue, pair.now);

    assert!(event_queue.is_empty());
    assert!(matches!(
        drain_effects(&mut pair.client).as_slice(),
        [UserEffect::CompleteCommand {
                command_id,
                result: CommandResult::PeerCertificates(peer_certificates),
        }] if *command_id == CommandId::new(1)
            && matches!(peer_certificates.as_slice(), [certificate] if !certificate.is_empty())
    ));
}

#[test]
fn test_process_tls_effect_get_peer_certificates_without_peer_identity_returns_empty() {
    let mut pair = create_connected_pair(QuicTransportConfig::default());
    let mut event_queue = VecDeque::new();
    let effects = vec![Effect::Tls(TlsEffect::GetPeerCertificates {
        command_id: CommandId::new(1),
    })];

    pair.server
        .process_effects(effects, &mut event_queue, pair.now);

    assert!(event_queue.is_empty());
    assert!(matches!(
        drain_effects(&mut pair.server).as_slice(),
        [UserEffect::CompleteCommand {
                command_id,
                result: CommandResult::PeerCertificates(peer_certificates),
        }] if *command_id == CommandId::new(1) && peer_certificates.is_empty()
    ));
}

#[test]
fn test_quic_handle_returns_assigned_handle() {
    let (_, quic) = create_dummy_quic_connection();
    let quic_handle = QuicConnectionHandle(7);

    let connection = create_connection(
        quic_handle,
        Some("localhost".to_owned()),
        quic,
        Instant::now(),
    );

    assert_eq!(connection.quic_handle(), quic_handle);
}
