//! Connection state machine.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use rustc_hash::{FxHashMap, FxHashSet};
use tracing::debug;

use crate::configuration::EarlyEventConfiguration;
use crate::constants::{
    ERR_H3_GREASE, ERR_H3_MESSAGE_ERROR, ERR_H3_NO_ERROR, ERR_H3_REQUEST_REJECTED,
    ERR_WT_BUFFERED_STREAM_REJECTED, ERR_WT_REQUIREMENTS_NOT_MET, ERR_WT_SESSION_GONE,
    HTTP_STATUS_CODE_MISDIRECTED_REQUEST, HTTP_STATUS_CODE_NOT_IMPLEMENTED, HTTP_STATUS_CODE_OK,
    HTTP_STATUS_CODE_TOO_MANY_REQUESTS, QUIC_VARINT_LIMIT, WT_AVAILABLE_PROTOCOLS, WT_PROTOCOL,
    WT_UPGRADE_TOKEN,
};
use crate::events::{
    ConnectionEvent, Effect, H3Effect, QuicEffect, SessionEvent, TlsEffect, UserEffect,
};
use crate::session::{Session, SessionParameters};
use crate::types::{
    ApplicationErrorCode, CommandError, CommandId, CommandResult, ConnectionDiagnostics,
    ConnectionError, ConnectionState, ConnectionTermination, H3Capsule, H3ErrorCode, H3Settings,
    Headers, SessionId, StreamId,
};
use crate::utilities;

const GREASE_SELECTION_DIVISOR: u64 = 2;

#[derive(Debug)]
pub(crate) struct Connection {
    accepted_session_ids: FxHashSet<SessionId>,
    authority: Option<String>,
    blocked_create_session_command_ids: BTreeMap<u64, CommandId>,
    close_timeout: Duration,
    closed_session_ids: BTreeSet<SessionId>,
    connected_at: Option<Instant>,
    earliest_early_event_at: Option<Instant>,
    early_event_buffer: FxHashMap<SessionId, Vec<(Instant, EarlyEvent)>>,
    early_event_configuration: Option<EarlyEventConfiguration>,
    early_event_count: usize,
    early_streams_bidi_closed: FxHashMap<SessionId, u64>,
    early_streams_uni_closed: FxHashMap<SessionId, u64>,
    error: Option<Arc<ConnectionError>>,
    initial_max_data: u64,
    initial_max_streams_bidi: u64,
    initial_max_streams_uni: u64,
    is_client: bool,
    local_goaway_sent: bool,
    max_pending_datagrams: u64,
    max_pending_streams: u64,
    max_sessions: u64,
    max_streams_bidi: u64,
    next_command_sequence_number: u64,
    no_error_code: H3ErrorCode,
    peer_enable_connect_protocol: u64,
    peer_goaway_received: bool,
    peer_h3_datagram: u64,
    peer_initial_max_data: u64,
    peer_initial_max_streams_bidi: u64,
    peer_initial_max_streams_uni: u64,
    peer_max_datagram_frame_size_received: bool,
    peer_max_field_section_size: Option<u64>,
    peer_settings_received: bool,
    peer_wt_enabled: u64,
    pending_datagram_ttl: Option<Duration>,
    pending_headers: VecDeque<(StreamId, Headers)>,
    session_receive_window: u64,
    session_requests: FxHashMap<CommandId, SessionRequest>,
    sessions: FxHashMap<SessionId, Session>,
    state: ConnectionState,
    stream_session_ids: FxHashMap<StreamId, SessionId>,
}

impl Connection {
    pub(crate) fn new(
        authority: Option<String>,
        parameters: ConnectionParameters,
        random_value: u64,
    ) -> Self {
        let is_client = authority.is_some();
        let no_error_code = if random_value.is_multiple_of(GREASE_SELECTION_DIVISOR) {
            ERR_H3_GREASE
        } else {
            ERR_H3_NO_ERROR
        };

        Self {
            accepted_session_ids: FxHashSet::default(),
            authority,
            blocked_create_session_command_ids: BTreeMap::new(),
            close_timeout: parameters.close_timeout,
            closed_session_ids: BTreeSet::new(),
            connected_at: None,
            earliest_early_event_at: None,
            early_event_buffer: FxHashMap::default(),
            early_event_configuration: parameters.early_event_configuration,
            early_event_count: 0,
            early_streams_bidi_closed: FxHashMap::default(),
            early_streams_uni_closed: FxHashMap::default(),
            error: None,
            initial_max_data: parameters.initial_max_data,
            initial_max_streams_bidi: parameters.initial_max_streams_bidi,
            initial_max_streams_uni: parameters.initial_max_streams_uni,
            is_client,
            local_goaway_sent: false,
            max_pending_datagrams: parameters.max_pending_datagrams,
            max_pending_streams: parameters.max_pending_streams,
            max_sessions: parameters.max_sessions,
            max_streams_bidi: parameters.max_streams_bidi,
            next_command_sequence_number: 0,
            no_error_code,
            peer_enable_connect_protocol: 0,
            peer_goaway_received: false,
            peer_h3_datagram: 0,
            peer_initial_max_data: 0,
            peer_initial_max_streams_bidi: 0,
            peer_initial_max_streams_uni: 0,
            peer_max_datagram_frame_size_received: false,
            peer_max_field_section_size: None,
            peer_settings_received: false,
            peer_wt_enabled: 0,
            pending_datagram_ttl: parameters.pending_datagram_ttl,
            pending_headers: VecDeque::new(),
            session_receive_window: parameters.session_receive_window,
            session_requests: FxHashMap::default(),
            sessions: FxHashMap::default(),
            state: ConnectionState::Handshaking,
            stream_session_ids: FxHashMap::default(),
        }
    }

    pub(crate) fn accept_session(
        &mut self,
        session_id: SessionId,
        command_id: CommandId,
        headers: Headers,
        wt_protocol: Option<String>,
        now: Instant,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        if let Some(session) = self.sessions.get_mut(&session_id) {
            let mut effects = session.accept(
                command_id,
                headers,
                wt_protocol,
                self.peer_max_field_section_size,
                now,
                h3_effects,
            );
            if session.is_accepted() {
                if self.local_goaway_sent {
                    effects.extend(session.drain(None, h3_effects));
                }
                if self.peer_goaway_received {
                    effects.extend(session.receive_goaway());
                }
            }
            effects.extend(self.handle_session_terminated(session_id));
            return effects;
        }
        debug!("wt_session resolve failed command_id={command_id} session_id={session_id}");
        vec![UserEffect::ReturnCommand { command_id }.into()]
    }

    pub(crate) fn cancel_create_session_command(&mut self, command_id: CommandId) -> Vec<Effect> {
        let Some(session_request) = self.session_requests.get(&command_id) else {
            return Vec::new();
        };

        if self
            .blocked_create_session_command_ids
            .remove(&session_request.sequence_number)
            .is_none()
        {
            return Vec::new();
        }

        debug!("wt_session create failed command_id={command_id}");
        self.session_requests.remove(&command_id);

        vec![
            UserEffect::FailCommand {
                command_id,
                error: CommandError::Cancelled,
                reason: "wt_session create failed".into(),
            }
            .into(),
        ]
    }

    pub(crate) fn cancel_create_stream_command(
        &mut self,
        session_id: SessionId,
        command_id: CommandId,
    ) -> Vec<Effect> {
        if let Some(session) = self.sessions.get_mut(&session_id) {
            return session.cancel_create_stream_command(command_id);
        }
        Vec::new()
    }

    pub(crate) fn close(
        &mut self,
        command_id: Option<CommandId>,
        error_code: H3ErrorCode,
        reason: Option<Cow<'static, str>>,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        let mut effects = Vec::new();

        if let Some(command_id) = command_id
            && error_code.value() > QUIC_VARINT_LIMIT
        {
            debug!(
                "h3_error_code validate exceeded actual={error_code:#x} command_id={command_id} expected=QUIC_VARINT_LIMIT"
            );
            effects.push(
                UserEffect::FailCommand {
                    command_id,
                    error: CommandError::Invalid,
                    reason: "h3_error_code validate exceeded".into(),
                }
                .into(),
            );
            return effects;
        }

        if matches!(
            self.state,
            ConnectionState::Closed | ConnectionState::Closing
        ) {
            if let Some(command_id) = command_id {
                effects.push(
                    UserEffect::CompleteCommand {
                        command_id,
                        result: CommandResult::None,
                    }
                    .into(),
                );
            }
            return effects;
        }

        let error_code = if error_code == ERR_H3_NO_ERROR {
            self.no_error_code
        } else {
            error_code
        };
        let error = Arc::new(ConnectionError {
            h3_error_code: Some(error_code),
            quic_error_code: None,
            reason: Some(reason.clone().unwrap_or_default()),
            termination: ConnectionTermination::LocalClose,
        });

        let failure_reason = if utilities::is_h3_no_error(error_code) {
            "wt_connection close"
        } else {
            "wt_connection abort"
        };
        self.error = Some(Arc::clone(&error));
        self.state = ConnectionState::Closing;

        let mut session_ids: Vec<SessionId> = self.sessions.keys().copied().collect();
        session_ids.sort_unstable();

        for session_id in session_ids {
            if let Some(session) = self.sessions.get_mut(&session_id)
                && !session.is_terminated()
            {
                effects.extend(session.handle_connection_closed(
                    Arc::clone(&error),
                    failure_reason,
                    h3_effects,
                ));
                self.destroy_session(session_id);
            }
        }

        effects.extend(self.fail_session_requests(failure_reason));
        effects.push(
            QuicEffect::CloseConnection {
                error_code,
                reason,
                timeout: (!self.sessions.is_empty()).then_some(self.close_timeout),
            }
            .into(),
        );

        if let Some(command_id) = command_id {
            effects.push(
                UserEffect::CompleteCommand {
                    command_id,
                    result: CommandResult::None,
                }
                .into(),
            );
        }

        effects
    }

    pub(crate) fn close_session(
        &mut self,
        session_id: SessionId,
        command_id: CommandId,
        error_code: ApplicationErrorCode,
        reason: Option<Cow<'static, str>>,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        if let Some(session) = self.sessions.get_mut(&session_id) {
            let mut effects = session.close(command_id, error_code, reason, h3_effects);
            effects.extend(self.handle_session_terminated(session_id));
            return effects;
        }
        debug!("wt_session resolve failed command_id={command_id} session_id={session_id}");
        vec![UserEffect::ReturnCommand { command_id }.into()]
    }

    pub(crate) fn create_session(
        &mut self,
        command_id: CommandId,
        headers: Headers,
        path: String,
        wt_available_protocols: Option<Vec<String>>,
        now: Instant,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        if !matches!(
            self.state,
            ConnectionState::Connected | ConnectionState::Connecting | ConnectionState::Handshaking
        ) {
            debug!(
                "wt_connection validate failed actual={:?} command_id={command_id} expected=Connected|Connecting|Handshaking",
                self.state
            );
            return vec![
                UserEffect::FailCommand {
                    command_id,
                    error: CommandError::ConnectionTerminated {
                        error: self.error.clone(),
                    },
                    reason: "wt_connection validate failed".into(),
                }
                .into(),
            ];
        }

        if self.peer_goaway_received {
            debug!("wt_connection validate failed command_id={command_id}");
            return vec![
                UserEffect::FailCommand {
                    command_id,
                    error: CommandError::ConnectionTerminated { error: None },
                    reason: "wt_connection validate failed".into(),
                }
                .into(),
            ];
        }

        let active_limit = if self.has_flow_control() {
            self.max_sessions
        } else {
            1
        };

        let current_total = (self
            .sessions
            .values()
            .filter(|session| !session.is_terminated())
            .count()
            + self.session_requests.len()) as u64;

        if current_total >= active_limit {
            debug!(
                "wt_session validate exceeded actual={current_total:?} command_id={command_id} expected=active_limit limit={active_limit:?}"
            );
            return vec![
                UserEffect::FailCommand {
                    command_id,
                    error: CommandError::SessionTerminated { error: None },
                    reason: "wt_session validate exceeded".into(),
                }
                .into(),
            ];
        }

        if self.state != ConnectionState::Connected {
            debug!(
                "wt_connection validate failed actual={:?} command_id={command_id} expected=Connected",
                self.state
            );
            return vec![
                UserEffect::FailCommand {
                    command_id,
                    error: CommandError::Invalid,
                    reason: "wt_connection validate failed".into(),
                }
                .into(),
            ];
        }

        let Some(ref authority) = self.authority else {
            debug!("wt_connection validate invalid command_id={command_id}");
            return vec![
                UserEffect::FailCommand {
                    command_id,
                    error: CommandError::Invalid,
                    reason: "wt_connection validate invalid".into(),
                }
                .into(),
            ];
        };

        if !utilities::is_valid_path(path.as_bytes())
            || !Session::is_valid_user_headers(&headers, true)
        {
            debug!("h3_headers validate invalid command_id={command_id}");
            return vec![
                UserEffect::FailCommand {
                    command_id,
                    error: CommandError::Invalid,
                    reason: "h3_headers validate invalid".into(),
                }
                .into(),
            ];
        }

        let mut request_headers: Headers = vec![
            (
                Bytes::from_static(b":method"),
                Bytes::from_static(b"CONNECT"),
            ),
            (Bytes::from_static(b":scheme"), Bytes::from_static(b"https")),
            (
                Bytes::from_static(b":authority"),
                Bytes::from(authority.clone()),
            ),
            (Bytes::from_static(b":path"), Bytes::from(path.clone())),
            (
                Bytes::from_static(b":protocol"),
                Bytes::from_static(WT_UPGRADE_TOKEN),
            ),
        ];
        request_headers.extend(headers);

        let wt_available_protocols = wt_available_protocols
            .filter(|wt_available_protocols| !wt_available_protocols.is_empty());

        if let Some(ref wt_available_protocols) = wt_available_protocols {
            let Some(encoded) = utilities::encode_wt_protocol_list(wt_available_protocols) else {
                debug!("wt_available_protocols encode invalid command_id={command_id}");
                return vec![
                    UserEffect::FailCommand {
                        command_id,
                        error: CommandError::Invalid,
                        reason: "wt_available_protocols encode invalid".into(),
                    }
                    .into(),
                ];
            };

            request_headers.push((Bytes::from_static(WT_AVAILABLE_PROTOCOLS), encoded));
        }

        let field_section_size: u64 = request_headers
            .iter()
            .map(|(key, value)| utilities::field_size(key, value))
            .sum();

        if let Some(peer_max_field_section_size) = self.peer_max_field_section_size
            && field_section_size > peer_max_field_section_size
        {
            debug!(
                "h3_headers validate exceeded actual={field_section_size:?} command_id={command_id} expected=peer_max_field_section_size limit={peer_max_field_section_size:?}"
            );
            return vec![
                UserEffect::FailCommand {
                    command_id,
                    error: CommandError::Invalid,
                    reason: "h3_headers validate exceeded".into(),
                }
                .into(),
            ];
        }

        let effects = self.prune_terminated_session(h3_effects);

        self.session_requests.insert(
            command_id,
            SessionRequest {
                created_at: now,
                headers: request_headers,
                path,
                sequence_number: self.next_command_sequence_number,
                wt_available_protocols,
            },
        );
        self.next_command_sequence_number += 1;

        h3_effects.push(H3Effect::CreateRequestStream { command_id });

        effects
    }

    pub(crate) fn create_stream(
        &mut self,
        session_id: SessionId,
        command_id: CommandId,
        is_unidirectional: bool,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        if let Some(session) = self.sessions.get_mut(&session_id) {
            let sequence_number = self.next_command_sequence_number;
            self.next_command_sequence_number += 1;

            return session.create_stream(
                command_id,
                sequence_number,
                is_unidirectional,
                h3_effects,
            );
        }
        debug!("wt_session resolve failed command_id={command_id} session_id={session_id}");
        vec![UserEffect::ReturnCommand { command_id }.into()]
    }

    pub(crate) fn drain(
        &mut self,
        command_id: CommandId,
        now: Instant,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        let mut effects = Vec::new();

        if !matches!(
            self.state,
            ConnectionState::Connected | ConnectionState::Connecting | ConnectionState::Handshaking
        ) {
            debug!(
                "wt_connection validate failed actual={:?} command_id={command_id} expected=Connected|Connecting|Handshaking",
                self.state
            );
            effects.push(
                UserEffect::FailCommand {
                    command_id,
                    error: CommandError::ConnectionTerminated {
                        error: self.error.clone(),
                    },
                    reason: "wt_connection validate failed".into(),
                }
                .into(),
            );
            return effects;
        }

        if self.state != ConnectionState::Connected {
            debug!(
                "wt_connection validate failed actual={:?} command_id={command_id} expected=Connected",
                self.state
            );
            effects.push(
                UserEffect::FailCommand {
                    command_id,
                    error: CommandError::Invalid,
                    reason: "wt_connection validate failed".into(),
                }
                .into(),
            );
            return effects;
        }

        if !self.local_goaway_sent {
            debug!("wt_connection drain command_id={command_id}");
            self.local_goaway_sent = true;

            h3_effects.push(H3Effect::SendGoaway);

            let mut buffered_session_ids: Vec<SessionId> =
                self.early_event_buffer.keys().copied().collect();
            buffered_session_ids.sort_unstable();

            for session_id in buffered_session_ids {
                effects.extend(self.replay_early_events(session_id, now, h3_effects));
            }
        }

        let mut session_ids: Vec<SessionId> = self.sessions.keys().copied().collect();
        session_ids.sort_unstable();

        for session_id in session_ids {
            if let Some(session) = self.sessions.get_mut(&session_id) {
                effects.extend(session.drain(None, h3_effects));
            }
        }

        effects.push(
            UserEffect::CompleteCommand {
                command_id,
                result: CommandResult::None,
            }
            .into(),
        );

        effects
    }

    pub(crate) fn drain_session(
        &mut self,
        session_id: SessionId,
        command_id: CommandId,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        if let Some(session) = self.sessions.get_mut(&session_id) {
            return session.drain(Some(command_id), h3_effects);
        }
        debug!("wt_session resolve failed command_id={command_id} session_id={session_id}");
        vec![UserEffect::ReturnCommand { command_id }.into()]
    }

    pub(crate) fn get_diagnostics(&self, command_id: CommandId) -> Vec<Effect> {
        if !matches!(
            self.state,
            ConnectionState::Closing
                | ConnectionState::Connected
                | ConnectionState::Connecting
                | ConnectionState::Handshaking
        ) {
            debug!(
                "wt_connection validate failed actual={:?} command_id={command_id} expected=Closing|Connected|Connecting|Handshaking",
                self.state
            );
            return vec![
                UserEffect::FailCommand {
                    command_id,
                    error: CommandError::ConnectionTerminated {
                        error: self.error.clone(),
                    },
                    reason: "wt_connection validate failed".into(),
                }
                .into(),
            ];
        }

        let diagnostics = ConnectionDiagnostics {
            connected_at: self.connected_at,
            error: self.error.clone(),
            is_client: self.is_client,
            local_goaway_sent: self.local_goaway_sent,
            peer_enable_connect_protocol: self.peer_enable_connect_protocol,
            peer_goaway_received: self.peer_goaway_received,
            peer_h3_datagram: self.peer_h3_datagram,
            peer_initial_max_data: self.peer_initial_max_data,
            peer_initial_max_streams_bidi: self.peer_initial_max_streams_bidi,
            peer_initial_max_streams_uni: self.peer_initial_max_streams_uni,
            peer_max_datagram_frame_size_received: self.peer_max_datagram_frame_size_received,
            peer_max_field_section_size: self.peer_max_field_section_size,
            peer_settings_received: self.peer_settings_received,
            peer_wt_enabled: self.peer_wt_enabled,
            state: self.state,
        };

        vec![
            UserEffect::CompleteCommand {
                command_id,
                result: CommandResult::ConnectionDiagnostics(Box::new(diagnostics)),
            }
            .into(),
        ]
    }

    pub(crate) fn get_keying_material(
        &self,
        session_id: SessionId,
        command_id: CommandId,
        label: &str,
        context: &[u8],
        length: u16,
    ) -> Vec<Effect> {
        if let Some(session) = self.sessions.get(&session_id) {
            return session.get_keying_material(command_id, label, context, length);
        }
        debug!("wt_session resolve failed command_id={command_id} session_id={session_id}");
        vec![UserEffect::ReturnCommand { command_id }.into()]
    }

    pub(crate) fn get_max_datagram_size(
        &self,
        session_id: SessionId,
        command_id: CommandId,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        if let Some(session) = self.sessions.get(&session_id) {
            return session.get_max_datagram_size(command_id, h3_effects);
        }
        debug!("wt_session resolve failed command_id={command_id} session_id={session_id}");
        vec![UserEffect::ReturnCommand { command_id }.into()]
    }

    pub(crate) fn get_peer_certificates(&self, command_id: CommandId) -> Vec<Effect> {
        if !matches!(
            self.state,
            ConnectionState::Connected | ConnectionState::Connecting | ConnectionState::Handshaking
        ) {
            debug!(
                "wt_connection validate failed actual={:?} command_id={command_id} expected=Connected|Connecting|Handshaking",
                self.state
            );
            return vec![
                UserEffect::FailCommand {
                    command_id,
                    error: CommandError::ConnectionTerminated {
                        error: self.error.clone(),
                    },
                    reason: "wt_connection validate failed".into(),
                }
                .into(),
            ];
        }

        if !matches!(
            self.state,
            ConnectionState::Connected | ConnectionState::Connecting
        ) {
            debug!(
                "wt_connection validate failed actual={:?} command_id={command_id} expected=Connected|Connecting",
                self.state
            );
            return vec![
                UserEffect::FailCommand {
                    command_id,
                    error: CommandError::Invalid,
                    reason: "wt_connection validate failed".into(),
                }
                .into(),
            ];
        }

        vec![TlsEffect::GetPeerCertificates { command_id }.into()]
    }

    pub(crate) fn get_remote_address(&self, command_id: CommandId) -> Vec<Effect> {
        if !matches!(
            self.state,
            ConnectionState::Connected | ConnectionState::Connecting | ConnectionState::Handshaking
        ) {
            debug!(
                "wt_connection validate failed actual={:?} command_id={command_id} expected=Connected|Connecting|Handshaking",
                self.state
            );
            return vec![
                UserEffect::FailCommand {
                    command_id,
                    error: CommandError::ConnectionTerminated {
                        error: self.error.clone(),
                    },
                    reason: "wt_connection validate failed".into(),
                }
                .into(),
            ];
        }

        vec![QuicEffect::GetRemoteAddress { command_id }.into()]
    }

    pub(crate) fn get_session_diagnostics(
        &self,
        session_id: SessionId,
        command_id: CommandId,
    ) -> Vec<Effect> {
        if let Some(session) = self.sessions.get(&session_id) {
            return session.get_diagnostics(command_id);
        }
        debug!("wt_session resolve failed command_id={command_id} session_id={session_id}");
        vec![UserEffect::ReturnCommand { command_id }.into()]
    }

    pub(crate) fn get_stream_diagnostics(
        &self,
        stream_id: StreamId,
        command_id: CommandId,
    ) -> Vec<Effect> {
        if let Some(&session_id) = self.stream_session_ids.get(&stream_id)
            && let Some(session) = self.sessions.get(&session_id)
        {
            return session.get_stream_diagnostics(stream_id, command_id);
        }
        debug!("wt_stream resolve failed command_id={command_id} stream_id={stream_id}");
        vec![UserEffect::ReturnCommand { command_id }.into()]
    }

    pub(crate) fn handle_closed(
        &mut self,
        error: &Arc<ConnectionError>,
        now: Instant,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        if self.state == ConnectionState::Closed {
            return Vec::new();
        }

        let failure_reason = if error.h3_error_code.is_some_and(utilities::is_h3_no_error) {
            debug!("wt_connection close error={error:?}");
            "wt_connection close"
        } else {
            debug!("wt_connection abort error={error:?}");
            "wt_connection abort"
        };
        self.error = Some(Arc::clone(error));
        self.state = ConnectionState::Closed;
        self.pending_headers.clear();

        let mut effects = Vec::new();

        let mut buffered_session_ids: Vec<SessionId> =
            self.early_event_buffer.keys().copied().collect();
        buffered_session_ids.sort_unstable();

        for session_id in buffered_session_ids {
            effects.extend(self.replay_early_events(session_id, now, h3_effects));
        }

        let mut session_ids: Vec<SessionId> = self.sessions.keys().copied().collect();
        session_ids.sort_unstable();

        for session_id in session_ids {
            if let Some(session) = self.sessions.get_mut(&session_id) {
                effects.extend(session.handle_connection_closed(
                    Arc::clone(error),
                    failure_reason,
                    h3_effects,
                ));
                self.destroy_session(session_id);
            }
        }

        effects.push(
            UserEffect::EmitConnectionEvent {
                event: ConnectionEvent::Closed {
                    error: Arc::clone(error),
                },
            }
            .into(),
        );
        effects.extend(self.fail_session_requests(failure_reason));

        effects
    }

    pub(crate) fn handle_established(
        &mut self,
        max_datagram_frame_size_received: bool,
        now: Instant,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        if self.state != ConnectionState::Handshaking {
            return Vec::new();
        }

        self.peer_max_datagram_frame_size_received = max_datagram_frame_size_received;
        self.state = ConnectionState::Connecting;

        if self.peer_settings_received {
            return self.establish(now, h3_effects);
        }

        Vec::new()
    }

    pub(crate) fn handle_request_stream_blocked(&mut self, command_id: CommandId) -> Vec<Effect> {
        if self.peer_goaway_received {
            debug!("wt_connection validate failed command_id={command_id}");
            self.session_requests.remove(&command_id);

            return vec![
                UserEffect::FailCommand {
                    command_id,
                    error: CommandError::ConnectionTerminated { error: None },
                    reason: "wt_connection validate failed".into(),
                }
                .into(),
            ];
        }

        if let Some(session_request) = self.session_requests.get(&command_id) {
            self.blocked_create_session_command_ids
                .insert(session_request.sequence_number, command_id);
        }

        Vec::new()
    }

    pub(crate) fn handle_request_stream_closed(
        &mut self,
        stream_id: StreamId,
        error_code: Option<H3ErrorCode>,
        now: Instant,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        let session_id = SessionId::new(stream_id.value());

        if let Some(session) = self.sessions.get_mut(&session_id) {
            let mut effects = session.handle_request_stream_closed(error_code, h3_effects);
            effects.extend(self.handle_session_terminated(session_id));
            return effects;
        }
        self.replay_early_events(session_id, now, h3_effects)
    }

    pub(crate) fn handle_request_stream_created(
        &mut self,
        stream_id: StreamId,
        command_id: CommandId,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        let Some(session_request) = self.session_requests.remove(&command_id) else {
            return Vec::new();
        };

        let session_id = SessionId::new(stream_id.value());

        h3_effects.push(H3Effect::SendHeaders {
            end_stream: false,
            headers: session_request.headers.clone(),
            stream_id,
        });

        let mut session = Session::new(
            session_id,
            session_request.path.clone(),
            session_request.headers.clone(),
            session_request.wt_available_protocols.clone(),
            self.is_client,
            SessionParameters {
                flow_control_negotiated: self.has_flow_control(),
                initial_max_data: self.initial_max_data,
                initial_max_streams_bidi: self.initial_max_streams_bidi,
                initial_max_streams_uni: self.initial_max_streams_uni,
                max_pending_datagrams: self.max_pending_datagrams,
                max_pending_streams: self.max_pending_streams,
                peer_max_data: self.peer_initial_max_data,
                peer_max_streams_bidi: self.peer_initial_max_streams_bidi,
                peer_max_streams_uni: self.peer_initial_max_streams_uni,
                pending_datagram_ttl: self.pending_datagram_ttl,
                receive_window: self.session_receive_window,
            },
            session_request.created_at,
        );
        session.handle_request_stream_created(h3_effects);
        self.sessions.insert(session_id, session);

        vec![
            UserEffect::EmitSessionEvent {
                event: SessionEvent::Pending {
                    headers: session_request.headers,
                    path: session_request.path,
                    wt_available_protocols: session_request.wt_available_protocols,
                },
                session_id,
            }
            .into(),
            UserEffect::CompleteCommand {
                command_id,
                result: CommandResult::SessionId(session_id),
            }
            .into(),
        ]
    }

    pub(crate) fn handle_request_stream_rejected(
        &mut self,
        stream_id: StreamId,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        let session_id = SessionId::new(stream_id.value());

        if let Some(session) = self.sessions.get_mut(&session_id) {
            let mut effects = session.handle_request_stream_rejected(h3_effects);
            effects.extend(self.handle_session_terminated(session_id));
            return effects;
        }
        Vec::new()
    }

    pub(crate) fn handle_stream_blocked(
        &mut self,
        session_id: SessionId,
        command_id: CommandId,
        is_unidirectional: bool,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        if let Some(session) = self.sessions.get_mut(&session_id) {
            return session.handle_stream_blocked(command_id, is_unidirectional, h3_effects);
        }
        debug!("wt_session resolve failed command_id={command_id} session_id={session_id}");
        vec![UserEffect::ReturnCommand { command_id }.into()]
    }

    pub(crate) fn handle_stream_created(
        &mut self,
        session_id: SessionId,
        stream_id: StreamId,
        command_id: CommandId,
        is_unidirectional: bool,
        now: Instant,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        if let Some(session) = self.sessions.get_mut(&session_id) {
            let effects = session.handle_stream_created(
                stream_id,
                command_id,
                is_unidirectional,
                now,
                h3_effects,
            );
            if session.has_stream(stream_id) {
                self.stream_session_ids.insert(stream_id, session_id);
            }
            return effects;
        }
        debug!(
            "wt_session resolve failed command_id={command_id} session_id={session_id} stream_id={stream_id}"
        );
        let mut effects = vec![
            QuicEffect::ResetStream {
                error_code: ERR_WT_SESSION_GONE,
                stream_id,
            }
            .into(),
        ];
        if !is_unidirectional {
            effects.push(
                QuicEffect::StopStream {
                    error_code: ERR_WT_SESSION_GONE,
                    stream_id,
                }
                .into(),
            );
        }
        effects.push(UserEffect::ReturnCommand { command_id }.into());

        effects
    }

    pub(crate) fn handle_stream_data_acknowledged(
        &mut self,
        stream_id: StreamId,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        if let Some(&session_id) = self.stream_session_ids.get(&stream_id)
            && let Some(session) = self.sessions.get_mut(&session_id)
        {
            let effects = session.handle_stream_data_acknowledged(stream_id, h3_effects);
            if !session.has_stream(stream_id) {
                self.stream_session_ids.remove(&stream_id);
            }
            return effects;
        }
        Vec::new()
    }

    pub(crate) fn handle_stream_data_blocked(
        &mut self,
        stream_id: StreamId,
        unsent_length: usize,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        if let Some(&session_id) = self.stream_session_ids.get(&stream_id)
            && let Some(session) = self.sessions.get_mut(&session_id)
        {
            let effects = session.handle_stream_data_blocked(stream_id, unsent_length, h3_effects);
            if !session.has_stream(stream_id) {
                self.stream_session_ids.remove(&stream_id);
            }
            return effects;
        }
        Vec::new()
    }

    pub(crate) fn handle_stream_data_sent(
        &mut self,
        stream_id: StreamId,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        if let Some(&session_id) = self.stream_session_ids.get(&stream_id)
            && let Some(session) = self.sessions.get_mut(&session_id)
        {
            let effects = session.handle_stream_data_sent(stream_id, h3_effects);
            if !session.has_stream(stream_id) {
                self.stream_session_ids.remove(&stream_id);
            }
            return effects;
        }
        Vec::new()
    }

    pub(crate) fn handle_stream_data_unblocked(
        &mut self,
        stream_id: StreamId,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        if let Some(&session_id) = self.stream_session_ids.get(&stream_id)
            && let Some(session) = self.sessions.get_mut(&session_id)
        {
            let effects = session.handle_stream_data_unblocked(stream_id, h3_effects);
            if !session.has_stream(stream_id) {
                self.stream_session_ids.remove(&stream_id);
            }
            return effects;
        }
        Vec::new()
    }

    pub(crate) fn has_stream(&self, stream_id: StreamId) -> bool {
        self.stream_session_ids.contains_key(&stream_id)
    }

    pub(crate) fn is_client(&self) -> bool {
        self.is_client
    }

    pub(crate) fn is_connected(&self) -> bool {
        self.state == ConnectionState::Connected
    }

    pub(crate) fn is_pre_connected(&self) -> bool {
        matches!(
            self.state,
            ConnectionState::Connecting | ConnectionState::Handshaking
        )
    }

    pub(crate) fn prune_early_events(&mut self, now: Instant) -> Vec<Effect> {
        let mut effects = Vec::new();

        let Some(early_event_configuration) = self.early_event_configuration else {
            return effects;
        };

        if self.earliest_early_event_at.is_none_or(|timestamp| {
            now.saturating_duration_since(timestamp) < early_event_configuration.early_event_ttl
        }) {
            return effects;
        }

        let mut session_ids: Vec<SessionId> = self.early_event_buffer.keys().copied().collect();
        session_ids.sort_unstable();

        for session_id in session_ids {
            if let Some(events) = self.early_event_buffer.remove(&session_id) {
                let mut valid_events = Vec::new();

                for (timestamp, event) in events {
                    if now.saturating_duration_since(timestamp)
                        < early_event_configuration.early_event_ttl
                    {
                        valid_events.push((timestamp, event));
                    } else {
                        debug!(
                            "runtime_early_event validate exceeded actual={:?} expected=early_event_ttl limit={:?} session_id={session_id}",
                            now.saturating_duration_since(timestamp),
                            early_event_configuration.early_event_ttl
                        );
                        self.early_event_count -= 1;

                        if let EarlyEvent::Stream { stream_id } = event {
                            self.handle_early_stream_closed(session_id, stream_id);

                            if utilities::is_unidirectional_stream(stream_id) {
                                effects.push(
                                    QuicEffect::StopStream {
                                        error_code: ERR_WT_BUFFERED_STREAM_REJECTED,
                                        stream_id,
                                    }
                                    .into(),
                                );
                            } else {
                                effects.push(
                                    QuicEffect::ResetStream {
                                        error_code: ERR_WT_BUFFERED_STREAM_REJECTED,
                                        stream_id,
                                    }
                                    .into(),
                                );
                                effects.push(
                                    QuicEffect::StopStream {
                                        error_code: ERR_WT_BUFFERED_STREAM_REJECTED,
                                        stream_id,
                                    }
                                    .into(),
                                );
                            }
                        }
                    }
                }

                if !valid_events.is_empty() {
                    self.early_event_buffer.insert(session_id, valid_events);
                }
            }
        }

        self.earliest_early_event_at = self
            .early_event_buffer
            .values()
            .filter_map(|session_buffer| session_buffer.first())
            .map(|(timestamp, _)| *timestamp)
            .min();

        effects
    }

    pub(crate) fn read_datagram(
        &mut self,
        session_id: SessionId,
        command_id: CommandId,
        now: Instant,
    ) -> Vec<Effect> {
        if let Some(session) = self.sessions.get_mut(&session_id) {
            return session.read_datagram(command_id, now);
        }
        debug!("wt_session resolve failed command_id={command_id} session_id={session_id}");
        vec![UserEffect::ReturnCommand { command_id }.into()]
    }

    pub(crate) fn read_stream(
        &mut self,
        stream_id: StreamId,
        command_id: CommandId,
        max_size: u64,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        if let Some(&session_id) = self.stream_session_ids.get(&stream_id)
            && let Some(session) = self.sessions.get_mut(&session_id)
        {
            let effects = session.read_stream(stream_id, command_id, max_size, h3_effects);
            if !session.has_stream(stream_id) {
                self.stream_session_ids.remove(&stream_id);
            }
            return effects;
        }
        debug!("wt_stream resolve failed command_id={command_id} stream_id={stream_id}");
        vec![UserEffect::ReturnCommand { command_id }.into()]
    }

    pub(crate) fn receive_capsule(
        &mut self,
        stream_id: StreamId,
        capsule: H3Capsule,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        let session_id = SessionId::new(stream_id.value());

        if let Some(session) = self.sessions.get_mut(&session_id) {
            let mut effects = session.receive_capsule(capsule, h3_effects);
            effects.extend(self.handle_session_terminated(session_id));
            return effects;
        }

        Vec::new()
    }

    pub(crate) fn receive_datagram(
        &mut self,
        session_id: SessionId,
        data: Bytes,
        now: Instant,
        received_at: Instant,
    ) -> Vec<Effect> {
        if let Some(session) = self.sessions.get_mut(&session_id) {
            return session.receive_datagram(data, now, received_at);
        }

        let Some(early_event_configuration) = self
            .early_event_configuration
            .filter(|_| !self.local_goaway_sent && !self.closed_session_ids.contains(&session_id))
        else {
            debug!("wt_session resolve failed session_id={session_id}");
            return Vec::new();
        };

        let effects = self.prune_early_events(now);

        self.buffer_early_event(
            session_id,
            EarlyEvent::Datagram { data },
            early_event_configuration,
            now,
        );

        effects
    }

    pub(crate) fn receive_goaway(&mut self) -> Vec<Effect> {
        let mut effects = Vec::new();

        debug!("wt_connection drain");
        self.peer_goaway_received = true;

        while let Some((_, command_id)) = self.blocked_create_session_command_ids.pop_first() {
            self.session_requests.remove(&command_id);
            effects.push(
                UserEffect::FailCommand {
                    command_id,
                    error: CommandError::ConnectionTerminated { error: None },
                    reason: "wt_connection drain".into(),
                }
                .into(),
            );
        }

        let mut session_ids: Vec<SessionId> = self.sessions.keys().copied().collect();
        session_ids.sort_unstable();

        for session_id in session_ids {
            if let Some(session) = self.sessions.get_mut(&session_id) {
                effects.extend(session.receive_goaway());
            }
        }

        effects
    }

    pub(crate) fn receive_headers(
        &mut self,
        stream_id: StreamId,
        headers: Headers,
        now: Instant,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        let session_id = SessionId::new(stream_id.value());
        let mut effects = Vec::new();

        if self.is_client {
            if let Some(session) = self.sessions.get_mut(&session_id) {
                let status_code = headers
                    .iter()
                    .find(|(key, _)| key == b":status".as_slice())
                    .map(|(_, value)| value)
                    .and_then(|status| str::from_utf8(status).ok())
                    .and_then(|status| status.parse::<u16>().ok());

                if let Some(status_code) = status_code
                    && (200..300).contains(&status_code)
                {
                    let wt_protocol = utilities::combine_header(&headers, WT_PROTOCOL)
                        .and_then(|value| utilities::parse_wt_protocol_string(&value));

                    effects.extend(session.receive_acceptance(
                        headers,
                        wt_protocol,
                        status_code,
                        now,
                        h3_effects,
                    ));
                } else {
                    effects.extend(session.receive_rejection(headers, status_code, h3_effects));
                }

                if session.is_accepted() {
                    if self.local_goaway_sent {
                        effects.extend(session.drain(None, h3_effects));
                    }
                    if self.peer_goaway_received {
                        effects.extend(session.receive_goaway());
                    }
                }
                effects.extend(self.handle_session_terminated(session_id));
            }
        } else {
            if self.is_pre_connected() {
                self.pending_headers.push_back((stream_id, headers));
                return effects;
            }

            if let Some(peer_max_field_section_size) = self.peer_max_field_section_size
                && utilities::field_size(b":status", HTTP_STATUS_CODE_OK.to_string().as_bytes())
                    > peer_max_field_section_size
            {
                debug!(
                    "h3_headers validate exceeded expected=peer_max_field_section_size limit={peer_max_field_section_size:?} stream_id={stream_id}"
                );
                h3_effects.push(H3Effect::ResetRequestStream {
                    error_code: ERR_H3_REQUEST_REJECTED,
                    stream_id,
                });
                h3_effects.push(H3Effect::StopRequestStream {
                    error_code: ERR_H3_REQUEST_REJECTED,
                    stream_id,
                });
                effects.extend(self.replay_early_events(session_id, now, h3_effects));
                return effects;
            }

            if self.state != ConnectionState::Connected {
                debug!(
                    "wt_connection validate failed actual={:?} expected=Connected stream_id={stream_id}",
                    self.state
                );
                h3_effects.push(H3Effect::ResetRequestStream {
                    error_code: ERR_H3_REQUEST_REJECTED,
                    stream_id,
                });
                h3_effects.push(H3Effect::StopRequestStream {
                    error_code: ERR_H3_REQUEST_REJECTED,
                    stream_id,
                });
                effects.extend(self.replay_early_events(session_id, now, h3_effects));
                return effects;
            }

            let is_connect_method = headers
                .iter()
                .find(|(key, _)| key == b":method".as_slice())
                .map(|(_, value)| value)
                .is_some_and(|method| method == b"CONNECT".as_slice());
            let is_webtransport_upgrade = headers
                .iter()
                .find(|(key, _)| key == b":protocol".as_slice())
                .map(|(_, value)| value)
                .is_some_and(|protocol| protocol.eq_ignore_ascii_case(WT_UPGRADE_TOKEN));

            if !is_connect_method || !is_webtransport_upgrade {
                debug!("h3_pseudo_header validate failed stream_id={stream_id}");
                h3_effects.push(H3Effect::SendHeaders {
                    end_stream: true,
                    headers: vec![(
                        Bytes::from_static(b":status"),
                        Bytes::from(HTTP_STATUS_CODE_NOT_IMPLEMENTED.to_string()),
                    )],
                    stream_id,
                });
                h3_effects.push(H3Effect::StopRequestStream {
                    error_code: self.no_error_code,
                    stream_id,
                });
                effects.extend(self.replay_early_events(session_id, now, h3_effects));
                return effects;
            }

            if !self.is_webtransport_capable() {
                debug!("wt_connection validate invalid stream_id={stream_id}");
                h3_effects.push(H3Effect::ResetRequestStream {
                    error_code: ERR_H3_MESSAGE_ERROR,
                    stream_id,
                });
                h3_effects.push(H3Effect::StopRequestStream {
                    error_code: ERR_H3_MESSAGE_ERROR,
                    stream_id,
                });
                effects.extend(self.replay_early_events(session_id, now, h3_effects));
                return effects;
            }

            let is_https_scheme = headers
                .iter()
                .find(|(key, _)| key == b":scheme".as_slice())
                .map(|(_, value)| value)
                .is_some_and(|scheme| scheme.eq_ignore_ascii_case(b"https"));

            if !is_https_scheme {
                debug!("http_scheme validate invalid stream_id={stream_id}");
                h3_effects.push(H3Effect::SendHeaders {
                    end_stream: true,
                    headers: vec![(
                        Bytes::from_static(b":status"),
                        Bytes::from(HTTP_STATUS_CODE_MISDIRECTED_REQUEST.to_string()),
                    )],
                    stream_id,
                });
                h3_effects.push(H3Effect::StopRequestStream {
                    error_code: self.no_error_code,
                    stream_id,
                });
                effects.extend(self.replay_early_events(session_id, now, h3_effects));
                return effects;
            }

            let current_total = self
                .sessions
                .values()
                .filter(|session| !session.is_terminated())
                .count() as u64;

            if !self.has_flow_control() && current_total >= 1 {
                debug!(
                    "wt_session validate exceeded actual={current_total:?} stream_id={stream_id}"
                );
                h3_effects.push(H3Effect::ResetRequestStream {
                    error_code: ERR_H3_REQUEST_REJECTED,
                    stream_id,
                });
                h3_effects.push(H3Effect::StopRequestStream {
                    error_code: ERR_H3_REQUEST_REJECTED,
                    stream_id,
                });
                effects.extend(self.replay_early_events(session_id, now, h3_effects));
                return effects;
            }

            if current_total >= self.max_sessions {
                debug!(
                    "wt_session validate exceeded actual={current_total:?} expected=max_sessions limit={:?} stream_id={stream_id}",
                    self.max_sessions
                );
                h3_effects.push(H3Effect::SendHeaders {
                    end_stream: true,
                    headers: vec![(
                        Bytes::from_static(b":status"),
                        Bytes::from(HTTP_STATUS_CODE_TOO_MANY_REQUESTS.to_string()),
                    )],
                    stream_id,
                });
                h3_effects.push(H3Effect::StopRequestStream {
                    error_code: self.no_error_code,
                    stream_id,
                });
                effects.extend(self.replay_early_events(session_id, now, h3_effects));
                return effects;
            }

            effects.extend(self.prune_terminated_session(h3_effects));

            let path = headers
                .iter()
                .find(|(key, _)| key == b":path".as_slice())
                .map(|(_, value)| value)
                .and_then(|path| str::from_utf8(path).ok())
                .unwrap_or("/")
                .to_owned();

            let wt_available_protocols =
                utilities::combine_header(&headers, WT_AVAILABLE_PROTOCOLS)
                    .and_then(|value| utilities::parse_wt_protocol_list(&value));

            let session = Session::new(
                session_id,
                path.clone(),
                headers.clone(),
                wt_available_protocols.clone(),
                self.is_client,
                SessionParameters {
                    flow_control_negotiated: self.has_flow_control(),
                    initial_max_data: self.initial_max_data,
                    initial_max_streams_bidi: self.initial_max_streams_bidi,
                    initial_max_streams_uni: self.initial_max_streams_uni,
                    max_pending_datagrams: self.max_pending_datagrams,
                    max_pending_streams: self.max_pending_streams,
                    peer_max_data: self.peer_initial_max_data,
                    peer_max_streams_bidi: self.peer_initial_max_streams_bidi,
                    peer_max_streams_uni: self.peer_initial_max_streams_uni,
                    pending_datagram_ttl: self.pending_datagram_ttl,
                    receive_window: self.session_receive_window,
                },
                now,
            );
            self.sessions.insert(session_id, session);

            effects.push(
                UserEffect::EmitSessionEvent {
                    event: SessionEvent::RequestReceived {
                        headers,
                        path,
                        wt_available_protocols,
                    },
                    session_id,
                }
                .into(),
            );

            effects.extend(self.replay_early_events(session_id, now, h3_effects));
        }

        effects
    }

    pub(crate) fn receive_max_streams(
        &mut self,
        is_unidirectional: bool,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        if !matches!(
            self.state,
            ConnectionState::Connected | ConnectionState::Connecting
        ) {
            return Vec::new();
        }

        let start = h3_effects.len();

        if !is_unidirectional {
            while let Some((_, command_id)) = self.blocked_create_session_command_ids.pop_first() {
                h3_effects.push(H3Effect::CreateRequestStream { command_id });
            }
        }

        let mut session_ids: Vec<SessionId> = self.sessions.keys().copied().collect();
        session_ids.sort_unstable();

        for session_id in session_ids {
            if let Some(session) = self.sessions.get_mut(&session_id) {
                session.flush_blocked_create_stream_commands(is_unidirectional, h3_effects);
            }
        }

        if let Some(new_h3_effects) = h3_effects.get_mut(start..) {
            new_h3_effects.sort_by_key(|effect| match effect {
                H3Effect::CreateRequestStream { command_id } => self
                    .session_requests
                    .get(command_id)
                    .map(|session_request| session_request.sequence_number),
                H3Effect::CreateWebTransportStream {
                    command_id,
                    session_id,
                    ..
                } => self
                    .sessions
                    .get(session_id)
                    .and_then(|session| session.create_stream_command_sequence_number(*command_id)),
                _ => None,
            });
        }

        let event = if is_unidirectional {
            ConnectionEvent::MaxStreamsUniUpdated
        } else {
            ConnectionEvent::MaxStreamsBidiUpdated
        };

        vec![UserEffect::EmitConnectionEvent { event }.into()]
    }

    pub(crate) fn receive_reset_stream(
        &mut self,
        stream_id: StreamId,
        error_code: H3ErrorCode,
        now: Instant,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        if let Some(&session_id) = self.stream_session_ids.get(&stream_id)
            && let Some(session) = self.sessions.get_mut(&session_id)
        {
            let mut effects = session.receive_reset_stream(stream_id, error_code, h3_effects);
            if !session.has_stream(stream_id) {
                self.stream_session_ids.remove(&stream_id);
            }
            effects.extend(self.handle_session_terminated(session_id));
            return effects;
        }

        let session_id = SessionId::new(stream_id.value());

        if let Some(session) = self.sessions.get_mut(&session_id) {
            let mut effects = session.receive_reset_stream(stream_id, error_code, h3_effects);
            effects.extend(self.handle_session_terminated(session_id));
            return effects;
        }
        if let Some(index) = self
            .pending_headers
            .iter()
            .position(|(pending_stream_id, _)| *pending_stream_id == stream_id)
        {
            self.pending_headers.remove(index);

            h3_effects.push(H3Effect::ResetRequestStream {
                error_code: ERR_H3_REQUEST_REJECTED,
                stream_id,
            });

            return self.replay_early_events(session_id, now, h3_effects);
        }
        Vec::new()
    }

    pub(crate) fn receive_settings(
        &mut self,
        settings: &H3Settings,
        now: Instant,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        self.peer_settings_received = true;

        if let Some(peer_enable_connect_protocol) = settings.enable_connect_protocol {
            self.peer_enable_connect_protocol = peer_enable_connect_protocol;
        }
        if let Some(peer_h3_datagram) = settings.h3_datagram {
            self.peer_h3_datagram = peer_h3_datagram;
        }
        if let Some(peer_initial_max_data) = settings.wt_initial_max_data {
            self.peer_initial_max_data = peer_initial_max_data;
        }
        if let Some(peer_initial_max_streams_bidi) = settings.wt_initial_max_streams_bidi {
            self.peer_initial_max_streams_bidi = peer_initial_max_streams_bidi;
        }
        if let Some(peer_initial_max_streams_uni) = settings.wt_initial_max_streams_uni {
            self.peer_initial_max_streams_uni = peer_initial_max_streams_uni;
        }
        self.peer_max_field_section_size = settings.max_field_section_size;
        if let Some(peer_wt_enabled) = settings.wt_enabled {
            self.peer_wt_enabled = peer_wt_enabled;
        }

        if self.state == ConnectionState::Connecting {
            return self.establish(now, h3_effects);
        }

        Vec::new()
    }

    pub(crate) fn receive_stop_sending(
        &mut self,
        stream_id: StreamId,
        error_code: H3ErrorCode,
        now: Instant,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        if let Some(&session_id) = self.stream_session_ids.get(&stream_id)
            && let Some(session) = self.sessions.get_mut(&session_id)
        {
            let mut effects = session.receive_stop_sending(stream_id, error_code, h3_effects);
            if !session.has_stream(stream_id) {
                self.stream_session_ids.remove(&stream_id);
            }
            effects.extend(self.handle_session_terminated(session_id));
            return effects;
        }

        let session_id = SessionId::new(stream_id.value());

        if let Some(session) = self.sessions.get_mut(&session_id) {
            let mut effects = session.receive_stop_sending(stream_id, error_code, h3_effects);
            effects.extend(self.handle_session_terminated(session_id));
            return effects;
        }
        if let Some(index) = self
            .pending_headers
            .iter()
            .position(|(pending_stream_id, _)| *pending_stream_id == stream_id)
        {
            self.pending_headers.remove(index);

            h3_effects.push(H3Effect::ResetRequestStream {
                error_code,
                stream_id,
            });
            h3_effects.push(H3Effect::StopRequestStream {
                error_code: ERR_H3_REQUEST_REJECTED,
                stream_id,
            });

            return self.replay_early_events(session_id, now, h3_effects);
        }
        Vec::new()
    }

    pub(crate) fn receive_stream(
        &mut self,
        session_id: SessionId,
        stream_id: StreamId,
        now: Instant,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        if let Some(session) = self.sessions.get_mut(&session_id) {
            let mut effects = session.receive_stream(stream_id, now, h3_effects);
            if session.has_stream(stream_id) {
                self.stream_session_ids.insert(stream_id, session_id);
            }
            effects.extend(self.handle_session_terminated(session_id));
            return effects;
        }

        let (mut effects, error_code) = if let Some(early_event_configuration) = self
            .early_event_configuration
            .filter(|_| !self.local_goaway_sent && !self.closed_session_ids.contains(&session_id))
        {
            let effects = self.prune_early_events(now);

            if self.buffer_early_event(
                session_id,
                EarlyEvent::Stream { stream_id },
                early_event_configuration,
                now,
            ) {
                return effects;
            }

            self.handle_early_stream_closed(session_id, stream_id);

            (effects, ERR_WT_BUFFERED_STREAM_REJECTED)
        } else {
            debug!("wt_session resolve failed session_id={session_id} stream_id={stream_id}");
            let error_code = if self.accepted_session_ids.contains(&session_id) {
                ERR_WT_SESSION_GONE
            } else {
                ERR_WT_BUFFERED_STREAM_REJECTED
            };
            (Vec::new(), error_code)
        };

        if utilities::is_unidirectional_stream(stream_id) {
            effects.push(
                QuicEffect::StopStream {
                    error_code,
                    stream_id,
                }
                .into(),
            );
        } else {
            effects.push(
                QuicEffect::ResetStream {
                    error_code,
                    stream_id,
                }
                .into(),
            );
            effects.push(
                QuicEffect::StopStream {
                    error_code,
                    stream_id,
                }
                .into(),
            );
        }

        effects
    }

    pub(crate) fn receive_stream_data(
        &mut self,
        stream_id: StreamId,
        data: Bytes,
        stream_ended: bool,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        if let Some(&session_id) = self.stream_session_ids.get(&stream_id)
            && let Some(session) = self.sessions.get_mut(&session_id)
        {
            let mut effects =
                session.receive_stream_data(stream_id, data, stream_ended, h3_effects);
            if !session.has_stream(stream_id) {
                self.stream_session_ids.remove(&stream_id);
            }
            effects.extend(self.handle_session_terminated(session_id));
            return effects;
        }
        Vec::new()
    }

    pub(crate) fn reject_session(
        &mut self,
        session_id: SessionId,
        command_id: CommandId,
        headers: Headers,
        status_code: u16,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        if let Some(session) = self.sessions.get_mut(&session_id) {
            let mut effects = session.reject(
                command_id,
                headers,
                status_code,
                self.no_error_code,
                self.peer_max_field_section_size,
                h3_effects,
            );
            effects.extend(self.handle_session_terminated(session_id));
            return effects;
        }
        debug!("wt_session resolve failed command_id={command_id} session_id={session_id}");
        vec![UserEffect::ReturnCommand { command_id }.into()]
    }

    pub(crate) fn reset_stream(
        &mut self,
        stream_id: StreamId,
        command_id: CommandId,
        error_code: ApplicationErrorCode,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        if let Some(&session_id) = self.stream_session_ids.get(&stream_id)
            && let Some(session) = self.sessions.get_mut(&session_id)
        {
            let effects = session.reset_stream(stream_id, command_id, error_code, h3_effects);
            if !session.has_stream(stream_id) {
                self.stream_session_ids.remove(&stream_id);
            }
            return effects;
        }
        debug!("wt_stream resolve failed command_id={command_id} stream_id={stream_id}");
        vec![UserEffect::ReturnCommand { command_id }.into()]
    }

    pub(crate) fn send_datagram(
        &self,
        session_id: SessionId,
        command_id: CommandId,
        data: Bytes,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        if let Some(session) = self.sessions.get(&session_id) {
            return session.send_datagram(command_id, data, h3_effects);
        }
        debug!("wt_session resolve failed command_id={command_id} session_id={session_id}");
        vec![UserEffect::ReturnCommand { command_id }.into()]
    }

    pub(crate) fn stop_stream(
        &mut self,
        stream_id: StreamId,
        command_id: CommandId,
        error_code: ApplicationErrorCode,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        if let Some(&session_id) = self.stream_session_ids.get(&stream_id)
            && let Some(session) = self.sessions.get_mut(&session_id)
        {
            let effects = session.stop_stream(stream_id, command_id, error_code, h3_effects);
            if !session.has_stream(stream_id) {
                self.stream_session_ids.remove(&stream_id);
            }
            return effects;
        }
        debug!("wt_stream resolve failed command_id={command_id} stream_id={stream_id}");
        vec![UserEffect::ReturnCommand { command_id }.into()]
    }

    pub(crate) fn write_stream(
        &mut self,
        stream_id: StreamId,
        command_id: CommandId,
        data: Bytes,
        end_stream: bool,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        if let Some(&session_id) = self.stream_session_ids.get(&stream_id)
            && let Some(session) = self.sessions.get_mut(&session_id)
        {
            let effects = session.write_stream(stream_id, command_id, data, end_stream, h3_effects);
            if !session.has_stream(stream_id) {
                self.stream_session_ids.remove(&stream_id);
            }
            return effects;
        }
        debug!("wt_stream resolve failed command_id={command_id} stream_id={stream_id}");
        vec![UserEffect::ReturnCommand { command_id }.into()]
    }

    fn buffer_early_event(
        &mut self,
        session_id: SessionId,
        event: EarlyEvent,
        early_event_configuration: EarlyEventConfiguration,
        now: Instant,
    ) -> bool {
        if (self.early_event_count as u64) >= early_event_configuration.max_connection_early_events
        {
            debug!(
                "runtime_early_event validate exceeded actual={:?} expected=max_connection_early_events limit={:?} session_id={session_id}",
                self.early_event_count, early_event_configuration.max_connection_early_events
            );
            return false;
        }

        let session_buffer = self.early_event_buffer.entry(session_id).or_default();

        if (session_buffer.len() as u64) >= early_event_configuration.max_session_early_events {
            debug!(
                "runtime_early_event validate exceeded actual={:?} expected=max_session_early_events limit={:?} session_id={session_id}",
                session_buffer.len(),
                early_event_configuration.max_session_early_events
            );
            return false;
        }

        session_buffer.push((now, event));
        self.early_event_count += 1;
        self.earliest_early_event_at.get_or_insert(now);

        true
    }

    fn destroy_session(&mut self, session_id: SessionId) {
        debug!("wt_session destroy session_id={session_id}");
        let is_accepted = self
            .sessions
            .remove(&session_id)
            .is_some_and(|session| session.is_accepted());
        self.stream_session_ids
            .retain(|_, stream_session_id| *stream_session_id != session_id);
        self.handle_session_closed(session_id, is_accepted);
    }

    fn establish(&mut self, now: Instant, h3_effects: &mut Vec<H3Effect>) -> Vec<Effect> {
        if self.is_client && !self.is_webtransport_capable() {
            debug!("wt_connection validate invalid");
            return self.close(
                None,
                ERR_WT_REQUIREMENTS_NOT_MET,
                Some("wt_connection validate invalid".into()),
                h3_effects,
            );
        }

        debug!("wt_connection establish");
        self.connected_at = Some(now);
        self.state = ConnectionState::Connected;

        let mut effects = vec![
            UserEffect::EmitConnectionEvent {
                event: ConnectionEvent::Established,
            }
            .into(),
        ];

        while let Some((stream_id, headers)) = self.pending_headers.pop_front() {
            effects.extend(self.receive_headers(stream_id, headers, now, h3_effects));
        }

        effects
    }

    fn fail_session_requests(&mut self, reason: &'static str) -> Vec<Effect> {
        let mut effects = Vec::new();

        let mut command_ids: Vec<(u64, CommandId)> = self
            .session_requests
            .drain()
            .map(|(command_id, session_request)| (session_request.sequence_number, command_id))
            .collect();
        command_ids.sort_unstable();

        self.blocked_create_session_command_ids.clear();

        for (_, command_id) in command_ids {
            effects.push(
                UserEffect::FailCommand {
                    command_id,
                    error: CommandError::ConnectionTerminated {
                        error: self.error.clone(),
                    },
                    reason: reason.into(),
                }
                .into(),
            );
        }

        effects
    }

    fn handle_early_stream_closed(&mut self, session_id: SessionId, stream_id: StreamId) {
        let early_streams_closed = if utilities::is_unidirectional_stream(stream_id) {
            &mut self.early_streams_uni_closed
        } else {
            &mut self.early_streams_bidi_closed
        };

        if !early_streams_closed.contains_key(&session_id)
            && (early_streams_closed.len() as u64) >= self.max_streams_bidi
        {
            return;
        }

        *early_streams_closed.entry(session_id).or_default() += 1;
    }

    fn handle_session_closed(&mut self, session_id: SessionId, is_accepted: bool) {
        self.closed_session_ids.insert(session_id);
        if is_accepted {
            self.accepted_session_ids.insert(session_id);
        }

        let closed_session_count = self.closed_session_ids.len() as u64;

        if closed_session_count > self.max_streams_bidi
            && let Some(evicted_session_id) = self.closed_session_ids.pop_first()
        {
            self.accepted_session_ids.remove(&evicted_session_id);
        }
    }

    fn handle_session_terminated(&mut self, session_id: SessionId) -> Vec<Effect> {
        let Some(session) = self.sessions.get(&session_id) else {
            return Vec::new();
        };

        if !session.is_terminated() {
            return Vec::new();
        }

        if session.is_closed() {
            self.destroy_session(session_id);
        }

        if self.state == ConnectionState::Closing
            && self.sessions.is_empty()
            && let Some(error) = &self.error
            && let Some(error_code) = error.h3_error_code
        {
            return vec![
                QuicEffect::CloseConnection {
                    error_code,
                    reason: error.reason.clone(),
                    timeout: None,
                }
                .into(),
            ];
        }

        Vec::new()
    }

    fn has_flow_control(&self) -> bool {
        let local_intent = self.initial_max_data > 0
            || self.initial_max_streams_bidi > 0
            || self.initial_max_streams_uni > 0;
        let peer_intent = self.peer_initial_max_data > 0
            || self.peer_initial_max_streams_bidi > 0
            || self.peer_initial_max_streams_uni > 0;

        local_intent && peer_intent
    }

    fn is_webtransport_capable(&self) -> bool {
        self.peer_h3_datagram == 1
            && self.peer_max_datagram_frame_size_received
            && (!self.is_client
                || (self.peer_enable_connect_protocol == 1 && self.peer_wt_enabled == 1))
    }

    fn prune_terminated_session(&mut self, h3_effects: &mut Vec<H3Effect>) -> Vec<Effect> {
        let mut effects = Vec::new();

        let current_total = (self.sessions.len() + self.session_requests.len()) as u64;

        if current_total >= self.max_sessions
            && let Some(session_id) = self
                .sessions
                .iter()
                .filter(|(_, session)| session.is_terminated())
                .map(|(&session_id, _)| session_id)
                .min()
            && let Some(session) = self.sessions.get_mut(&session_id)
        {
            effects.extend(session.stop_connect_stream(h3_effects));
            self.destroy_session(session_id);
        }

        effects
    }

    fn replay_early_events(
        &mut self,
        session_id: SessionId,
        now: Instant,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        let mut effects = self.prune_early_events(now);

        let streams_bidi = self
            .early_streams_bidi_closed
            .remove(&session_id)
            .unwrap_or_default();
        let streams_uni = self
            .early_streams_uni_closed
            .remove(&session_id)
            .unwrap_or_default();

        if let Some(session) = self.sessions.get_mut(&session_id) {
            effects.extend(session.receive_closed_streams(streams_bidi, streams_uni, h3_effects));
            effects.extend(self.handle_session_terminated(session_id));
        } else {
            self.handle_session_closed(session_id, false);
        }

        let Some(events) = self.early_event_buffer.remove(&session_id) else {
            return effects;
        };
        self.early_event_count -= events.len();
        self.earliest_early_event_at = self
            .early_event_buffer
            .values()
            .filter_map(|session_buffer| session_buffer.first())
            .map(|(timestamp, _)| *timestamp)
            .min();

        for (timestamp, event) in events {
            match event {
                EarlyEvent::Datagram { data } => {
                    if self.sessions.contains_key(&session_id) {
                        effects.extend(self.receive_datagram(session_id, data, now, timestamp));
                    } else {
                        debug!("wt_session resolve failed session_id={session_id}");
                    }
                }
                EarlyEvent::Stream { stream_id } => {
                    if self.sessions.contains_key(&session_id) {
                        effects.extend(self.receive_stream(session_id, stream_id, now, h3_effects));
                    } else {
                        debug!(
                            "wt_session resolve failed session_id={session_id} stream_id={stream_id}"
                        );
                        if utilities::is_unidirectional_stream(stream_id) {
                            effects.push(
                                QuicEffect::StopStream {
                                    error_code: ERR_WT_BUFFERED_STREAM_REJECTED,
                                    stream_id,
                                }
                                .into(),
                            );
                        } else {
                            effects.push(
                                QuicEffect::ResetStream {
                                    error_code: ERR_WT_BUFFERED_STREAM_REJECTED,
                                    stream_id,
                                }
                                .into(),
                            );
                            effects.push(
                                QuicEffect::StopStream {
                                    error_code: ERR_WT_BUFFERED_STREAM_REJECTED,
                                    stream_id,
                                }
                                .into(),
                            );
                        }
                    }
                }
            }
        }

        effects
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct ConnectionParameters {
    pub(crate) close_timeout: Duration,
    pub(crate) early_event_configuration: Option<EarlyEventConfiguration>,
    pub(crate) initial_max_data: u64,
    pub(crate) initial_max_streams_bidi: u64,
    pub(crate) initial_max_streams_uni: u64,
    pub(crate) max_pending_datagrams: u64,
    pub(crate) max_pending_streams: u64,
    pub(crate) max_sessions: u64,
    pub(crate) max_streams_bidi: u64,
    pub(crate) pending_datagram_ttl: Option<Duration>,
    pub(crate) session_receive_window: u64,
}

#[derive(Clone, Debug)]
enum EarlyEvent {
    Datagram { data: Bytes },
    Stream { stream_id: StreamId },
}

#[derive(Clone, Debug)]
struct SessionRequest {
    created_at: Instant,
    headers: Headers,
    path: String,
    sequence_number: u64,
    wt_available_protocols: Option<Vec<String>>,
}

#[cfg(test)]
mod tests;
