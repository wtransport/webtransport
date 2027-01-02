//! Session state machine.

use std::borrow::Cow;
use std::cmp;
use std::collections::{BTreeMap, VecDeque};
use std::mem;
use std::slice;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};
use rustc_hash::{FxHashMap, FxHashSet};
use tracing::debug;

use crate::constants::{
    ERR_H3_REQUEST_CANCELLED, ERR_WT_ALPN_ERROR, ERR_WT_BUFFERED_STREAM_REJECTED,
    ERR_WT_FLOW_CONTROL_ERROR, ERR_WT_SESSION_GONE, HTTP_STATUS_CODE_OK, QUIC_VARINT_LIMIT,
    WT_AVAILABLE_PROTOCOLS, WT_CLOSE_REASON_SIZE_LIMIT, WT_EXPORTER_LABEL, WT_PROTOCOL,
    WT_STREAMS_LIMIT,
};
use crate::events::{
    Effect, H3Effect, QuicEffect, SessionEvent, StreamEvent, TlsEffect, UserEffect,
};
use crate::stream::Stream;
use crate::types::{
    ApplicationErrorCode, CommandError, CommandId, CommandResult, ConnectionError, H3Capsule,
    H3ErrorCode, Headers, SessionDiagnostics, SessionError, SessionId, SessionState,
    StreamDirection, StreamId,
};
use crate::utilities;

const CREDIT_REPLENISH_DIVISOR: u64 = 2;

#[derive(Debug)]
pub(crate) struct Session {
    blocked_create_stream_command_ids_bidi: BTreeMap<u64, CommandId>,
    blocked_create_stream_command_ids_uni: BTreeMap<u64, CommandId>,
    blocked_stream_ids: FxHashSet<StreamId>,
    create_stream_command_sequence_numbers: FxHashMap<CommandId, u64>,
    created_at: Instant,
    data_consumed: u64,
    data_received: u64,
    data_sent: u64,
    error: Option<Arc<SessionError>>,
    flow_control_negotiated: bool,
    headers: Headers,
    id: SessionId,
    initial_max_streams_bidi: u64,
    initial_max_streams_uni: u64,
    is_client: bool,
    last_data_blocked_sent: Option<u64>,
    last_streams_blocked_bidi_sent: Option<u64>,
    last_streams_blocked_uni_sent: Option<u64>,
    local_max_data: u64,
    local_max_streams_bidi: u64,
    local_max_streams_uni: u64,
    local_streams_bidi_opened: u64,
    local_streams_uni_opened: u64,
    max_pending_datagrams: u64,
    max_pending_streams: u64,
    path: String,
    peer_max_data: u64,
    peer_max_streams_bidi: u64,
    peer_max_streams_uni: u64,
    peer_session_gone_received: bool,
    peer_streams_bidi_closed: u64,
    peer_streams_bidi_opened: u64,
    peer_streams_uni_closed: u64,
    peer_streams_uni_opened: u64,
    pending_datagram_ttl: Option<Duration>,
    pending_datagrams: VecDeque<(Instant, Bytes)>,
    pending_read_datagram_command_ids: VecDeque<CommandId>,
    pending_streams: VecDeque<(StreamId, Vec<Effect>)>,
    queued_blocked_stream_ids: VecDeque<StreamId>,
    ready_at: Option<Instant>,
    receive_window: u64,
    response_headers: Option<Headers>,
    state: SessionState,
    status_code: Option<u16>,
    streams: FxHashMap<StreamId, Stream>,
    wt_available_protocols: Option<Vec<String>>,
    wt_protocol: Option<String>,
}

impl Session {
    pub(crate) fn new(
        id: SessionId,
        path: String,
        headers: Headers,
        wt_available_protocols: Option<Vec<String>>,
        is_client: bool,
        parameters: SessionParameters,
        created_at: Instant,
    ) -> Self {
        debug!("wt_session create session_id={id}");
        Self {
            blocked_create_stream_command_ids_bidi: BTreeMap::new(),
            blocked_create_stream_command_ids_uni: BTreeMap::new(),
            blocked_stream_ids: FxHashSet::default(),
            create_stream_command_sequence_numbers: FxHashMap::default(),
            created_at,
            data_consumed: 0,
            data_received: 0,
            data_sent: 0,
            error: None,
            flow_control_negotiated: parameters.flow_control_negotiated,
            headers,
            id,
            initial_max_streams_bidi: parameters.initial_max_streams_bidi,
            initial_max_streams_uni: parameters.initial_max_streams_uni,
            is_client,
            last_data_blocked_sent: None,
            last_streams_blocked_bidi_sent: None,
            last_streams_blocked_uni_sent: None,
            local_max_data: parameters.initial_max_data,
            local_max_streams_bidi: parameters.initial_max_streams_bidi,
            local_max_streams_uni: parameters.initial_max_streams_uni,
            local_streams_bidi_opened: 0,
            local_streams_uni_opened: 0,
            max_pending_datagrams: parameters.max_pending_datagrams,
            max_pending_streams: parameters.max_pending_streams,
            path,
            peer_max_data: parameters.peer_max_data,
            peer_max_streams_bidi: parameters.peer_max_streams_bidi,
            peer_max_streams_uni: parameters.peer_max_streams_uni,
            peer_session_gone_received: false,
            peer_streams_bidi_closed: 0,
            peer_streams_bidi_opened: 0,
            peer_streams_uni_closed: 0,
            peer_streams_uni_opened: 0,
            pending_datagram_ttl: parameters.pending_datagram_ttl,
            pending_datagrams: VecDeque::new(),
            pending_read_datagram_command_ids: VecDeque::new(),
            pending_streams: VecDeque::new(),
            queued_blocked_stream_ids: VecDeque::new(),
            ready_at: None,
            receive_window: parameters.receive_window,
            response_headers: None,
            state: SessionState::Connecting,
            status_code: None,
            streams: FxHashMap::default(),
            wt_available_protocols,
            wt_protocol: None,
        }
    }

    pub(crate) fn abort(
        &mut self,
        error_code: H3ErrorCode,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        if self.state == SessionState::Closed {
            return Vec::new();
        }

        let connect_stream_effects = [
            H3Effect::ResetRequestStream {
                error_code,
                stream_id: StreamId::from(self.id),
            },
            H3Effect::StopRequestStream {
                error_code,
                stream_id: StreamId::from(self.id),
            },
        ];

        if self.state == SessionState::Closing && self.error.is_some() {
            self.state = SessionState::Closed;
            h3_effects.extend(connect_stream_effects);
            return Vec::new();
        }

        debug!(
            "wt_session abort actual={error_code:#x} session_id={}",
            self.id
        );
        self.state = SessionState::Closed;

        let mut effects = self.abort_streams(h3_effects);
        h3_effects.extend(connect_stream_effects);
        effects.extend(self.handle_closed(None, None, None, "wt_session abort", h3_effects));

        effects
    }

    pub(crate) fn accept(
        &mut self,
        command_id: CommandId,
        headers: Headers,
        wt_protocol: Option<String>,
        peer_max_field_section_size: Option<u64>,
        now: Instant,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        let mut effects = Vec::new();

        if !matches!(
            self.state,
            SessionState::Connected | SessionState::Connecting | SessionState::Draining
        ) {
            debug!(
                "wt_session validate failed actual={:?} command_id={command_id} expected=Connected|Connecting|Draining session_id={}",
                self.state, self.id
            );
            effects.push(
                UserEffect::FailCommand {
                    command_id,
                    error: CommandError::SessionTerminated {
                        error: self.error.clone(),
                    },
                    reason: "wt_session validate failed".into(),
                }
                .into(),
            );
            return effects;
        }

        if self.is_client {
            debug!(
                "wt_session validate invalid command_id={command_id} session_id={}",
                self.id
            );
            effects.push(
                UserEffect::FailCommand {
                    command_id,
                    error: CommandError::Invalid,
                    reason: "wt_session validate invalid".into(),
                }
                .into(),
            );
            return effects;
        }

        if self.state != SessionState::Connecting {
            debug!(
                "wt_session validate failed actual={:?} command_id={command_id} expected=Connecting session_id={}",
                self.state, self.id
            );
            effects.push(
                UserEffect::FailCommand {
                    command_id,
                    error: CommandError::Invalid,
                    reason: "wt_session validate failed".into(),
                }
                .into(),
            );
            return effects;
        }

        if !Self::is_valid_user_headers(&headers, false) {
            debug!(
                "h3_headers validate invalid command_id={command_id} session_id={}",
                self.id
            );
            effects.push(
                UserEffect::FailCommand {
                    command_id,
                    error: CommandError::Invalid,
                    reason: "h3_headers validate invalid".into(),
                }
                .into(),
            );
            return effects;
        }

        let mut response_headers: Headers = vec![(
            Bytes::from_static(b":status"),
            Bytes::from(HTTP_STATUS_CODE_OK.to_string()),
        )];
        response_headers.extend(headers);

        if let Some(ref wt_protocol) = wt_protocol {
            let Some(encoded) = utilities::encode_wt_protocol_list(slice::from_ref(wt_protocol))
            else {
                debug!(
                    "wt_protocol encode invalid command_id={command_id} session_id={}",
                    self.id
                );
                effects.push(
                    UserEffect::FailCommand {
                        command_id,
                        error: CommandError::Invalid,
                        reason: "wt_protocol encode invalid".into(),
                    }
                    .into(),
                );
                return effects;
            };

            if !self
                .wt_available_protocols
                .as_ref()
                .is_some_and(|protocols| protocols.contains(wt_protocol))
            {
                debug!(
                    "wt_protocol validate invalid command_id={command_id} expected=wt_available_protocols session_id={}",
                    self.id
                );
                effects.push(
                    UserEffect::FailCommand {
                        command_id,
                        error: CommandError::Invalid,
                        reason: "wt_protocol validate invalid".into(),
                    }
                    .into(),
                );
                return effects;
            }

            response_headers.push((Bytes::from_static(WT_PROTOCOL), encoded));
        }

        let field_section_size: u64 = response_headers
            .iter()
            .map(|(key, value)| utilities::field_size(key, value))
            .sum();

        if let Some(peer_max_field_section_size) = peer_max_field_section_size
            && field_section_size > peer_max_field_section_size
        {
            debug!(
                "h3_headers validate exceeded actual={field_section_size:?} command_id={command_id} expected=peer_max_field_section_size limit={peer_max_field_section_size:?} session_id={}",
                self.id
            );
            effects.push(
                UserEffect::FailCommand {
                    command_id,
                    error: CommandError::Invalid,
                    reason: "h3_headers validate exceeded".into(),
                }
                .into(),
            );
            return effects;
        }

        debug!(
            "wt_session establish command_id={command_id} session_id={}",
            self.id
        );
        self.ready_at = Some(now);
        self.response_headers = Some(response_headers.clone());
        self.status_code = Some(HTTP_STATUS_CODE_OK);
        self.wt_protocol.clone_from(&wt_protocol);
        self.state = SessionState::Connected;

        h3_effects.push(H3Effect::SendHeaders {
            end_stream: false,
            headers: response_headers.clone(),
            stream_id: StreamId::from(self.id),
        });
        h3_effects.push(H3Effect::ReceiveCapsule {
            stream_id: StreamId::from(self.id),
        });
        effects.push(
            UserEffect::EmitSessionEvent {
                event: SessionEvent::Ready {
                    response_headers,
                    status_code: HTTP_STATUS_CODE_OK,
                    wt_protocol,
                },
                session_id: self.id,
            }
            .into(),
        );
        effects.push(
            UserEffect::CompleteCommand {
                command_id,
                result: CommandResult::None,
            }
            .into(),
        );

        effects.extend(self.replay_pending_queues(now));
        if self.peer_session_gone_received {
            effects.extend(self.handle_terminated(h3_effects));
        }

        h3_effects.extend(self.send_data_blocked());
        h3_effects.extend(self.replenish_data_credit(false));
        h3_effects.extend(self.replenish_streams_credit(false, false));
        h3_effects.extend(self.replenish_streams_credit(true, false));
        h3_effects.extend(self.send_streams_blocked(false));
        h3_effects.extend(self.send_streams_blocked(true));

        effects
    }

    pub(crate) fn cancel_create_stream_command(&mut self, command_id: CommandId) -> Vec<Effect> {
        let Some(&sequence_number) = self.create_stream_command_sequence_numbers.get(&command_id)
        else {
            return Vec::new();
        };

        if self
            .blocked_create_stream_command_ids_bidi
            .remove(&sequence_number)
            .is_none()
            && self
                .blocked_create_stream_command_ids_uni
                .remove(&sequence_number)
                .is_none()
        {
            return Vec::new();
        }

        debug!(
            "wt_stream create failed command_id={command_id} session_id={}",
            self.id
        );
        self.create_stream_command_sequence_numbers
            .remove(&command_id);

        vec![
            UserEffect::FailCommand {
                command_id,
                error: CommandError::Cancelled,
                reason: "wt_stream create failed".into(),
            }
            .into(),
        ]
    }

    pub(crate) fn close(
        &mut self,
        command_id: CommandId,
        error_code: ApplicationErrorCode,
        reason: Option<Cow<'static, str>>,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        let mut effects = Vec::new();

        if self.state == SessionState::Closing && self.error.is_none() {
            effects.extend(self.stop_connect_stream(h3_effects));
            effects.push(
                UserEffect::CompleteCommand {
                    command_id,
                    result: CommandResult::None,
                }
                .into(),
            );
            return effects;
        }

        if matches!(self.state, SessionState::Closed | SessionState::Closing) {
            effects.push(
                UserEffect::CompleteCommand {
                    command_id,
                    result: CommandResult::None,
                }
                .into(),
            );
            return effects;
        }

        if self.state == SessionState::Connecting && !self.is_client {
            effects.extend(self.abort(ERR_H3_REQUEST_CANCELLED, h3_effects));
            effects.push(
                UserEffect::CompleteCommand {
                    command_id,
                    result: CommandResult::None,
                }
                .into(),
            );
            return effects;
        }

        let reason = reason.unwrap_or_default();
        let limit = usize::try_from(WT_CLOSE_REASON_SIZE_LIMIT).unwrap_or(usize::MAX);
        let safe_limit = reason.floor_char_boundary(limit);
        let truncated_reason = reason.get(..safe_limit).unwrap_or_default();

        debug!(
            "wt_session close actual={error_code:?} command_id={command_id} session_id={}",
            self.id
        );
        self.state = SessionState::Closing;

        effects.extend(self.abort_streams(h3_effects));
        if error_code.value() == 0 && reason.is_empty() {
            h3_effects.push(H3Effect::CloseRequestStream {
                stream_id: StreamId::from(self.id),
            });
        } else {
            h3_effects.push(H3Effect::SendCapsule {
                capsule: H3Capsule::CloseSession {
                    error_code,
                    reason: truncated_reason.to_owned(),
                },
                end_stream: true,
                stream_id: StreamId::from(self.id),
            });
        }
        effects.extend(self.handle_closed(
            None,
            Some(error_code),
            Some(truncated_reason.to_owned()),
            "wt_session close",
            h3_effects,
        ));

        effects.push(
            UserEffect::CompleteCommand {
                command_id,
                result: CommandResult::None,
            }
            .into(),
        );

        effects
    }

    pub(crate) fn create_stream(
        &mut self,
        command_id: CommandId,
        sequence_number: u64,
        is_unidirectional: bool,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        let mut effects = Vec::new();

        if !matches!(
            (self.state, &self.error),
            (SessionState::Closing, None)
                | (
                    SessionState::Connected | SessionState::Connecting | SessionState::Draining,
                    _
                )
        ) {
            debug!(
                "wt_session validate failed actual={:?} command_id={command_id} expected=Connected|Connecting|Draining session_id={}",
                self.state, self.id
            );
            self.create_stream_command_sequence_numbers
                .remove(&command_id);
            effects.push(
                UserEffect::FailCommand {
                    command_id,
                    error: CommandError::SessionTerminated {
                        error: self.error.clone(),
                    },
                    reason: "wt_session validate failed".into(),
                }
                .into(),
            );
            return effects;
        }

        self.create_stream_command_sequence_numbers
            .insert(command_id, sequence_number);

        if self.state == SessionState::Closing {
            if is_unidirectional {
                self.blocked_create_stream_command_ids_uni
                    .insert(sequence_number, command_id);
            } else {
                self.blocked_create_stream_command_ids_bidi
                    .insert(sequence_number, command_id);
            }
            return effects;
        }

        let limit_exceeded = self.flow_control_negotiated
            && if is_unidirectional {
                self.local_streams_uni_opened >= self.peer_max_streams_uni
            } else {
                self.local_streams_bidi_opened >= self.peer_max_streams_bidi
            };

        if limit_exceeded {
            if is_unidirectional {
                self.blocked_create_stream_command_ids_uni
                    .insert(sequence_number, command_id);
            } else {
                self.blocked_create_stream_command_ids_bidi
                    .insert(sequence_number, command_id);
            }

            h3_effects.extend(self.send_streams_blocked(is_unidirectional));
            return effects;
        }

        if is_unidirectional {
            self.local_streams_uni_opened += 1;
        } else {
            self.local_streams_bidi_opened += 1;
        }

        h3_effects.push(H3Effect::CreateWebTransportStream {
            command_id,
            is_unidirectional,
            session_id: self.id,
        });

        effects
    }

    pub(crate) fn create_stream_command_sequence_number(
        &self,
        command_id: CommandId,
    ) -> Option<u64> {
        self.create_stream_command_sequence_numbers
            .get(&command_id)
            .copied()
    }

    pub(crate) fn drain(
        &mut self,
        command_id: Option<CommandId>,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        let mut effects = Vec::new();

        if !matches!(
            self.state,
            SessionState::Connected | SessionState::Connecting | SessionState::Draining
        ) {
            if let Some(command_id) = command_id {
                debug!(
                    "wt_session validate failed actual={:?} command_id={command_id} expected=Connected|Connecting|Draining session_id={}",
                    self.state, self.id
                );
                effects.push(
                    UserEffect::FailCommand {
                        command_id,
                        error: CommandError::SessionTerminated {
                            error: self.error.clone(),
                        },
                        reason: "wt_session validate failed".into(),
                    }
                    .into(),
                );
            }
            return effects;
        }

        if !matches!(self.state, SessionState::Connected | SessionState::Draining) {
            if let Some(command_id) = command_id {
                debug!(
                    "wt_session validate failed actual={:?} command_id={command_id} expected=Connected|Draining session_id={}",
                    self.state, self.id
                );
                effects.push(
                    UserEffect::FailCommand {
                        command_id,
                        error: CommandError::Invalid,
                        reason: "wt_session validate failed".into(),
                    }
                    .into(),
                );
            }
            return effects;
        }

        if self.state == SessionState::Connected {
            debug!("wt_session drain session_id={}", self.id);
            self.state = SessionState::Draining;

            h3_effects.push(H3Effect::SendCapsule {
                capsule: H3Capsule::DrainSession,
                end_stream: false,
                stream_id: StreamId::from(self.id),
            });
            effects.push(
                UserEffect::EmitSessionEvent {
                    event: SessionEvent::Draining,
                    session_id: self.id,
                }
                .into(),
            );
        }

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

    pub(crate) fn flush_blocked_create_stream_commands(
        &mut self,
        is_unidirectional: bool,
        h3_effects: &mut Vec<H3Effect>,
    ) {
        if !matches!(
            self.state,
            SessionState::Connected | SessionState::Connecting | SessionState::Draining
        ) {
            return;
        }

        let (opened, limit, blocked_create_stream_command_ids) = if is_unidirectional {
            (
                &mut self.local_streams_uni_opened,
                self.peer_max_streams_uni,
                &mut self.blocked_create_stream_command_ids_uni,
            )
        } else {
            (
                &mut self.local_streams_bidi_opened,
                self.peer_max_streams_bidi,
                &mut self.blocked_create_stream_command_ids_bidi,
            )
        };

        while (!self.flow_control_negotiated || *opened < limit)
            && let Some((_, command_id)) = blocked_create_stream_command_ids.pop_first()
        {
            *opened += 1;
            h3_effects.push(H3Effect::CreateWebTransportStream {
                command_id,
                is_unidirectional,
                session_id: self.id,
            });
        }

        h3_effects.extend(self.send_streams_blocked(is_unidirectional));
    }

    pub(crate) fn get_diagnostics(&self, command_id: CommandId) -> Vec<Effect> {
        if !matches!(
            (self.state, &self.error),
            (SessionState::Closing, None)
                | (
                    SessionState::Connected | SessionState::Connecting | SessionState::Draining,
                    _
                )
        ) {
            debug!(
                "wt_session validate failed actual={:?} command_id={command_id} expected=Connected|Connecting|Draining session_id={}",
                self.state, self.id
            );
            return vec![
                UserEffect::FailCommand {
                    command_id,
                    error: CommandError::SessionTerminated {
                        error: self.error.clone(),
                    },
                    reason: "wt_session validate failed".into(),
                }
                .into(),
            ];
        }

        let diagnostics = SessionDiagnostics {
            created_at: self.created_at,
            data_consumed: self.data_consumed,
            data_received: self.data_received,
            data_sent: self.data_sent,
            flow_control_negotiated: self.flow_control_negotiated,
            headers: self.headers.clone(),
            is_client: self.is_client,
            local_max_data: self.local_max_data,
            local_max_streams_bidi: self.local_max_streams_bidi,
            local_max_streams_uni: self.local_max_streams_uni,
            local_streams_bidi_opened: self.local_streams_bidi_opened,
            local_streams_uni_opened: self.local_streams_uni_opened,
            path: self.path.clone(),
            peer_max_data: self.peer_max_data,
            peer_max_streams_bidi: self.peer_max_streams_bidi,
            peer_max_streams_uni: self.peer_max_streams_uni,
            peer_streams_bidi_closed: self.peer_streams_bidi_closed,
            peer_streams_bidi_opened: self.peer_streams_bidi_opened,
            peer_streams_uni_closed: self.peer_streams_uni_closed,
            peer_streams_uni_opened: self.peer_streams_uni_opened,
            ready_at: self.ready_at,
            response_headers: self.response_headers.clone(),
            session_id: self.id,
            state: self.state,
            status_code: self.status_code,
            wt_available_protocols: self.wt_available_protocols.clone(),
            wt_protocol: self.wt_protocol.clone(),
        };

        vec![
            UserEffect::CompleteCommand {
                command_id,
                result: CommandResult::SessionDiagnostics(Box::new(diagnostics)),
            }
            .into(),
        ]
    }

    pub(crate) fn get_keying_material(
        &self,
        command_id: CommandId,
        label: &str,
        context: &[u8],
        length: u16,
    ) -> Vec<Effect> {
        if !matches!(
            self.state,
            SessionState::Connected | SessionState::Connecting | SessionState::Draining
        ) {
            debug!(
                "wt_session validate failed actual={:?} command_id={command_id} expected=Connected|Connecting|Draining session_id={}",
                self.state, self.id
            );
            return vec![
                UserEffect::FailCommand {
                    command_id,
                    error: CommandError::SessionTerminated {
                        error: self.error.clone(),
                    },
                    reason: "wt_session validate failed".into(),
                }
                .into(),
            ];
        }

        if !matches!(self.state, SessionState::Connected | SessionState::Draining) {
            debug!(
                "wt_session validate failed actual={:?} command_id={command_id} expected=Connected|Draining session_id={}",
                self.state, self.id
            );
            return vec![
                UserEffect::FailCommand {
                    command_id,
                    error: CommandError::Invalid,
                    reason: "wt_session validate failed".into(),
                }
                .into(),
            ];
        }

        if label.len() > usize::from(u8::MAX) || context.len() > usize::from(u8::MAX) {
            debug!(
                "wt_exporter_context validate exceeded command_id={command_id} expected=u8 session_id={}",
                self.id
            );
            return vec![
                UserEffect::FailCommand {
                    command_id,
                    error: CommandError::Invalid,
                    reason: "wt_exporter_context validate exceeded".into(),
                }
                .into(),
            ];
        }

        vec![
            TlsEffect::GetKeyingMaterial {
                command_id,
                context: encode_exporter_context(self.id, label, context),
                label: WT_EXPORTER_LABEL.to_owned(),
                length,
            }
            .into(),
        ]
    }

    pub(crate) fn get_max_datagram_size(
        &self,
        command_id: CommandId,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        if !matches!(
            self.state,
            SessionState::Connected | SessionState::Connecting | SessionState::Draining
        ) {
            debug!(
                "wt_session validate failed actual={:?} command_id={command_id} expected=Connected|Connecting|Draining session_id={}",
                self.state, self.id
            );
            return vec![
                UserEffect::FailCommand {
                    command_id,
                    error: CommandError::SessionTerminated {
                        error: self.error.clone(),
                    },
                    reason: "wt_session validate failed".into(),
                }
                .into(),
            ];
        }

        h3_effects.push(H3Effect::GetMaxDatagramSize {
            command_id,
            session_id: self.id,
        });

        Vec::new()
    }

    pub(crate) fn get_stream_diagnostics(
        &self,
        stream_id: StreamId,
        command_id: CommandId,
    ) -> Vec<Effect> {
        if let Some(stream) = self.streams.get(&stream_id) {
            return stream.get_diagnostics(command_id);
        }

        debug!(
            "wt_stream resolve failed command_id={command_id} session_id={} stream_id={stream_id}",
            self.id
        );
        vec![UserEffect::ReturnCommand { command_id }.into()]
    }

    pub(crate) fn handle_connection_closed(
        &mut self,
        error: Arc<ConnectionError>,
        reason: &'static str,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        if self.state == SessionState::Closed {
            return Vec::new();
        }

        if self.state == SessionState::Closing && self.error.is_some() {
            self.state = SessionState::Closed;
            return Vec::new();
        }

        debug!("wt_session abort session_id={} error={error:?}", self.id);
        self.state = SessionState::Closed;

        let mut effects = self.abort_streams(h3_effects);
        h3_effects.push(H3Effect::ResetRequestStream {
            error_code: ERR_H3_REQUEST_CANCELLED,
            stream_id: StreamId::from(self.id),
        });
        h3_effects.push(H3Effect::StopRequestStream {
            error_code: ERR_H3_REQUEST_CANCELLED,
            stream_id: StreamId::from(self.id),
        });
        effects.extend(self.handle_closed(Some(error), None, None, reason, h3_effects));

        effects
    }

    pub(crate) fn handle_request_stream_closed(
        &mut self,
        error_code: Option<H3ErrorCode>,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        if self.state == SessionState::Closed {
            return Vec::new();
        }

        if self.state == SessionState::Closing && self.error.is_some() {
            self.state = SessionState::Closed;
            return Vec::new();
        }

        let previous_state = self.state;

        let (application_error_code, reason, failure_reason) = match error_code {
            None => {
                debug!("wt_session close session_id={}", self.id);
                (
                    Some(ApplicationErrorCode::new(0)),
                    Some(String::new()),
                    "wt_session close",
                )
            }
            Some(error_code) => {
                debug!(
                    "wt_session abort actual={error_code:#x} session_id={}",
                    self.id
                );
                (None, None, "wt_session abort")
            }
        };
        self.state = SessionState::Closed;

        let mut effects = self.abort_streams(h3_effects);
        if error_code.is_none() && previous_state != SessionState::Closing {
            h3_effects.push(H3Effect::CloseRequestStream {
                stream_id: StreamId::from(self.id),
            });
        }
        effects.extend(self.handle_closed(
            None,
            application_error_code,
            reason,
            failure_reason,
            h3_effects,
        ));

        effects
    }

    pub(crate) fn handle_request_stream_created(&mut self, h3_effects: &mut Vec<H3Effect>) {
        h3_effects.extend(self.replenish_data_credit(false));
    }

    pub(crate) fn handle_request_stream_rejected(
        &mut self,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        self.abort(ERR_H3_REQUEST_CANCELLED, h3_effects)
    }

    pub(crate) fn handle_stream_blocked(
        &mut self,
        command_id: CommandId,
        is_unidirectional: bool,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        let Some(sequence_number) = self.create_stream_command_sequence_number(command_id) else {
            return Vec::new();
        };

        if !matches!(
            self.state,
            SessionState::Connected | SessionState::Connecting | SessionState::Draining
        ) {
            return self.create_stream(command_id, sequence_number, is_unidirectional, h3_effects);
        }

        if is_unidirectional {
            self.local_streams_uni_opened -= 1;
            self.blocked_create_stream_command_ids_uni
                .insert(sequence_number, command_id);
        } else {
            self.local_streams_bidi_opened -= 1;
            self.blocked_create_stream_command_ids_bidi
                .insert(sequence_number, command_id);
        }

        Vec::new()
    }

    pub(crate) fn handle_stream_created(
        &mut self,
        stream_id: StreamId,
        command_id: CommandId,
        is_unidirectional: bool,
        now: Instant,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        let direction = if is_unidirectional {
            StreamDirection::SendOnly
        } else {
            StreamDirection::Bidirectional
        };

        let sequence_number = self
            .create_stream_command_sequence_numbers
            .remove(&command_id);

        if sequence_number.is_none()
            || !matches!(
                self.state,
                SessionState::Connected | SessionState::Connecting | SessionState::Draining
            )
        {
            let mut effects = vec![
                QuicEffect::ResetStream {
                    error_code: ERR_WT_SESSION_GONE,
                    stream_id,
                }
                .into(),
            ];
            if direction == StreamDirection::Bidirectional {
                effects.push(
                    QuicEffect::StopStream {
                        error_code: ERR_WT_SESSION_GONE,
                        stream_id,
                    }
                    .into(),
                );
            }
            if let Some(sequence_number) = sequence_number {
                effects.extend(self.create_stream(
                    command_id,
                    sequence_number,
                    is_unidirectional,
                    h3_effects,
                ));
            }
            return effects;
        }

        let stream = Stream::new(stream_id, self.id, direction, false, now);

        self.streams.insert(stream_id, stream);

        let mut effects = vec![
            UserEffect::EmitStreamEvent {
                event: StreamEvent::Opened {
                    direction,
                    is_peer_initiated: false,
                    session_id: self.id,
                },
                stream_id,
            }
            .into(),
            UserEffect::CompleteCommand {
                command_id,
                result: CommandResult::StreamId(stream_id),
            }
            .into(),
        ];
        if direction == StreamDirection::Bidirectional {
            effects.push(QuicEffect::ReceiveResetStream { stream_id }.into());
        }

        effects
    }

    pub(crate) fn handle_stream_data_acknowledged(
        &mut self,
        stream_id: StreamId,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return Vec::new();
        };
        let stream_effects = stream.handle_data_acknowledged();

        let mut effects = self.buffer_pending_stream_events(stream_id, stream_effects);
        effects.extend(self.handle_stream_closed(stream_id, h3_effects));

        effects
    }

    pub(crate) fn handle_stream_data_blocked(
        &mut self,
        stream_id: StreamId,
        unsent_length: usize,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return Vec::new();
        };

        stream.handle_data_blocked(unsent_length);
        self.data_sent -= unsent_length as u64;

        self.flush_blocked_writes(h3_effects)
    }

    pub(crate) fn handle_stream_data_sent(
        &mut self,
        stream_id: StreamId,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return Vec::new();
        };

        let mut effects = stream.handle_data_sent();
        effects.extend(self.flush_stream_writes(stream_id, h3_effects));

        effects
    }

    pub(crate) fn handle_stream_data_unblocked(
        &mut self,
        stream_id: StreamId,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        self.flush_stream_writes(stream_id, h3_effects)
    }

    pub(crate) fn has_stream(&self, stream_id: StreamId) -> bool {
        self.streams.contains_key(&stream_id)
    }

    pub(crate) fn is_accepted(&self) -> bool {
        self.status_code
            .is_some_and(|status_code| (200..300).contains(&status_code))
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.state == SessionState::Closed
    }

    pub(crate) fn is_terminated(&self) -> bool {
        matches!(self.state, SessionState::Closed | SessionState::Closing)
    }

    pub(crate) fn is_valid_user_headers(headers: &Headers, is_request: bool) -> bool {
        headers.iter().all(|(key, value)| {
            let key = key.as_ref();
            let value = value.as_ref();

            utilities::is_valid_header(key, value)
                && !(key.starts_with(b":")
                    || utilities::is_connection_specific_header(key, value, is_request)
                    || (is_request && key == b"host")
                    || matches!(
                        key,
                        WT_AVAILABLE_PROTOCOLS | WT_PROTOCOL | b"content-length"
                    ))
        })
    }

    pub(crate) fn read_datagram(&mut self, command_id: CommandId, now: Instant) -> Vec<Effect> {
        if !matches!(
            (self.state, &self.error),
            (SessionState::Closing, None)
                | (
                    SessionState::Connected | SessionState::Connecting | SessionState::Draining,
                    _
                )
        ) {
            debug!(
                "wt_session validate failed actual={:?} command_id={command_id} expected=Connected|Connecting|Draining session_id={}",
                self.state, self.id
            );
            return vec![
                UserEffect::FailCommand {
                    command_id,
                    error: CommandError::SessionTerminated {
                        error: self.error.clone(),
                    },
                    reason: "wt_session validate failed".into(),
                }
                .into(),
            ];
        }

        if self.state != SessionState::Connecting {
            while let Some((received_at, data)) = self.pending_datagrams.pop_front() {
                if let Some(pending_datagram_ttl) = self.pending_datagram_ttl
                    && now.saturating_duration_since(received_at) >= pending_datagram_ttl
                {
                    debug!(
                        "wt_datagram validate exceeded actual={:?} command_id={command_id} expected=pending_datagram_ttl limit={pending_datagram_ttl:?} session_id={}",
                        now.saturating_duration_since(received_at),
                        self.id
                    );
                    continue;
                }

                return vec![
                    UserEffect::CompleteCommand {
                        command_id,
                        result: CommandResult::Datagram(data),
                    }
                    .into(),
                ];
            }
        }

        self.pending_read_datagram_command_ids.push_back(command_id);

        Vec::new()
    }

    pub(crate) fn read_stream(
        &mut self,
        stream_id: StreamId,
        command_id: CommandId,
        max_size: u64,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        let mut effects = Vec::new();

        let Some(stream) = self.streams.get_mut(&stream_id) else {
            debug!(
                "wt_stream resolve failed command_id={command_id} session_id={} stream_id={stream_id}",
                self.id
            );
            effects.push(UserEffect::ReturnCommand { command_id }.into());
            return effects;
        };

        effects.extend(stream.read(command_id, max_size));
        effects.extend(self.handle_stream_closed(stream_id, h3_effects));

        effects
    }

    pub(crate) fn receive_acceptance(
        &mut self,
        response_headers: Headers,
        wt_protocol: Option<String>,
        status_code: u16,
        now: Instant,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        if !matches!(self.state, SessionState::Closing | SessionState::Connecting) {
            return Vec::new();
        }

        self.response_headers = Some(response_headers.clone());
        self.status_code = Some(status_code);

        if let Some(ref wt_available_protocols) = self.wt_available_protocols
            && !wt_protocol
                .as_ref()
                .is_some_and(|wt_protocol| wt_available_protocols.contains(wt_protocol))
        {
            debug!(
                "wt_protocol validate invalid expected=wt_available_protocols session_id={}",
                self.id
            );
            return self.abort(ERR_WT_ALPN_ERROR, h3_effects);
        }

        if self.state == SessionState::Closing {
            h3_effects.push(H3Effect::ReceiveCapsule {
                stream_id: StreamId::from(self.id),
            });
            return Vec::new();
        }

        debug!("wt_session establish session_id={}", self.id);
        self.ready_at = Some(now);
        self.wt_protocol.clone_from(&wt_protocol);
        self.state = SessionState::Connected;

        h3_effects.push(H3Effect::ReceiveCapsule {
            stream_id: StreamId::from(self.id),
        });

        let mut effects = vec![
            UserEffect::EmitSessionEvent {
                event: SessionEvent::Ready {
                    response_headers,
                    status_code,
                    wt_protocol,
                },
                session_id: self.id,
            }
            .into(),
        ];

        effects.extend(self.replay_pending_queues(now));
        if self.peer_session_gone_received {
            effects.extend(self.handle_terminated(h3_effects));
        }

        effects
    }

    pub(crate) fn receive_capsule(
        &mut self,
        capsule: H3Capsule,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        if !matches!(
            self.state,
            SessionState::Closing | SessionState::Connected | SessionState::Draining
        ) {
            return Vec::new();
        }

        let mut effects = Vec::new();

        match capsule {
            H3Capsule::CloseSession { error_code, reason } => {
                if self.state == SessionState::Closing && self.error.is_some() {
                    return self.stop_connect_stream(h3_effects);
                }

                let previous_state = self.state;

                debug!(
                    "wt_session close actual={error_code:?} session_id={}",
                    self.id
                );
                self.state = SessionState::Closed;

                effects.extend(self.abort_streams(h3_effects));
                if previous_state != SessionState::Closing {
                    h3_effects.push(H3Effect::CloseRequestStream {
                        stream_id: StreamId::from(self.id),
                    });
                }
                h3_effects.push(H3Effect::StopRequestStream {
                    error_code: ERR_WT_SESSION_GONE,
                    stream_id: StreamId::from(self.id),
                });
                effects.extend(self.handle_closed(
                    None,
                    Some(error_code),
                    Some(reason),
                    "wt_session close",
                    h3_effects,
                ));

                return effects;
            }
            _ if self.state == SessionState::Closing => {}
            H3Capsule::DataBlocked { .. }
            | H3Capsule::MaxData { .. }
            | H3Capsule::MaxStreams { .. }
            | H3Capsule::StreamsBlocked { .. }
                if !self.flow_control_negotiated => {}
            H3Capsule::DataBlocked {
                max_data: local_max_data,
            } => {
                if local_max_data == self.local_max_data {
                    if let Some(credit_effect) = self.replenish_data_credit(true) {
                        h3_effects.push(credit_effect);
                    } else {
                        effects.push(
                            UserEffect::EmitSessionEvent {
                                event: SessionEvent::DataBlocked,
                                session_id: self.id,
                            }
                            .into(),
                        );
                    }
                }
            }
            H3Capsule::DrainSession => {
                if self.state == SessionState::Connected {
                    debug!("wt_session drain session_id={}", self.id);
                    self.state = SessionState::Draining;
                    effects.push(
                        UserEffect::EmitSessionEvent {
                            event: SessionEvent::Draining,
                            session_id: self.id,
                        }
                        .into(),
                    );
                }
            }
            H3Capsule::MaxData {
                max_data: peer_max_data,
            } => {
                if peer_max_data > self.peer_max_data {
                    self.peer_max_data = peer_max_data;
                    effects.push(
                        UserEffect::EmitSessionEvent {
                            event: SessionEvent::MaxDataUpdated { peer_max_data },
                            session_id: self.id,
                        }
                        .into(),
                    );
                    effects.extend(self.flush_blocked_writes(h3_effects));
                } else {
                    debug!(
                        "wt_max_data validate failed actual={peer_max_data:?} expected=peer_max_data limit={:?} session_id={}",
                        self.peer_max_data, self.id
                    );
                    return self.abort(ERR_WT_FLOW_CONTROL_ERROR, h3_effects);
                }
            }
            H3Capsule::MaxStreams {
                is_unidirectional: false,
                max_streams: peer_max_streams_bidi,
            } => {
                if peer_max_streams_bidi > WT_STREAMS_LIMIT {
                    debug!(
                        "wt_max_streams validate exceeded actual={peer_max_streams_bidi:?} expected=WT_STREAMS_LIMIT session_id={}",
                        self.id
                    );
                    return self.abort(ERR_WT_FLOW_CONTROL_ERROR, h3_effects);
                }
                if peer_max_streams_bidi > self.peer_max_streams_bidi {
                    self.peer_max_streams_bidi = peer_max_streams_bidi;
                    effects.push(
                        UserEffect::EmitSessionEvent {
                            event: SessionEvent::MaxStreamsBidiUpdated {
                                peer_max_streams_bidi,
                            },
                            session_id: self.id,
                        }
                        .into(),
                    );

                    self.flush_blocked_create_stream_commands(false, h3_effects);
                } else {
                    debug!(
                        "wt_max_streams validate failed actual={peer_max_streams_bidi:?} expected=peer_max_streams_bidi limit={:?} session_id={}",
                        self.peer_max_streams_bidi, self.id
                    );
                    return self.abort(ERR_WT_FLOW_CONTROL_ERROR, h3_effects);
                }
            }
            H3Capsule::MaxStreams {
                is_unidirectional: true,
                max_streams: peer_max_streams_uni,
            } => {
                if peer_max_streams_uni > WT_STREAMS_LIMIT {
                    debug!(
                        "wt_max_streams validate exceeded actual={peer_max_streams_uni:?} expected=WT_STREAMS_LIMIT session_id={}",
                        self.id
                    );
                    return self.abort(ERR_WT_FLOW_CONTROL_ERROR, h3_effects);
                }
                if peer_max_streams_uni > self.peer_max_streams_uni {
                    self.peer_max_streams_uni = peer_max_streams_uni;
                    effects.push(
                        UserEffect::EmitSessionEvent {
                            event: SessionEvent::MaxStreamsUniUpdated {
                                peer_max_streams_uni,
                            },
                            session_id: self.id,
                        }
                        .into(),
                    );

                    self.flush_blocked_create_stream_commands(true, h3_effects);
                } else {
                    debug!(
                        "wt_max_streams validate failed actual={peer_max_streams_uni:?} expected=peer_max_streams_uni limit={:?} session_id={}",
                        self.peer_max_streams_uni, self.id
                    );
                    return self.abort(ERR_WT_FLOW_CONTROL_ERROR, h3_effects);
                }
            }
            H3Capsule::StreamsBlocked {
                is_unidirectional: false,
                max_streams: local_max_streams_bidi,
            } => {
                if local_max_streams_bidi > WT_STREAMS_LIMIT {
                    debug!(
                        "wt_streams_blocked validate exceeded actual={local_max_streams_bidi:?} expected=WT_STREAMS_LIMIT session_id={}",
                        self.id
                    );
                    return self.abort(ERR_WT_FLOW_CONTROL_ERROR, h3_effects);
                }

                if local_max_streams_bidi == self.local_max_streams_bidi {
                    if let Some(credit_effect) = self.replenish_streams_credit(false, true) {
                        h3_effects.push(credit_effect);
                    } else {
                        effects.push(
                            UserEffect::EmitSessionEvent {
                                event: SessionEvent::StreamsBlockedBidi,
                                session_id: self.id,
                            }
                            .into(),
                        );
                    }
                }
            }
            H3Capsule::StreamsBlocked {
                is_unidirectional: true,
                max_streams: local_max_streams_uni,
            } => {
                if local_max_streams_uni > WT_STREAMS_LIMIT {
                    debug!(
                        "wt_streams_blocked validate exceeded actual={local_max_streams_uni:?} expected=WT_STREAMS_LIMIT session_id={}",
                        self.id
                    );
                    return self.abort(ERR_WT_FLOW_CONTROL_ERROR, h3_effects);
                }

                if local_max_streams_uni == self.local_max_streams_uni {
                    if let Some(credit_effect) = self.replenish_streams_credit(true, true) {
                        h3_effects.push(credit_effect);
                    } else {
                        effects.push(
                            UserEffect::EmitSessionEvent {
                                event: SessionEvent::StreamsBlockedUni,
                                session_id: self.id,
                            }
                            .into(),
                        );
                    }
                }
            }
        }

        h3_effects.push(H3Effect::ReceiveCapsule {
            stream_id: StreamId::from(self.id),
        });

        effects
    }

    pub(crate) fn receive_closed_streams(
        &mut self,
        streams_bidi: u64,
        streams_uni: u64,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        self.peer_streams_bidi_closed += streams_bidi;
        self.peer_streams_bidi_opened += streams_bidi;
        self.peer_streams_uni_closed += streams_uni;
        self.peer_streams_uni_opened += streams_uni;

        if self.flow_control_negotiated
            && self.peer_streams_bidi_opened > self.local_max_streams_bidi
        {
            debug!(
                "wt_stream validate exceeded actual={:?} expected=local_max_streams_bidi limit={:?} session_id={}",
                self.peer_streams_bidi_opened, self.local_max_streams_bidi, self.id
            );
            return self.abort(ERR_WT_FLOW_CONTROL_ERROR, h3_effects);
        }

        if self.flow_control_negotiated && self.peer_streams_uni_opened > self.local_max_streams_uni
        {
            debug!(
                "wt_stream validate exceeded actual={:?} expected=local_max_streams_uni limit={:?} session_id={}",
                self.peer_streams_uni_opened, self.local_max_streams_uni, self.id
            );
            return self.abort(ERR_WT_FLOW_CONTROL_ERROR, h3_effects);
        }

        Vec::new()
    }

    pub(crate) fn receive_datagram(
        &mut self,
        data: Bytes,
        now: Instant,
        received_at: Instant,
    ) -> Vec<Effect> {
        if !matches!(
            self.state,
            SessionState::Connected | SessionState::Connecting | SessionState::Draining
        ) {
            debug!(
                "wt_session validate failed actual={:?} expected=Connected|Connecting|Draining session_id={}",
                self.state, self.id
            );
            return Vec::new();
        }

        if let Some(pending_datagram_ttl) = self.pending_datagram_ttl
            && now.saturating_duration_since(received_at) >= pending_datagram_ttl
        {
            debug!(
                "wt_datagram validate exceeded actual={:?} expected=pending_datagram_ttl limit={pending_datagram_ttl:?} session_id={}",
                now.saturating_duration_since(received_at),
                self.id
            );
            return Vec::new();
        }

        if self.state != SessionState::Connecting
            && let Some(command_id) = self.pending_read_datagram_command_ids.pop_front()
        {
            return vec![
                UserEffect::CompleteCommand {
                    command_id,
                    result: CommandResult::Datagram(data),
                }
                .into(),
            ];
        }

        while let Some(pending_datagram_ttl) = self.pending_datagram_ttl
            && let Some(&(pending_received_at, _)) = self.pending_datagrams.front()
            && now.saturating_duration_since(pending_received_at) >= pending_datagram_ttl
        {
            debug!(
                "wt_datagram validate exceeded actual={:?} expected=pending_datagram_ttl limit={pending_datagram_ttl:?} session_id={}",
                now.saturating_duration_since(pending_received_at),
                self.id
            );
            self.pending_datagrams.pop_front();
        }

        if (self.pending_datagrams.len() as u64) >= self.max_pending_datagrams {
            debug!(
                "wt_datagram validate exceeded actual={:?} expected=max_pending_datagrams limit={:?} session_id={}",
                self.pending_datagrams.len(),
                self.max_pending_datagrams,
                self.id
            );
            return Vec::new();
        }

        let index = self
            .pending_datagrams
            .partition_point(|&(pending_received_at, _)| pending_received_at <= received_at);
        self.pending_datagrams.insert(index, (received_at, data));

        Vec::new()
    }

    pub(crate) fn receive_goaway(&mut self) -> Vec<Effect> {
        if self.state != SessionState::Connected {
            return Vec::new();
        }

        debug!("wt_session drain session_id={}", self.id);
        self.state = SessionState::Draining;

        vec![
            UserEffect::EmitSessionEvent {
                event: SessionEvent::Draining,
                session_id: self.id,
            }
            .into(),
        ]
    }

    pub(crate) fn receive_rejection(
        &mut self,
        response_headers: Headers,
        status_code: Option<u16>,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        if self.state == SessionState::Closed {
            return Vec::new();
        }

        if self.state == SessionState::Closing && self.error.is_some() {
            self.state = SessionState::Closed;
            return Vec::new();
        }

        debug!(
            "wt_session reject actual={status_code:?} session_id={}",
            self.id
        );
        self.response_headers = Some(response_headers);
        self.status_code = status_code;
        self.state = SessionState::Closed;

        let mut effects = self.abort_streams(h3_effects);
        effects.extend(self.handle_closed(None, None, None, "wt_session reject", h3_effects));

        effects
    }

    pub(crate) fn receive_reset_stream(
        &mut self,
        stream_id: StreamId,
        error_code: H3ErrorCode,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        if stream_id == StreamId::from(self.id) {
            if self.state == SessionState::Closed {
                return Vec::new();
            }

            if self.state == SessionState::Closing && self.error.is_some() {
                self.state = SessionState::Closed;
                return Vec::new();
            }

            h3_effects.push(H3Effect::ResetRequestStream {
                error_code: ERR_H3_REQUEST_CANCELLED,
                stream_id: StreamId::from(self.id),
            });
            h3_effects.push(H3Effect::StopRequestStream {
                error_code: ERR_H3_REQUEST_CANCELLED,
                stream_id: StreamId::from(self.id),
            });

            return self.handle_request_stream_closed(Some(error_code), h3_effects);
        }

        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return Vec::new();
        };
        let stream_effects = stream.receive_reset(error_code);

        let mut effects = self.buffer_pending_stream_events(stream_id, stream_effects);
        if error_code == ERR_WT_SESSION_GONE {
            effects.extend(self.handle_terminated(h3_effects));
        }
        effects.extend(self.handle_stream_closed(stream_id, h3_effects));

        effects
    }

    pub(crate) fn receive_stop_sending(
        &mut self,
        stream_id: StreamId,
        error_code: H3ErrorCode,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        if stream_id == StreamId::from(self.id) {
            if self.state == SessionState::Closed {
                return Vec::new();
            }

            h3_effects.push(H3Effect::ResetRequestStream {
                error_code,
                stream_id: StreamId::from(self.id),
            });

            if self.state == SessionState::Closing {
                return Vec::new();
            }

            if self.state == SessionState::Connecting && !self.is_client {
                h3_effects.push(H3Effect::StopRequestStream {
                    error_code: ERR_H3_REQUEST_CANCELLED,
                    stream_id: StreamId::from(self.id),
                });
                return self.handle_request_stream_closed(Some(error_code), h3_effects);
            }

            debug!(
                "wt_connect_stream send failed actual={error_code:#x} session_id={}",
                self.id
            );
            self.state = SessionState::Closing;
            self.pending_datagrams.clear();

            return self.abort_streams(h3_effects);
        }

        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return Vec::new();
        };
        let stream_effects = stream.receive_stop_sending(error_code);
        self.blocked_stream_ids.remove(&stream_id);

        let mut effects = self.buffer_pending_stream_events(stream_id, stream_effects);
        if error_code == ERR_WT_SESSION_GONE {
            effects.extend(self.handle_terminated(h3_effects));
        }
        effects.extend(self.handle_stream_closed(stream_id, h3_effects));

        effects
    }

    pub(crate) fn receive_stream(
        &mut self,
        stream_id: StreamId,
        now: Instant,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        let direction = if utilities::is_unidirectional_stream(stream_id) {
            StreamDirection::ReceiveOnly
        } else {
            StreamDirection::Bidirectional
        };
        let error_code = if self.is_accepted() {
            ERR_WT_SESSION_GONE
        } else {
            ERR_WT_BUFFERED_STREAM_REJECTED
        };

        if !matches!(
            self.state,
            SessionState::Connected | SessionState::Connecting | SessionState::Draining
        ) {
            debug!(
                "wt_session validate failed actual={:?} expected=Connected|Connecting|Draining session_id={} stream_id={stream_id}",
                self.state, self.id
            );
            let mut effects = Vec::new();
            if direction == StreamDirection::Bidirectional {
                effects.push(
                    QuicEffect::ResetStream {
                        error_code,
                        stream_id,
                    }
                    .into(),
                );
            }
            effects.push(
                QuicEffect::StopStream {
                    error_code,
                    stream_id,
                }
                .into(),
            );
            return effects;
        }

        if direction == StreamDirection::Bidirectional {
            if self.flow_control_negotiated
                && self.peer_streams_bidi_opened >= self.local_max_streams_bidi
            {
                debug!(
                    "wt_stream validate exceeded actual={:?} expected=local_max_streams_bidi limit={:?} session_id={} stream_id={stream_id}",
                    self.peer_streams_bidi_opened, self.local_max_streams_bidi, self.id
                );
                let mut effects = vec![
                    QuicEffect::ResetStream {
                        error_code,
                        stream_id,
                    }
                    .into(),
                    QuicEffect::StopStream {
                        error_code,
                        stream_id,
                    }
                    .into(),
                ];
                effects.extend(self.abort(ERR_WT_FLOW_CONTROL_ERROR, h3_effects));

                return effects;
            }
            self.peer_streams_bidi_opened += 1;
        } else {
            if self.flow_control_negotiated
                && self.peer_streams_uni_opened >= self.local_max_streams_uni
            {
                debug!(
                    "wt_stream validate exceeded actual={:?} expected=local_max_streams_uni limit={:?} session_id={} stream_id={stream_id}",
                    self.peer_streams_uni_opened, self.local_max_streams_uni, self.id
                );
                let mut effects = vec![
                    QuicEffect::StopStream {
                        error_code,
                        stream_id,
                    }
                    .into(),
                ];
                effects.extend(self.abort(ERR_WT_FLOW_CONTROL_ERROR, h3_effects));

                return effects;
            }
            self.peer_streams_uni_opened += 1;
        }

        if self.state == SessionState::Connecting {
            if (self.pending_streams.len() as u64) >= self.max_pending_streams {
                debug!(
                    "wt_stream validate exceeded actual={:?} expected=max_pending_streams limit={:?} session_id={} stream_id={stream_id}",
                    self.pending_streams.len(),
                    self.max_pending_streams,
                    self.id
                );
                let mut effects = Vec::new();
                if direction == StreamDirection::Bidirectional {
                    effects.push(
                        QuicEffect::ResetStream {
                            error_code: ERR_WT_BUFFERED_STREAM_REJECTED,
                            stream_id,
                        }
                        .into(),
                    );
                }
                effects.push(
                    QuicEffect::StopStream {
                        error_code: ERR_WT_BUFFERED_STREAM_REJECTED,
                        stream_id,
                    }
                    .into(),
                );

                if direction == StreamDirection::ReceiveOnly {
                    self.peer_streams_uni_closed += 1;
                    h3_effects.extend(self.replenish_streams_credit(true, false));
                } else {
                    self.peer_streams_bidi_closed += 1;
                    h3_effects.extend(self.replenish_streams_credit(false, false));
                }

                return effects;
            }

            self.pending_streams.push_back((stream_id, Vec::new()));
        }

        let stream = Stream::new(stream_id, self.id, direction, true, now);

        self.streams.insert(stream_id, stream);

        let mut effects = self.buffer_pending_stream_events(
            stream_id,
            vec![
                UserEffect::EmitStreamEvent {
                    event: StreamEvent::Opened {
                        direction,
                        is_peer_initiated: true,
                        session_id: self.id,
                    },
                    stream_id,
                }
                .into(),
            ],
        );
        if direction == StreamDirection::Bidirectional {
            effects.push(QuicEffect::ReceiveStopSending { stream_id }.into());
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
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return Vec::new();
        };

        let data_length = data.len() as u64;
        self.data_received += data_length;

        if self.flow_control_negotiated && self.data_received > self.local_max_data {
            debug!(
                "wt_session validate exceeded actual={:?} expected=local_max_data limit={:?} session_id={} stream_id={stream_id}",
                self.data_received, self.local_max_data, self.id
            );
            return self.abort(ERR_WT_FLOW_CONTROL_ERROR, h3_effects);
        }

        let mut effects = stream.receive_data(data, stream_ended);

        self.data_consumed += data_length;
        if let Some(credit_effect) = self.replenish_data_credit(false) {
            h3_effects.push(credit_effect);
        }

        effects.extend(self.handle_stream_closed(stream_id, h3_effects));

        effects
    }

    pub(crate) fn reject(
        &mut self,
        command_id: CommandId,
        headers: Headers,
        status_code: u16,
        error_code: H3ErrorCode,
        peer_max_field_section_size: Option<u64>,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        let mut effects = Vec::new();

        if !matches!(
            self.state,
            SessionState::Connected | SessionState::Connecting | SessionState::Draining
        ) {
            debug!(
                "wt_session validate failed actual={:?} command_id={command_id} expected=Connected|Connecting|Draining session_id={}",
                self.state, self.id
            );
            effects.push(
                UserEffect::FailCommand {
                    command_id,
                    error: CommandError::SessionTerminated {
                        error: self.error.clone(),
                    },
                    reason: "wt_session validate failed".into(),
                }
                .into(),
            );
            return effects;
        }

        if self.is_client {
            debug!(
                "wt_session validate invalid command_id={command_id} session_id={}",
                self.id
            );
            effects.push(
                UserEffect::FailCommand {
                    command_id,
                    error: CommandError::Invalid,
                    reason: "wt_session validate invalid".into(),
                }
                .into(),
            );
            return effects;
        }

        if self.state != SessionState::Connecting {
            debug!(
                "wt_session validate failed actual={:?} command_id={command_id} expected=Connecting session_id={}",
                self.state, self.id
            );
            effects.push(
                UserEffect::FailCommand {
                    command_id,
                    error: CommandError::Invalid,
                    reason: "wt_session validate failed".into(),
                }
                .into(),
            );
            return effects;
        }

        if !(300..=599).contains(&status_code) {
            debug!(
                "http_status_code validate invalid actual={status_code:?} command_id={command_id} session_id={}",
                self.id
            );
            effects.push(
                UserEffect::FailCommand {
                    command_id,
                    error: CommandError::Invalid,
                    reason: "http_status_code validate invalid".into(),
                }
                .into(),
            );
            return effects;
        }

        if !Self::is_valid_user_headers(&headers, false) {
            debug!(
                "h3_headers validate invalid command_id={command_id} session_id={}",
                self.id
            );
            effects.push(
                UserEffect::FailCommand {
                    command_id,
                    error: CommandError::Invalid,
                    reason: "h3_headers validate invalid".into(),
                }
                .into(),
            );
            return effects;
        }

        let mut response_headers: Headers = vec![(
            Bytes::from_static(b":status"),
            Bytes::from(status_code.to_string()),
        )];
        response_headers.extend(headers);

        let field_section_size: u64 = response_headers
            .iter()
            .map(|(key, value)| utilities::field_size(key, value))
            .sum();

        if let Some(peer_max_field_section_size) = peer_max_field_section_size
            && field_section_size > peer_max_field_section_size
        {
            debug!(
                "h3_headers validate exceeded actual={field_section_size:?} command_id={command_id} expected=peer_max_field_section_size limit={peer_max_field_section_size:?} session_id={}",
                self.id
            );
            effects.push(
                UserEffect::FailCommand {
                    command_id,
                    error: CommandError::Invalid,
                    reason: "h3_headers validate exceeded".into(),
                }
                .into(),
            );
            return effects;
        }

        debug!(
            "wt_session reject actual={status_code:?} command_id={command_id} session_id={}",
            self.id
        );
        self.response_headers = Some(response_headers.clone());
        self.status_code = Some(status_code);
        self.state = SessionState::Closed;

        effects.extend(self.abort_streams(h3_effects));
        h3_effects.push(H3Effect::SendHeaders {
            end_stream: true,
            headers: response_headers,
            stream_id: StreamId::from(self.id),
        });
        h3_effects.push(H3Effect::StopRequestStream {
            error_code,
            stream_id: StreamId::from(self.id),
        });
        effects.extend(self.handle_closed(None, None, None, "wt_session reject", h3_effects));
        effects.push(
            UserEffect::CompleteCommand {
                command_id,
                result: CommandResult::None,
            }
            .into(),
        );

        effects
    }

    pub(crate) fn reset_stream(
        &mut self,
        stream_id: StreamId,
        command_id: CommandId,
        error_code: ApplicationErrorCode,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            debug!(
                "wt_stream resolve failed command_id={command_id} session_id={} stream_id={stream_id}",
                self.id
            );
            return vec![UserEffect::ReturnCommand { command_id }.into()];
        };

        let mut effects = stream.reset(command_id, error_code);
        self.blocked_stream_ids.remove(&stream_id);
        effects.extend(self.handle_stream_closed(stream_id, h3_effects));

        effects
    }

    pub(crate) fn send_datagram(
        &self,
        command_id: CommandId,
        data: Bytes,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        if !matches!(
            self.state,
            SessionState::Connected | SessionState::Connecting | SessionState::Draining
        ) {
            debug!(
                "wt_session validate failed actual={:?} command_id={command_id} expected=Connected|Connecting|Draining session_id={}",
                self.state, self.id
            );
            return vec![
                UserEffect::FailCommand {
                    command_id,
                    error: CommandError::SessionTerminated {
                        error: self.error.clone(),
                    },
                    reason: "wt_session validate failed".into(),
                }
                .into(),
            ];
        }

        h3_effects.push(H3Effect::SendDatagram {
            command_id,
            data,
            session_id: self.id,
        });

        Vec::new()
    }

    pub(crate) fn stop_connect_stream(&mut self, h3_effects: &mut Vec<H3Effect>) -> Vec<Effect> {
        if self.state == SessionState::Closed {
            return Vec::new();
        }

        if self.error.is_none() {
            return self.abort(ERR_WT_SESSION_GONE, h3_effects);
        }

        self.state = SessionState::Closed;

        h3_effects.push(H3Effect::StopRequestStream {
            error_code: ERR_WT_SESSION_GONE,
            stream_id: StreamId::from(self.id),
        });

        Vec::new()
    }

    pub(crate) fn stop_stream(
        &mut self,
        stream_id: StreamId,
        command_id: CommandId,
        error_code: ApplicationErrorCode,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            debug!(
                "wt_stream resolve failed command_id={command_id} session_id={} stream_id={stream_id}",
                self.id
            );
            return vec![UserEffect::ReturnCommand { command_id }.into()];
        };

        let mut effects = stream.stop(command_id, error_code);
        effects.extend(self.handle_stream_closed(stream_id, h3_effects));

        effects
    }

    pub(crate) fn write_stream(
        &mut self,
        stream_id: StreamId,
        command_id: CommandId,
        data: Bytes,
        end_stream: bool,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            debug!(
                "wt_stream resolve failed command_id={command_id} session_id={} stream_id={stream_id}",
                self.id
            );
            return vec![UserEffect::ReturnCommand { command_id }.into()];
        };

        let mut effects = stream.write(command_id, data, end_stream);
        effects.extend(self.flush_stream_writes(stream_id, h3_effects));

        effects
    }

    fn abort_streams(&mut self, h3_effects: &mut Vec<H3Effect>) -> Vec<Effect> {
        let mut effects = Vec::new();

        let mut stream_ids: Vec<_> = self.streams.keys().copied().collect();
        stream_ids.sort_unstable();

        for stream_id in stream_ids {
            let error_code = if !self.is_accepted()
                && self
                    .pending_streams
                    .iter()
                    .any(|(pending_stream_id, _)| *pending_stream_id == stream_id)
            {
                ERR_WT_BUFFERED_STREAM_REJECTED
            } else {
                ERR_WT_SESSION_GONE
            };

            if let Some(stream) = self.streams.get_mut(&stream_id) {
                effects.extend(stream.abort(error_code));
            }
            effects.extend(self.handle_stream_closed(stream_id, h3_effects));
        }
        self.blocked_stream_ids.clear();
        self.queued_blocked_stream_ids.clear();

        effects
    }

    fn buffer_pending_stream_events(
        &mut self,
        stream_id: StreamId,
        stream_effects: Vec<Effect>,
    ) -> Vec<Effect> {
        let Some((_, buffered_effects)) = self
            .pending_streams
            .iter_mut()
            .find(|(pending_stream_id, _)| *pending_stream_id == stream_id)
        else {
            return stream_effects;
        };

        let mut effects = Vec::new();

        for effect in stream_effects {
            if matches!(effect, Effect::User(UserEffect::EmitStreamEvent { .. })) {
                buffered_effects.push(effect);
            } else {
                effects.push(effect);
            }
        }

        effects
    }

    fn flush_blocked_writes(&mut self, h3_effects: &mut Vec<H3Effect>) -> Vec<Effect> {
        let mut effects = Vec::new();

        while self.data_sent < self.peer_max_data
            && let Some(stream_id) = self.queued_blocked_stream_ids.pop_front()
        {
            self.blocked_stream_ids.remove(&stream_id);
            effects.extend(self.flush_stream_writes(stream_id, h3_effects));
        }

        effects
    }

    fn flush_stream_writes(
        &mut self,
        stream_id: StreamId,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return Vec::new();
        };

        let available_credit = if self.flow_control_negotiated {
            self.peer_max_data.saturating_sub(self.data_sent)
        } else {
            u64::MAX
        };

        let (effects, sent) = stream.flush_writes(available_credit);

        if !effects.is_empty() {
            self.data_sent += sent;
            return effects;
        }

        if stream.is_blocked() && self.blocked_stream_ids.insert(stream_id) {
            self.queued_blocked_stream_ids.push_back(stream_id);
        }

        h3_effects.extend(self.send_data_blocked());

        effects
    }

    fn handle_closed(
        &mut self,
        connection_error: Option<Arc<ConnectionError>>,
        error_code: Option<ApplicationErrorCode>,
        reason: Option<String>,
        failure_reason: &'static str,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        let (response_headers, status_code) = if self.ready_at.is_none() {
            (self.response_headers.clone(), self.status_code)
        } else {
            (None, None)
        };
        let session_error = Arc::new(SessionError {
            error_code,
            reason,
            response_headers,
            status_code,
        });
        let error = match &connection_error {
            None => CommandError::SessionTerminated {
                error: Some(Arc::clone(&session_error)),
            },
            Some(error) => CommandError::ConnectionTerminated {
                error: Some(Arc::clone(error)),
            },
        };

        self.error = Some(Arc::clone(&session_error));
        self.pending_datagrams.clear();

        let mut effects = Vec::new();

        let mut stream_ids: Vec<_> = self.streams.keys().copied().collect();
        stream_ids.sort_unstable();

        for stream_id in stream_ids {
            if let Some(stream) = self.streams.get_mut(&stream_id) {
                effects.extend(stream.handle_session_closed(&error, failure_reason));
            }
            effects.extend(self.handle_stream_closed(stream_id, h3_effects));
        }
        self.pending_streams.clear();

        let blocked_create_stream_command_ids: Vec<CommandId> =
            mem::take(&mut self.blocked_create_stream_command_ids_bidi)
                .into_values()
                .chain(mem::take(&mut self.blocked_create_stream_command_ids_uni).into_values())
                .collect();

        for command_id in &blocked_create_stream_command_ids {
            self.create_stream_command_sequence_numbers
                .remove(command_id);
        }

        for command_id in blocked_create_stream_command_ids
            .into_iter()
            .chain(self.pending_read_datagram_command_ids.drain(..))
        {
            effects.push(
                UserEffect::FailCommand {
                    command_id,
                    error: error.clone(),
                    reason: failure_reason.into(),
                }
                .into(),
            );
        }

        effects.push(
            UserEffect::EmitSessionEvent {
                event: SessionEvent::Closed {
                    connection_error,
                    error: session_error,
                },
                session_id: self.id,
            }
            .into(),
        );

        effects
    }

    fn handle_stream_closed(
        &mut self,
        stream_id: StreamId,
        h3_effects: &mut Vec<H3Effect>,
    ) -> Vec<Effect> {
        let Some(stream) = self
            .streams
            .get(&stream_id)
            .filter(|stream| stream.is_closed())
        else {
            return Vec::new();
        };

        let stream_effects = stream.handle_closed();

        debug!(
            "wt_stream destroy session_id={} stream_id={stream_id}",
            self.id
        );
        self.streams.remove(&stream_id);

        let effects = self.buffer_pending_stream_events(stream_id, stream_effects);
        if utilities::is_peer_initiated_stream(stream_id, self.is_client) {
            if utilities::is_unidirectional_stream(stream_id) {
                self.peer_streams_uni_closed += 1;
                h3_effects.extend(self.replenish_streams_credit(true, false));
            } else {
                self.peer_streams_bidi_closed += 1;
                h3_effects.extend(self.replenish_streams_credit(false, false));
            }
        }

        effects
    }

    fn handle_terminated(&mut self, h3_effects: &mut Vec<H3Effect>) -> Vec<Effect> {
        self.peer_session_gone_received = true;

        if matches!(
            self.state,
            SessionState::Closed | SessionState::Closing | SessionState::Connecting
        ) {
            return Vec::new();
        }

        self.state = SessionState::Closing;
        self.pending_datagrams.clear();

        let effects = self.abort_streams(h3_effects);
        h3_effects.push(H3Effect::CloseRequestStream {
            stream_id: StreamId::from(self.id),
        });

        effects
    }

    fn replay_pending_queues(&mut self, now: Instant) -> Vec<Effect> {
        let mut effects = Vec::new();

        while !self.pending_read_datagram_command_ids.is_empty()
            && let Some((received_at, data)) = self.pending_datagrams.pop_front()
        {
            effects.extend(self.receive_datagram(data, now, received_at));
        }

        while let Some((stream_id, buffered_effects)) = self.pending_streams.pop_front() {
            if self.streams.contains_key(&stream_id) {
                effects.extend(buffered_effects);
            }
        }

        effects
    }

    fn replenish_data_credit(&mut self, force_send: bool) -> Option<H3Effect> {
        if !self.flow_control_negotiated {
            return None;
        }

        if !matches!(
            (self.state, self.is_client),
            (SessionState::Connected | SessionState::Draining, _)
                | (SessionState::Connecting, true)
        ) {
            return None;
        }

        let new_limit = cmp::min(
            self.data_consumed.saturating_add(self.receive_window),
            QUIC_VARINT_LIMIT,
        );
        let threshold = if force_send || new_limit == QUIC_VARINT_LIMIT {
            0
        } else {
            self.receive_window / CREDIT_REPLENISH_DIVISOR
        };

        if new_limit <= self.local_max_data.saturating_add(threshold) {
            return None;
        }

        self.local_max_data = new_limit;

        Some(H3Effect::SendCapsule {
            capsule: H3Capsule::MaxData {
                max_data: new_limit,
            },
            end_stream: false,
            stream_id: StreamId::from(self.id),
        })
    }

    fn replenish_streams_credit(
        &mut self,
        is_unidirectional: bool,
        force_send: bool,
    ) -> Option<H3Effect> {
        if !self.flow_control_negotiated {
            return None;
        }

        if !matches!(
            (self.state, self.is_client),
            (SessionState::Connected | SessionState::Draining, _)
                | (SessionState::Connecting, true)
        ) {
            return None;
        }

        let (current, closed, initial) = if is_unidirectional {
            (
                self.local_max_streams_uni,
                self.peer_streams_uni_closed,
                self.initial_max_streams_uni,
            )
        } else {
            (
                self.local_max_streams_bidi,
                self.peer_streams_bidi_closed,
                self.initial_max_streams_bidi,
            )
        };

        let new_limit = cmp::min(closed.saturating_add(initial), WT_STREAMS_LIMIT);
        let threshold = if force_send || new_limit == WT_STREAMS_LIMIT {
            0
        } else {
            initial / CREDIT_REPLENISH_DIVISOR
        };

        if new_limit <= current || new_limit < current.saturating_add(threshold) {
            return None;
        }

        if is_unidirectional {
            self.local_max_streams_uni = new_limit;
        } else {
            self.local_max_streams_bidi = new_limit;
        }

        Some(H3Effect::SendCapsule {
            capsule: H3Capsule::MaxStreams {
                is_unidirectional,
                max_streams: new_limit,
            },
            end_stream: false,
            stream_id: StreamId::from(self.id),
        })
    }

    fn send_data_blocked(&mut self) -> Option<H3Effect> {
        if !self.flow_control_negotiated {
            return None;
        }

        if !matches!(
            (self.state, self.is_client),
            (SessionState::Connected | SessionState::Draining, _)
                | (SessionState::Connecting, true)
        ) {
            return None;
        }

        if self.data_sent >= self.peer_max_data
            && !self.blocked_stream_ids.is_empty()
            && self
                .last_data_blocked_sent
                .is_none_or(|last| self.peer_max_data > last)
        {
            self.last_data_blocked_sent = Some(self.peer_max_data);

            return Some(H3Effect::SendCapsule {
                capsule: H3Capsule::DataBlocked {
                    max_data: self.peer_max_data,
                },
                end_stream: false,
                stream_id: StreamId::from(self.id),
            });
        }

        None
    }

    fn send_streams_blocked(&mut self, is_unidirectional: bool) -> Option<H3Effect> {
        if !self.flow_control_negotiated {
            return None;
        }

        if !matches!(
            (self.state, self.is_client),
            (SessionState::Connected | SessionState::Draining, _)
                | (SessionState::Connecting, true)
        ) {
            return None;
        }

        let (opened, limit, is_blocked, last_streams_blocked_sent) = if is_unidirectional {
            (
                self.local_streams_uni_opened,
                self.peer_max_streams_uni,
                !self.blocked_create_stream_command_ids_uni.is_empty(),
                &mut self.last_streams_blocked_uni_sent,
            )
        } else {
            (
                self.local_streams_bidi_opened,
                self.peer_max_streams_bidi,
                !self.blocked_create_stream_command_ids_bidi.is_empty(),
                &mut self.last_streams_blocked_bidi_sent,
            )
        };

        if !is_blocked
            || opened < limit
            || last_streams_blocked_sent.is_some_and(|last| limit <= last)
        {
            return None;
        }

        *last_streams_blocked_sent = Some(limit);

        Some(H3Effect::SendCapsule {
            capsule: H3Capsule::StreamsBlocked {
                is_unidirectional,
                max_streams: limit,
            },
            end_stream: false,
            stream_id: StreamId::from(self.id),
        })
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct SessionParameters {
    pub(crate) flow_control_negotiated: bool,
    pub(crate) initial_max_data: u64,
    pub(crate) initial_max_streams_bidi: u64,
    pub(crate) initial_max_streams_uni: u64,
    pub(crate) max_pending_datagrams: u64,
    pub(crate) max_pending_streams: u64,
    pub(crate) peer_max_data: u64,
    pub(crate) peer_max_streams_bidi: u64,
    pub(crate) peer_max_streams_uni: u64,
    pub(crate) pending_datagram_ttl: Option<Duration>,
    pub(crate) receive_window: u64,
}

fn encode_exporter_context(session_id: SessionId, label: &str, context: &[u8]) -> Bytes {
    let label_length = u8::try_from(label.len()).unwrap_or(u8::MAX);
    let context_length = u8::try_from(context.len()).unwrap_or(u8::MAX);

    let mut buffer = BytesMut::with_capacity(8 + 1 + label.len() + 1 + context.len());
    buffer.put_u64(session_id.value());
    buffer.put_u8(label_length);
    buffer.put_slice(label.as_bytes());
    buffer.put_u8(context_length);
    buffer.put_slice(context);

    buffer.freeze()
}

#[cfg(test)]
mod tests;
