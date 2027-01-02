//! WebTransport engine orchestrator.

use std::collections::VecDeque;
use std::mem;
use std::time::Instant;

use tracing::debug;

use crate::configuration::{Configuration, EarlyEventConfiguration};
use crate::connection::{Connection, ConnectionParameters};
use crate::constants::ERR_H3_NO_ERROR;
use crate::events::{
    Effect, Event, H3Effect, H3Event, InternalEvent, QuicEvent, UserEffect, UserEvent,
};
use crate::h3::{H3, H3Parameters};
use crate::types::{CommandError, CommandId};

/// Sans-I/O state machine of a WebTransport connection.
#[derive(Debug)]
pub struct Engine {
    connection: Connection,
    h3: H3,
    pending_user_events: VecDeque<UserEvent>,
}

impl Engine {
    fn new(
        authority: Option<String>,
        configuration: &Configuration,
        early_event_configuration: Option<EarlyEventConfiguration>,
        max_streams_bidi: u64,
        random_value: u64,
    ) -> Self {
        let connection = Connection::new(
            authority,
            ConnectionParameters {
                close_timeout: configuration.close_timeout,
                early_event_configuration,
                initial_max_data: configuration.initial_max_data,
                initial_max_streams_bidi: configuration.initial_max_streams_bidi,
                initial_max_streams_uni: configuration.initial_max_streams_uni,
                max_pending_datagrams: configuration.max_pending_datagrams,
                max_pending_streams: configuration.max_pending_streams,
                max_sessions: configuration.max_sessions,
                max_streams_bidi,
                pending_datagram_ttl: configuration.pending_datagram_ttl,
                session_receive_window: configuration.session_receive_window,
            },
            random_value,
        );

        let h3 = H3::new(
            connection.is_client(),
            H3Parameters {
                initial_max_data: configuration.initial_max_data,
                initial_max_streams_bidi: configuration.initial_max_streams_bidi,
                initial_max_streams_uni: configuration.initial_max_streams_uni,
                max_capsule_size: configuration.max_capsule_size,
                max_field_section_size: configuration.max_field_section_size,
            },
        );

        Self {
            connection,
            h3,
            pending_user_events: VecDeque::new(),
        }
    }

    /// Creates the engine of a client connection.
    pub fn client(
        authority: String,
        configuration: &Configuration,
        max_streams_bidi: u64,
        random_value: u64,
    ) -> Self {
        Self::new(
            Some(authority),
            configuration,
            None,
            max_streams_bidi,
            random_value,
        )
    }

    /// Creates the engine of a server connection.
    pub fn server(
        configuration: &Configuration,
        early_event_configuration: &EarlyEventConfiguration,
        max_streams_bidi: u64,
        random_value: u64,
    ) -> Self {
        Self::new(
            None,
            configuration,
            Some(*early_event_configuration),
            max_streams_bidi,
            random_value,
        )
    }

    /// Handles an event and returns the effects to carry out in order.
    pub fn handle_event(&mut self, event: Event, now: Instant) -> Vec<Effect> {
        match event {
            Event::Internal(event) => self.handle_internal_event(event, now),
            Event::Quic(event) => self.handle_quic_event(event, now),
            Event::User(event) => self.handle_user_event(event, now),
        }
    }

    fn cancel_pending_user_event(&mut self, command_id: CommandId) -> Vec<Effect> {
        let Some(index) = self
            .pending_user_events
            .iter()
            .position(|event| event.dispatched_command_id() == Some(command_id))
        else {
            return Vec::new();
        };

        let reason = if matches!(
            self.pending_user_events.remove(index),
            Some(UserEvent::CreateStream { .. })
        ) {
            debug!("wt_stream create failed command_id={command_id}");
            "wt_stream create failed"
        } else {
            debug!("wt_session create failed command_id={command_id}");
            "wt_session create failed"
        };

        vec![
            UserEffect::FailCommand {
                command_id,
                error: CommandError::Cancelled,
                reason: reason.into(),
            }
            .into(),
        ]
    }

    fn dispatch_h3_effects(&mut self, h3_effects: Vec<H3Effect>) -> Vec<Effect> {
        let mut effects = Vec::new();

        for h3_effect in h3_effects {
            let quic_effects = match h3_effect {
                H3Effect::CloseRequestStream { stream_id } => H3::close_request_stream(stream_id),
                H3Effect::CreateRequestStream { command_id } => {
                    H3::create_request_stream(command_id)
                }
                H3Effect::CreateWebTransportStream {
                    command_id,
                    is_unidirectional,
                    session_id,
                } => H3::create_webtransport_stream(session_id, command_id, is_unidirectional),
                H3Effect::GetMaxDatagramSize {
                    command_id,
                    session_id,
                } => H3::get_max_datagram_size(session_id, command_id),
                H3Effect::ReceiveCapsule { stream_id } => self.h3.receive_capsule(stream_id),
                H3Effect::ResetRequestStream {
                    error_code,
                    stream_id,
                } => self.h3.reset_request_stream(stream_id, error_code),
                H3Effect::SendCapsule {
                    capsule,
                    end_stream,
                    stream_id,
                } => H3::send_capsule(stream_id, &capsule, end_stream),
                H3Effect::SendDatagram {
                    command_id,
                    data,
                    session_id,
                } => H3::send_datagram(session_id, command_id, data),
                H3Effect::SendGoaway => self.h3.send_goaway(),
                H3Effect::SendHeaders {
                    end_stream,
                    headers,
                    stream_id,
                } => H3::send_headers(stream_id, &headers, end_stream),
                H3Effect::StopRequestStream {
                    error_code,
                    stream_id,
                } => self.h3.stop_request_stream(stream_id, error_code),
            };

            effects.extend(quic_effects.into_iter().map(Effect::Quic));
        }

        effects
    }

    fn handle_h3_event(&mut self, event: H3Event, now: Instant) -> Vec<Effect> {
        let mut h3_effects = Vec::new();
        let mut replay_pending_user_events = false;

        let new_effects = match event {
            H3Event::CapsuleReceived { capsule, stream_id } => {
                self.connection
                    .receive_capsule(stream_id, capsule, &mut h3_effects)
            }
            H3Event::DatagramReceived { data, session_id } => {
                self.connection.receive_datagram(session_id, data, now, now)
            }
            H3Event::GoawayReceived => self.connection.receive_goaway(),
            H3Event::HeadersReceived { headers, stream_id } => {
                self.connection
                    .receive_headers(stream_id, headers, now, &mut h3_effects)
            }
            H3Event::RequestStreamBlocked { command_id } => {
                self.connection.handle_request_stream_blocked(command_id)
            }
            H3Event::RequestStreamClosed {
                error_code,
                stream_id,
            } => self.connection.handle_request_stream_closed(
                stream_id,
                error_code,
                now,
                &mut h3_effects,
            ),
            H3Event::RequestStreamCreated {
                command_id,
                stream_id,
            } => self.connection.handle_request_stream_created(
                stream_id,
                command_id,
                &mut h3_effects,
            ),
            H3Event::RequestStreamRejected { stream_id } => self
                .connection
                .handle_request_stream_rejected(stream_id, &mut h3_effects),
            H3Event::ResetStreamReceived {
                error_code,
                stream_id,
            } => self
                .connection
                .receive_reset_stream(stream_id, error_code, now, &mut h3_effects),
            H3Event::SettingsReceived { settings } => {
                let new_effects = self
                    .connection
                    .receive_settings(&settings, now, &mut h3_effects);
                replay_pending_user_events =
                    self.connection.is_client() && self.connection.is_connected();
                new_effects
            }
            H3Event::StopSendingReceived {
                error_code,
                stream_id,
            } => self
                .connection
                .receive_stop_sending(stream_id, error_code, now, &mut h3_effects),
            H3Event::WebTransportStreamBlocked {
                command_id,
                is_unidirectional,
                session_id,
            } => self.connection.handle_stream_blocked(
                session_id,
                command_id,
                is_unidirectional,
                &mut h3_effects,
            ),
            H3Event::WebTransportStreamCreated {
                command_id,
                is_unidirectional,
                session_id,
                stream_id,
            } => self.connection.handle_stream_created(
                session_id,
                stream_id,
                command_id,
                is_unidirectional,
                now,
                &mut h3_effects,
            ),
            H3Event::WebTransportStreamReceived {
                session_id,
                stream_id,
            } => self
                .connection
                .receive_stream(session_id, stream_id, now, &mut h3_effects),
        };

        let mut effects = self.dispatch_h3_effects(h3_effects);
        effects.extend(new_effects);
        if replay_pending_user_events {
            effects.extend(self.replay_pending_user_events(now));
        }

        effects
    }

    fn handle_internal_event(&mut self, event: InternalEvent, now: Instant) -> Vec<Effect> {
        let mut h3_effects = Vec::new();
        let mut replay_pending_user_events = false;

        let new_effects = match event {
            InternalEvent::CloseConnection => {
                replay_pending_user_events = true;
                self.connection
                    .close(None, ERR_H3_NO_ERROR, None, &mut h3_effects)
            }
            InternalEvent::PruneEarlyEvents => self.connection.prune_early_events(now),
        };

        let mut effects = self.dispatch_h3_effects(h3_effects);
        effects.extend(new_effects);
        if replay_pending_user_events {
            effects.extend(self.replay_pending_user_events(now));
        }

        effects
    }

    fn handle_quic_event(&mut self, event: QuicEvent, now: Instant) -> Vec<Effect> {
        let mut h3_effects = Vec::new();
        let mut replay_pending_user_events = false;
        let mut effects = Vec::new();

        let new_effects = match event {
            QuicEvent::ConnectionClosed { error } => {
                replay_pending_user_events = true;
                self.connection.handle_closed(&error, now, &mut h3_effects)
            }
            QuicEvent::ConnectionEstablished {
                max_datagram_frame_size_received,
            } => {
                effects.extend(
                    H3::handle_connection_established()
                        .into_iter()
                        .map(Effect::Quic),
                );

                let new_effects = self.connection.handle_established(
                    max_datagram_frame_size_received,
                    now,
                    &mut h3_effects,
                );
                replay_pending_user_events =
                    self.connection.is_client() && self.connection.is_connected();
                new_effects
            }
            QuicEvent::MaxStreamsReceived { is_unidirectional } => self
                .connection
                .receive_max_streams(is_unidirectional, &mut h3_effects),
            QuicEvent::ResetStreamReceived {
                error_code,
                stream_id,
            } if self.connection.has_stream(stream_id) => {
                self.connection
                    .receive_reset_stream(stream_id, error_code, now, &mut h3_effects)
            }
            QuicEvent::StopSendingReceived {
                error_code,
                stream_id,
            } if self.connection.has_stream(stream_id) => {
                self.connection
                    .receive_stop_sending(stream_id, error_code, now, &mut h3_effects)
            }
            QuicEvent::StreamDataAcknowledged { stream_id }
                if self.connection.has_stream(stream_id) =>
            {
                self.connection
                    .handle_stream_data_acknowledged(stream_id, &mut h3_effects)
            }
            QuicEvent::StreamDataBlocked {
                stream_id,
                unsent_length,
            } => self.connection.handle_stream_data_blocked(
                stream_id,
                unsent_length,
                &mut h3_effects,
            ),
            QuicEvent::StreamDataReceived {
                data,
                stream_ended,
                stream_id,
            } if self.connection.has_stream(stream_id) => {
                self.connection
                    .receive_stream_data(stream_id, data, stream_ended, &mut h3_effects)
            }
            QuicEvent::StreamDataSent { stream_id } => self
                .connection
                .handle_stream_data_sent(stream_id, &mut h3_effects),
            QuicEvent::StreamDataUnblocked { stream_id } => self
                .connection
                .handle_stream_data_unblocked(stream_id, &mut h3_effects),
            event @ (QuicEvent::DatagramReceived { .. }
            | QuicEvent::ResetStreamReceived { .. }
            | QuicEvent::StopSendingReceived { .. }
            | QuicEvent::StreamBlocked { .. }
            | QuicEvent::StreamCreated { .. }
            | QuicEvent::StreamDataAcknowledged { .. }
            | QuicEvent::StreamDataReceived { .. }
            | QuicEvent::StreamReceived { .. }) => {
                let (h3_events, quic_effects) = self.h3.handle_quic_event(&event);

                let mut new_effects = Vec::new();
                for h3_event in h3_events {
                    new_effects.extend(self.handle_h3_event(h3_event, now));
                }
                new_effects.extend(quic_effects.into_iter().map(Effect::Quic));
                new_effects
            }
        };

        effects.extend(self.dispatch_h3_effects(h3_effects));
        effects.extend(new_effects);
        if replay_pending_user_events {
            effects.extend(self.replay_pending_user_events(now));
        }

        effects
    }

    fn handle_user_event(&mut self, event: UserEvent, now: Instant) -> Vec<Effect> {
        let mut h3_effects = Vec::new();
        let mut replay_pending_user_events = false;

        let new_effects = match event {
            UserEvent::AcceptSession {
                command_id,
                headers,
                session_id,
                wt_protocol,
            } => self.connection.accept_session(
                session_id,
                command_id,
                headers,
                wt_protocol,
                now,
                &mut h3_effects,
            ),
            UserEvent::CancelCreateSessionCommand { command_id } => {
                let mut new_effects = self.cancel_pending_user_event(command_id);
                new_effects.extend(self.connection.cancel_create_session_command(command_id));
                new_effects
            }
            UserEvent::CancelCreateStreamCommand {
                command_id,
                session_id,
            } => {
                let mut new_effects = self.cancel_pending_user_event(command_id);
                new_effects.extend(
                    self.connection
                        .cancel_create_stream_command(session_id, command_id),
                );
                new_effects
            }
            UserEvent::CloseConnection {
                command_id,
                error_code,
                reason,
            } => {
                replay_pending_user_events = true;
                self.connection
                    .close(Some(command_id), error_code, reason, &mut h3_effects)
            }
            UserEvent::CloseSession {
                command_id,
                error_code,
                reason,
                session_id,
            } => self.connection.close_session(
                session_id,
                command_id,
                error_code,
                reason,
                &mut h3_effects,
            ),
            event @ (UserEvent::CreateSession { .. } | UserEvent::CreateStream { .. })
                if self.connection.is_client() && self.connection.is_pre_connected() =>
            {
                self.pending_user_events.push_back(event);
                Vec::new()
            }
            UserEvent::CreateSession {
                command_id,
                headers,
                path,
                wt_available_protocols,
            } => self.connection.create_session(
                command_id,
                headers,
                path,
                wt_available_protocols,
                now,
                &mut h3_effects,
            ),
            UserEvent::CreateStream {
                command_id,
                is_unidirectional,
                session_id,
            } => self.connection.create_stream(
                session_id,
                command_id,
                is_unidirectional,
                &mut h3_effects,
            ),
            UserEvent::DrainConnection { command_id } => {
                self.connection.drain(command_id, now, &mut h3_effects)
            }
            UserEvent::DrainSession {
                command_id,
                session_id,
            } => self
                .connection
                .drain_session(session_id, command_id, &mut h3_effects),
            UserEvent::GetConnectionDiagnostics { command_id } => {
                self.connection.get_diagnostics(command_id)
            }
            UserEvent::GetKeyingMaterial {
                command_id,
                context,
                label,
                length,
                session_id,
            } => self
                .connection
                .get_keying_material(session_id, command_id, &label, &context, length),
            UserEvent::GetMaxDatagramSize {
                command_id,
                session_id,
            } => self
                .connection
                .get_max_datagram_size(session_id, command_id, &mut h3_effects),
            UserEvent::GetPeerCertificates { command_id } => {
                self.connection.get_peer_certificates(command_id)
            }
            UserEvent::GetRemoteAddress { command_id } => {
                self.connection.get_remote_address(command_id)
            }
            UserEvent::GetSessionDiagnostics {
                command_id,
                session_id,
            } => self
                .connection
                .get_session_diagnostics(session_id, command_id),
            UserEvent::GetStreamDiagnostics {
                command_id,
                stream_id,
            } => self
                .connection
                .get_stream_diagnostics(stream_id, command_id),
            UserEvent::ReadDatagram {
                command_id,
                session_id,
            } => self.connection.read_datagram(session_id, command_id, now),
            UserEvent::ReadStream {
                command_id,
                max_size,
                stream_id,
            } => self
                .connection
                .read_stream(stream_id, command_id, max_size, &mut h3_effects),
            UserEvent::RejectSession {
                command_id,
                headers,
                session_id,
                status_code,
            } => self.connection.reject_session(
                session_id,
                command_id,
                headers,
                status_code,
                &mut h3_effects,
            ),
            UserEvent::ResetStream {
                command_id,
                error_code,
                stream_id,
            } => self
                .connection
                .reset_stream(stream_id, command_id, error_code, &mut h3_effects),
            UserEvent::SendDatagram {
                command_id,
                data,
                session_id,
            } => self
                .connection
                .send_datagram(session_id, command_id, data, &mut h3_effects),
            UserEvent::StopStream {
                command_id,
                error_code,
                stream_id,
            } => self
                .connection
                .stop_stream(stream_id, command_id, error_code, &mut h3_effects),
            UserEvent::WriteStream {
                command_id,
                data,
                end_stream,
                stream_id,
            } => self.connection.write_stream(
                stream_id,
                command_id,
                data,
                end_stream,
                &mut h3_effects,
            ),
        };

        let mut effects = self.dispatch_h3_effects(h3_effects);
        effects.extend(new_effects);
        if replay_pending_user_events {
            effects.extend(self.replay_pending_user_events(now));
        }

        effects
    }

    fn replay_pending_user_events(&mut self, now: Instant) -> Vec<Effect> {
        let mut effects = Vec::new();

        for event in mem::take(&mut self.pending_user_events) {
            effects.extend(self.handle_user_event(event, now));
        }

        effects
    }
}

#[cfg(test)]
mod tests;
