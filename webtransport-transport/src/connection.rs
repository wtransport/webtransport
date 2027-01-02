//! QUIC connection coordinator.

use std::borrow::Cow;
use std::cmp;
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use quinn_proto::{
    Connection as QuicConnection, ConnectionError as QuicConnectionError,
    ConnectionEvent as QuicConnectionEvent, ConnectionHandle as QuicConnectionHandle,
    Dir as QuicDir, EndpointEvent as QuicEndpointEvent, ReadError as QuicReadError,
    SendDatagramError as QuicSendDatagramError, Side as QuicSide, StreamEvent as QuicStreamEvent,
    StreamId as QuicStreamId, Transmit as QuicTransmit, VarInt as QuicVarInt,
    WriteError as QuicWriteError,
};
use rustc_hash::{FxHashMap, FxHashSet};
use rustls::pki_types::CertificateDer;
use tracing::debug;

use webtransport_protocol::constants::{
    QUIC_STREAM_DIRECTION_MASK, QUIC_STREAM_INITIATOR_MASK, QUIC_STREAM_TYPE_COUNT,
};
use webtransport_protocol::{
    CommandError, CommandResult, ConnectionError, ConnectionTermination, Effect, Engine, Event,
    H3ErrorCode, InternalEvent, QuicEffect, QuicErrorCode, QuicEvent, StreamId, TlsEffect,
    UserEffect,
};

use crate::constants::UDP_IPV4_PAYLOAD_SIZE_LIMIT;

#[derive(Debug)]
pub(crate) struct Connection {
    blocked_create_stream_directions: FxHashSet<QuicDir>,
    blocked_stream_sequence_numbers: FxHashMap<QuicStreamId, u64>,
    early_event_prune: Option<(Instant, Duration)>,
    engine: Engine,
    error: Option<Arc<ConnectionError>>,
    max_send_buffered_datagram_size: usize,
    next_blocked_stream_sequence_number: u64,
    pending_close: Option<(Instant, QuicEffect)>,
    pending_effects: VecDeque<UserEffect>,
    pending_receives: FxHashMap<QuicStreamId, u64>,
    pending_reset_stream_ids: FxHashSet<QuicStreamId>,
    quic: QuicConnection,
    quic_handle: QuicConnectionHandle,
    send_buffers: FxHashMap<QuicStreamId, SendBuffer>,
    unblocked_stream_ids: BTreeMap<u64, QuicStreamId>,
}

impl Connection {
    pub(crate) fn new(
        quic_handle: QuicConnectionHandle,
        mut quic: QuicConnection,
        engine: Engine,
        early_event_ttl: Option<Duration>,
        now: Instant,
    ) -> Self {
        let max_send_buffered_datagram_size = quic.datagrams().send_buffer_space();

        Self {
            blocked_create_stream_directions: FxHashSet::default(),
            blocked_stream_sequence_numbers: FxHashMap::default(),
            early_event_prune: early_event_ttl.and_then(|early_event_ttl| {
                Some((now.checked_add(early_event_ttl)?, early_event_ttl))
            }),
            engine,
            error: None,
            max_send_buffered_datagram_size,
            next_blocked_stream_sequence_number: 0,
            pending_close: None,
            pending_effects: VecDeque::new(),
            pending_receives: FxHashMap::default(),
            pending_reset_stream_ids: FxHashSet::default(),
            quic,
            quic_handle,
            send_buffers: FxHashMap::default(),
            unblocked_stream_ids: BTreeMap::new(),
        }
    }

    pub(crate) fn error(&self) -> Option<&Arc<ConnectionError>> {
        self.error.as_ref()
    }

    pub(crate) fn handle_event(&mut self, event: Event, now: Instant) {
        let effects = self.engine.handle_event(event, now);
        self.dispatch_effects(effects, now);
    }

    pub(crate) fn handle_quic_connection_event(&mut self, event: QuicConnectionEvent) {
        self.quic.handle_event(event);
    }

    pub(crate) fn handle_timeout(&mut self, now: Instant) {
        if let Some((prune_time, early_event_ttl)) = self.early_event_prune
            && now >= prune_time
        {
            let effects = self
                .engine
                .handle_event(InternalEvent::PruneEarlyEvents.into(), now);
            self.dispatch_effects(effects, now);

            self.early_event_prune = now
                .checked_add(early_event_ttl)
                .map(|prune_time| (prune_time, early_event_ttl));
        }

        if let Some((_, effect)) = self
            .pending_close
            .take_if(|(close_time, _)| now >= *close_time)
        {
            self.dispatch_effects(vec![effect.into()], now);
        }

        self.quic.handle_timeout(now);
    }

    pub(crate) fn is_drained(&self) -> bool {
        self.quic.is_drained()
    }

    pub(crate) fn is_handshaking(&self) -> bool {
        self.quic.is_handshaking()
    }

    pub(crate) fn poll_effect(&mut self) -> Option<UserEffect> {
        self.pending_effects.pop_front()
    }

    pub(crate) fn poll_endpoint_events(&mut self) -> Option<QuicEndpointEvent> {
        self.quic.poll_endpoint_events()
    }

    pub(crate) fn poll_timeout(&mut self) -> Option<Instant> {
        let close_time = self
            .pending_close
            .as_ref()
            .map(|(close_time, _)| *close_time);
        let prune_time = self.early_event_prune.map(|(prune_time, _)| prune_time);

        self.quic
            .poll_timeout()
            .into_iter()
            .chain(close_time)
            .chain(prune_time)
            .min()
    }

    pub(crate) fn poll_transmit(
        &mut self,
        workspace: &mut Vec<u8>,
        max_datagrams: usize,
        now: Instant,
    ) -> Option<QuicTransmit> {
        let limit = usize::try_from(UDP_IPV4_PAYLOAD_SIZE_LIMIT).unwrap_or(usize::MAX);
        let max_datagrams = cmp::min(max_datagrams, limit / usize::from(self.quic.current_mtu()));

        self.quic.poll_transmit(now, max_datagrams, workspace)
    }

    pub(crate) fn process_quic_events(&mut self, now: Instant) {
        while let Some(event) = self.quic.poll() {
            if !matches!(
                event,
                quinn_proto::Event::Stream(QuicStreamEvent::Writable { .. })
            ) {
                self.flush_blocked_stream_data(now);
            }

            match event {
                quinn_proto::Event::Connected => {
                    let max_datagram_frame_size_received =
                        self.quic.datagrams().max_size().is_some();

                    let effects = self.engine.handle_event(
                        Event::Quic(QuicEvent::ConnectionEstablished {
                            max_datagram_frame_size_received,
                        }),
                        now,
                    );
                    self.dispatch_effects(effects, now);
                }
                quinn_proto::Event::ConnectionLost { reason } => {
                    let error = Arc::new(connection_error(reason));
                    self.error = Some(Arc::clone(&error));
                    self.pending_close = None;

                    let effects = self
                        .engine
                        .handle_event(Event::Quic(QuicEvent::ConnectionClosed { error }), now);
                    self.dispatch_effects(effects, now);
                }
                quinn_proto::Event::DatagramReceived => {
                    let mut datagrams = Vec::new();

                    while let Some(datagram) = self.quic.datagrams().recv() {
                        datagrams.push(datagram);
                    }

                    for data in datagrams {
                        let effects = self
                            .engine
                            .handle_event(Event::Quic(QuicEvent::DatagramReceived { data }), now);
                        self.dispatch_effects(effects, now);
                    }
                }
                quinn_proto::Event::Stream(QuicStreamEvent::Available { dir: direction }) => {
                    self.blocked_create_stream_directions.remove(&direction);

                    let effects = self.engine.handle_event(
                        Event::Quic(QuicEvent::MaxStreamsReceived {
                            is_unidirectional: direction == QuicDir::Uni,
                        }),
                        now,
                    );
                    self.dispatch_effects(effects, now);
                }
                quinn_proto::Event::Stream(QuicStreamEvent::Finished { id: stream_id }) => {
                    let effects = self.engine.handle_event(
                        Event::Quic(QuicEvent::StreamDataAcknowledged {
                            stream_id: StreamId::new(u64::from(stream_id)),
                        }),
                        now,
                    );
                    self.dispatch_effects(effects, now);
                }
                quinn_proto::Event::Stream(QuicStreamEvent::Opened { dir: direction }) => {
                    while let Some(stream_id) = self.quic.streams().accept(direction) {
                        let effects = self.engine.handle_event(
                            Event::Quic(QuicEvent::StreamReceived {
                                stream_id: StreamId::new(u64::from(stream_id)),
                            }),
                            now,
                        );
                        self.dispatch_effects(effects, now);
                    }
                }
                quinn_proto::Event::Stream(QuicStreamEvent::Readable { id: stream_id }) => {
                    if let Some(event) = self
                        .receive_stream_data(stream_id)
                        .or_else(|| self.receive_reset_stream(stream_id))
                    {
                        let effects = self.engine.handle_event(event.into(), now);
                        self.dispatch_effects(effects, now);
                    }
                }
                quinn_proto::Event::Stream(QuicStreamEvent::Stopped {
                    id: stream_id,
                    error_code,
                }) => {
                    self.send_buffers.remove(&stream_id);
                    let effects = self.engine.handle_event(
                        Event::Quic(QuicEvent::StopSendingReceived {
                            error_code: H3ErrorCode::new(error_code.into_inner()),
                            stream_id: StreamId::new(u64::from(stream_id)),
                        }),
                        now,
                    );
                    self.dispatch_effects(effects, now);
                }
                quinn_proto::Event::Stream(QuicStreamEvent::Writable { id: stream_id }) => {
                    self.flush_stream(stream_id);

                    if !self.send_buffers.contains_key(&stream_id)
                        && let Some(&sequence_number) =
                            self.blocked_stream_sequence_numbers.get(&stream_id)
                    {
                        self.unblocked_stream_ids.insert(sequence_number, stream_id);
                    }
                }
                _ => {}
            }
        }

        self.flush_blocked_stream_data(now);
    }

    pub(crate) fn quic_handle(&self) -> QuicConnectionHandle {
        self.quic_handle
    }

    fn dispatch_effects(&mut self, initial_effects: Vec<Effect>, now: Instant) {
        let mut event_queue = VecDeque::new();
        self.process_effects(initial_effects, &mut event_queue, now);

        while let Some(event) = event_queue.pop_front() {
            let effects = self.engine.handle_event(event.into(), now);
            self.process_effects(effects, &mut event_queue, now);
        }
    }

    fn flush_blocked_stream_data(&mut self, now: Instant) {
        while let Some((&sequence_number, &stream_id)) = self.unblocked_stream_ids.first_key_value()
        {
            let effects = self.engine.handle_event(
                Event::Quic(QuicEvent::StreamDataUnblocked {
                    stream_id: StreamId::new(u64::from(stream_id)),
                }),
                now,
            );
            self.dispatch_effects(effects, now);

            if self.unblocked_stream_ids.remove(&sequence_number).is_some() {
                self.blocked_stream_sequence_numbers.remove(&stream_id);
            } else if self.blocked_stream_sequence_numbers.get(&stream_id) == Some(&sequence_number)
            {
                return;
            }
        }
    }

    fn flush_stream(&mut self, stream_id: QuicStreamId) {
        let Some(buffer) = self.send_buffers.get_mut(&stream_id) else {
            return;
        };
        let mut stream = self.quic.send_stream(stream_id);

        while let Some(chunk) = buffer.chunks.front_mut() {
            match stream.write(chunk) {
                Err(QuicWriteError::Blocked) => {
                    return;
                }
                Err(QuicWriteError::ClosedStream | QuicWriteError::Stopped(_)) => {
                    self.send_buffers.remove(&stream_id);
                    return;
                }
                Ok(written) if written == chunk.len() => {
                    buffer.chunks.pop_front();
                }
                Ok(written) => {
                    chunk.advance(written);
                }
            }
        }

        if buffer.end_stream {
            stream.finish().ok();
        }
        self.send_buffers.remove(&stream_id);
    }

    fn process_effects(
        &mut self,
        effects: Vec<Effect>,
        event_queue: &mut VecDeque<QuicEvent>,
        now: Instant,
    ) {
        for effect in effects {
            match effect {
                Effect::Quic(effect) => self.process_quic_effect(effect, event_queue, now),
                Effect::Tls(effect) => self.process_tls_effect(effect),
                Effect::User(effect) => self.pending_effects.push_back(effect),
            }
        }
    }

    fn process_quic_effect(
        &mut self,
        effect: QuicEffect,
        event_queue: &mut VecDeque<QuicEvent>,
        now: Instant,
    ) {
        match effect {
            QuicEffect::CloseConnection {
                error_code,
                reason,
                timeout,
            } => {
                if self.quic.is_closed() {
                    return;
                }

                if let Some(timeout) = timeout {
                    self.pending_close = now.checked_add(timeout).map(|close_time| {
                        (
                            close_time,
                            QuicEffect::CloseConnection {
                                error_code,
                                reason,
                                timeout: None,
                            },
                        )
                    });
                    return;
                }

                let reason = reason.unwrap_or_default();
                self.pending_close = None;
                self.quic.close(
                    now,
                    QuicVarInt::try_from(error_code.value()).unwrap_or(QuicVarInt::MAX),
                    match &reason {
                        Cow::Borrowed(reason) => Bytes::from_static(reason.as_bytes()),
                        Cow::Owned(reason) => Bytes::from(reason.clone()),
                    },
                );

                let error = Arc::new(ConnectionError {
                    h3_error_code: Some(error_code),
                    quic_error_code: None,
                    reason: Some(reason),
                    termination: ConnectionTermination::LocalClose,
                });
                self.error = Some(Arc::clone(&error));

                event_queue.push_back(QuicEvent::ConnectionClosed { error });
            }
            QuicEffect::CreateStream {
                command_id,
                is_unidirectional,
                session_id,
            } => {
                let direction = if is_unidirectional {
                    QuicDir::Uni
                } else {
                    QuicDir::Bi
                };

                if !self.blocked_create_stream_directions.contains(&direction)
                    && let Some(stream_id) = self.quic.streams().open(direction)
                {
                    event_queue.push_back(QuicEvent::StreamCreated {
                        command_id,
                        is_unidirectional,
                        session_id,
                        stream_id: StreamId::new(u64::from(stream_id)),
                    });
                } else {
                    self.blocked_create_stream_directions.insert(direction);
                    event_queue.push_back(QuicEvent::StreamBlocked {
                        command_id,
                        is_unidirectional,
                        session_id,
                    });
                }
            }
            QuicEffect::GetMaxDatagramSize {
                command_id,
                header_length,
            } => {
                let max_size = self.quic.datagrams().max_size().unwrap_or_default();
                let max_datagram_size = cmp::min(max_size, self.max_send_buffered_datagram_size)
                    .saturating_sub(header_length);

                self.pending_effects.push_back(UserEffect::CompleteCommand {
                    command_id,
                    result: CommandResult::MaxDatagramSize(max_datagram_size as u64),
                });
            }
            QuicEffect::GetRemoteAddress { command_id } => {
                self.pending_effects.push_back(UserEffect::CompleteCommand {
                    command_id,
                    result: CommandResult::RemoteAddress(self.quic.remote_address()),
                });
            }
            QuicEffect::ReceiveResetStream { stream_id } => {
                let stream_id = quic_stream_id(stream_id);
                self.pending_reset_stream_ids.insert(stream_id);

                if let Some(event) = self.receive_reset_stream(stream_id) {
                    event_queue.push_back(event);
                }
            }
            QuicEffect::ReceiveStopSending { stream_id } => {
                if let Ok(Some(error_code)) =
                    self.quic.send_stream(quic_stream_id(stream_id)).stopped()
                {
                    event_queue.push_back(QuicEvent::StopSendingReceived {
                        error_code: H3ErrorCode::new(error_code.into_inner()),
                        stream_id,
                    });
                }
            }
            QuicEffect::ReceiveStreamData {
                max_size,
                stream_id,
            } => {
                let stream_id = quic_stream_id(stream_id);
                self.pending_receives.insert(stream_id, max_size);

                if let Some(event) = self.receive_stream_data(stream_id) {
                    event_queue.push_back(event);
                }
            }
            QuicEffect::ResetStream {
                error_code,
                stream_id,
            } => {
                let stream_id = quic_stream_id(stream_id);
                let error_code =
                    QuicVarInt::try_from(error_code.value()).unwrap_or(QuicVarInt::MAX);
                let mut stream = self.quic.send_stream(stream_id);

                stream.reset(error_code).ok();

                self.send_buffers.remove(&stream_id);

                if let Some(sequence_number) =
                    self.blocked_stream_sequence_numbers.remove(&stream_id)
                {
                    self.unblocked_stream_ids.remove(&sequence_number);
                }
            }
            QuicEffect::SendDatagram {
                command_id,
                header,
                payload,
            } => {
                let mut buffer = BytesMut::with_capacity(header.len() + payload.len());
                buffer.put(header);
                buffer.put(payload);

                let datagram_sent = match self.quic.datagrams().send(buffer.freeze(), false) {
                    Err(QuicSendDatagramError::Blocked(_)) => {
                        debug!(
                            "wt_datagram send exceeded command_id={command_id} expected=datagram_send_buffer_size"
                        );
                        false
                    }
                    Err(e) => {
                        debug!("wt_datagram send exceeded command_id={command_id} error={e:?}");
                        self.pending_effects.push_back(UserEffect::FailCommand {
                            command_id,
                            error: CommandError::Invalid,
                            reason: "wt_datagram send exceeded".into(),
                        });
                        return;
                    }
                    Ok(()) => true,
                };

                self.pending_effects.push_back(UserEffect::CompleteCommand {
                    command_id,
                    result: CommandResult::DatagramSent(datagram_sent),
                });
            }
            QuicEffect::SendStreamData {
                command_id,
                data,
                end_stream,
                stream_id,
            } => {
                let stream_id = quic_stream_id(stream_id);

                if command_id.is_some() {
                    event_queue.push_back(self.send_stream_data(stream_id, data, end_stream));
                    return;
                }

                let buffer = self.send_buffers.entry(stream_id).or_default();

                if !data.is_empty() {
                    buffer.chunks.push_back(data);
                }

                if end_stream {
                    buffer.end_stream = true;
                }

                self.flush_stream(stream_id);
            }
            QuicEffect::StopStream {
                error_code,
                stream_id,
            } => {
                let stream_id = quic_stream_id(stream_id);
                let error_code =
                    QuicVarInt::try_from(error_code.value()).unwrap_or(QuicVarInt::MAX);
                self.pending_receives.remove(&stream_id);
                self.pending_reset_stream_ids.remove(&stream_id);
                self.quic.recv_stream(stream_id).stop(error_code).ok();
            }
        }
    }

    fn process_tls_effect(&mut self, effect: TlsEffect) {
        match effect {
            TlsEffect::GetKeyingMaterial {
                command_id,
                context,
                label,
                length,
            } => {
                let mut buffer = vec![0u8; usize::from(length)];
                match self.quic.crypto_session().export_keying_material(
                    &mut buffer,
                    label.as_bytes(),
                    &context,
                ) {
                    Err(e) => {
                        debug!(
                            "tls_keying_material resolve invalid actual={length:?} command_id={command_id} error={e:?}"
                        );
                        self.pending_effects.push_back(UserEffect::FailCommand {
                            command_id,
                            error: CommandError::Invalid,
                            reason: "tls_keying_material resolve invalid".into(),
                        });
                    }
                    Ok(()) => {
                        self.pending_effects.push_back(UserEffect::CompleteCommand {
                            command_id,
                            result: CommandResult::KeyingMaterial(Bytes::from(buffer)),
                        });
                    }
                }
            }
            TlsEffect::GetPeerCertificates { command_id } => {
                let peer_certificates = self
                    .quic
                    .crypto_session()
                    .peer_identity()
                    .and_then(|peer_identity| {
                        peer_identity
                            .downcast::<Vec<CertificateDer<'static>>>()
                            .ok()
                    })
                    .map(|peer_certificates| {
                        peer_certificates
                            .iter()
                            .map(|certificate| Bytes::copy_from_slice(certificate))
                            .collect()
                    })
                    .unwrap_or_default();

                self.pending_effects.push_back(UserEffect::CompleteCommand {
                    command_id,
                    result: CommandResult::PeerCertificates(peer_certificates),
                });
            }
        }
    }

    fn receive_reset_stream(&mut self, stream_id: QuicStreamId) -> Option<QuicEvent> {
        if !self.pending_reset_stream_ids.contains(&stream_id) {
            return None;
        }

        let Ok(reset_error_code) = self.quic.recv_stream(stream_id).received_reset() else {
            self.pending_reset_stream_ids.remove(&stream_id);
            return None;
        };
        let error_code = H3ErrorCode::new(reset_error_code?.into_inner());

        self.pending_reset_stream_ids.remove(&stream_id);

        Some(QuicEvent::ResetStreamReceived {
            error_code,
            stream_id: StreamId::new(u64::from(stream_id)),
        })
    }

    fn receive_stream_data(&mut self, stream_id: QuicStreamId) -> Option<QuicEvent> {
        let max_size =
            usize::try_from(*self.pending_receives.get(&stream_id)?).unwrap_or(usize::MAX);

        let mut chunks = Vec::new();
        let mut data_length = 0;
        let mut stream_ended = false;
        let mut reset_error_code = None;

        let mut stream = self.quic.recv_stream(stream_id);
        let Ok(mut chunks_reader) = stream.read(true) else {
            self.pending_receives.remove(&stream_id);
            return None;
        };

        while data_length < max_size {
            match chunks_reader.next(max_size - data_length) {
                Err(QuicReadError::Blocked) => {
                    break;
                }
                Err(QuicReadError::Reset(error_code)) => {
                    reset_error_code = Some(H3ErrorCode::new(error_code.into_inner()));
                    break;
                }
                Ok(None) => {
                    stream_ended = true;
                    break;
                }
                Ok(Some(chunk)) => {
                    data_length += chunk.bytes.len();
                    chunks.push(chunk.bytes);
                }
            }
        }

        let _transmit = chunks_reader.finalize();

        if let Some(error_code) = reset_error_code {
            self.pending_receives.remove(&stream_id);
            self.pending_reset_stream_ids.remove(&stream_id);

            return Some(QuicEvent::ResetStreamReceived {
                error_code,
                stream_id: StreamId::new(u64::from(stream_id)),
            });
        }

        if data_length == 0 && !stream_ended {
            return None;
        }

        self.pending_receives.remove(&stream_id);
        if stream_ended {
            self.pending_reset_stream_ids.remove(&stream_id);
        }

        let data = if chunks.len() == 1 {
            chunks.pop().unwrap_or_default()
        } else {
            let mut buffer = BytesMut::with_capacity(data_length);
            for chunk in chunks {
                buffer.put(chunk);
            }
            buffer.freeze()
        };

        Some(QuicEvent::StreamDataReceived {
            data,
            stream_ended,
            stream_id: StreamId::new(u64::from(stream_id)),
        })
    }

    fn send_stream_data(
        &mut self,
        stream_id: QuicStreamId,
        mut data: Bytes,
        end_stream: bool,
    ) -> QuicEvent {
        let data_length = data.len();
        let is_blocked = self.send_buffers.contains_key(&stream_id);
        let mut stream = self.quic.send_stream(stream_id);

        while !is_blocked
            && !data.is_empty()
            && let Ok(written) = stream.write(&data)
        {
            data.advance(written);
        }

        let sequence_number = self
            .blocked_stream_sequence_numbers
            .get(&stream_id)
            .copied();

        if let Some(sequence_number) = sequence_number {
            self.unblocked_stream_ids.remove(&sequence_number);
        }

        if is_blocked || !data.is_empty() {
            if sequence_number.is_none() || data.len() < data_length {
                self.blocked_stream_sequence_numbers
                    .insert(stream_id, self.next_blocked_stream_sequence_number);
                self.next_blocked_stream_sequence_number += 1;
            }

            return QuicEvent::StreamDataBlocked {
                stream_id: StreamId::new(u64::from(stream_id)),
                unsent_length: data.len(),
            };
        }

        self.blocked_stream_sequence_numbers.remove(&stream_id);

        if end_stream {
            stream.finish().ok();
        }

        QuicEvent::StreamDataSent {
            stream_id: StreamId::new(u64::from(stream_id)),
        }
    }
}

#[derive(Debug, Default)]
struct SendBuffer {
    chunks: VecDeque<Bytes>,
    end_stream: bool,
}

fn connection_error(error: QuicConnectionError) -> ConnectionError {
    let (h3_error_code, quic_error_code, reason, termination) = match error {
        QuicConnectionError::ApplicationClosed(close) => (
            Some(H3ErrorCode::new(close.error_code.into_inner())),
            None,
            Some(String::from_utf8_lossy(&close.reason).into_owned().into()),
            ConnectionTermination::PeerClose,
        ),
        QuicConnectionError::CidsExhausted | QuicConnectionError::LocallyClosed => {
            (None, None, None, ConnectionTermination::LocalClose)
        }
        QuicConnectionError::ConnectionClosed(close) => (
            None,
            Some(QuicErrorCode::new(u64::from(close.error_code))),
            Some(String::from_utf8_lossy(&close.reason).into_owned().into()),
            ConnectionTermination::PeerClose,
        ),
        QuicConnectionError::Reset => (None, None, None, ConnectionTermination::StatelessReset),
        QuicConnectionError::TimedOut => (None, None, None, ConnectionTermination::IdleTimeout),
        QuicConnectionError::TransportError(e) => (
            None,
            Some(QuicErrorCode::new(u64::from(e.code))),
            Some(e.reason.into()),
            ConnectionTermination::LocalClose,
        ),
        QuicConnectionError::VersionMismatch => {
            (None, None, None, ConnectionTermination::VersionNegotiation)
        }
    };

    ConnectionError {
        h3_error_code,
        quic_error_code,
        reason,
        termination,
    }
}

fn quic_stream_id(stream_id: StreamId) -> QuicStreamId {
    let stream_id = stream_id.value();
    let initiator = if (stream_id & QUIC_STREAM_INITIATOR_MASK) == 0 {
        QuicSide::Client
    } else {
        QuicSide::Server
    };
    let direction = if (stream_id & QUIC_STREAM_DIRECTION_MASK) == 0 {
        QuicDir::Bi
    } else {
        QuicDir::Uni
    };

    QuicStreamId::new(initiator, direction, stream_id / QUIC_STREAM_TYPE_COUNT)
}

#[cfg(test)]
mod tests;
