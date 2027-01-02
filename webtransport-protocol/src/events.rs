//! Protocol event and effect definitions.

use std::borrow::Cow;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;

use crate::types::{
    ApplicationErrorCode, CommandError, CommandId, CommandResult, ConnectionError, H3Capsule,
    H3ErrorCode, H3Settings, Headers, SessionError, SessionId, StreamDirection, StreamId,
};

/// Event a connection emits.
#[derive(Clone, Debug)]
pub enum ConnectionEvent {
    /// The connection terminated.
    Closed {
        /// Termination record of the connection.
        error: Arc<ConnectionError>,
    },
    /// The connection was established.
    Established,
    /// The peer raised the bidirectional stream limit.
    MaxStreamsBidiUpdated,
    /// The peer raised the unidirectional stream limit.
    MaxStreamsUniUpdated,
}

/// Effect the engine hands out.
#[derive(Clone, Debug)]
pub enum Effect {
    /// Effect for the QUIC implementation.
    Quic(QuicEffect),
    /// Effect for the TLS implementation.
    Tls(TlsEffect),
    /// Effect for the user.
    User(UserEffect),
}

impl From<QuicEffect> for Effect {
    fn from(effect: QuicEffect) -> Self {
        Self::Quic(effect)
    }
}

impl From<TlsEffect> for Effect {
    fn from(effect: TlsEffect) -> Self {
        Self::Tls(effect)
    }
}

impl From<UserEffect> for Effect {
    fn from(effect: UserEffect) -> Self {
        Self::User(effect)
    }
}

/// Event the engine handles.
#[derive(Clone, Debug)]
pub enum Event {
    /// Event from the owner of the engine.
    Internal(InternalEvent),
    /// Event from the QUIC implementation.
    Quic(QuicEvent),
    /// Event from the user.
    User(UserEvent),
}

impl From<InternalEvent> for Event {
    fn from(event: InternalEvent) -> Self {
        Self::Internal(event)
    }
}

impl From<QuicEvent> for Event {
    fn from(event: QuicEvent) -> Self {
        Self::Quic(event)
    }
}

impl From<UserEvent> for Event {
    fn from(event: UserEvent) -> Self {
        Self::User(event)
    }
}

/// Event from the owner of the engine.
#[derive(Clone, Copy, Debug)]
pub enum InternalEvent {
    /// Close the connection without an error.
    CloseConnection,
    /// Discard early events that outlived their time to live.
    PruneEarlyEvents,
}

/// Effect for the QUIC implementation.
#[derive(Clone, Debug)]
pub enum QuicEffect {
    /// Close the connection.
    CloseConnection {
        /// Error code of the close.
        error_code: H3ErrorCode,
        /// Reason phrase.
        reason: Option<Cow<'static, str>>,
        /// Time to wait before closing, or none to close at once.
        timeout: Option<Duration>,
    },
    /// Create a stream.
    CreateStream {
        /// Command the stream is created for.
        command_id: Option<CommandId>,
        /// Whether the stream is unidirectional.
        is_unidirectional: bool,
        /// Session the stream is created for.
        session_id: Option<SessionId>,
    },
    /// Report the maximum datagram size.
    GetMaxDatagramSize {
        /// Command identifier.
        command_id: CommandId,
        /// Length of the datagram header.
        header_length: usize,
    },
    /// Report the remote address.
    GetRemoteAddress {
        /// Command identifier.
        command_id: CommandId,
    },
    /// Report a stream reset by the peer.
    ReceiveResetStream {
        /// Stream identifier.
        stream_id: StreamId,
    },
    /// Report a stop-sending request by the peer.
    ReceiveStopSending {
        /// Stream identifier.
        stream_id: StreamId,
    },
    /// Report received stream data.
    ReceiveStreamData {
        /// Maximum length of the data.
        max_size: u64,
        /// Stream identifier.
        stream_id: StreamId,
    },
    /// Reset a stream.
    ResetStream {
        /// Error code of the reset.
        error_code: H3ErrorCode,
        /// Stream identifier.
        stream_id: StreamId,
    },
    /// Send a datagram.
    SendDatagram {
        /// Command identifier.
        command_id: CommandId,
        /// Datagram header.
        header: Bytes,
        /// Datagram payload.
        payload: Bytes,
    },
    /// Send stream data.
    SendStreamData {
        /// Command the data is sent for.
        command_id: Option<CommandId>,
        /// Data to send.
        data: Bytes,
        /// Whether the data ends the stream.
        end_stream: bool,
        /// Stream identifier.
        stream_id: StreamId,
    },
    /// Ask the peer to stop sending on a stream.
    StopStream {
        /// Error code of the request.
        error_code: H3ErrorCode,
        /// Stream identifier.
        stream_id: StreamId,
    },
}

/// Event from the QUIC implementation.
#[derive(Clone, Debug)]
pub enum QuicEvent {
    /// The connection terminated.
    ConnectionClosed {
        /// Termination record of the connection.
        error: Arc<ConnectionError>,
    },
    /// The handshake completed.
    ConnectionEstablished {
        /// Whether the peer sent the `max_datagram_frame_size` transport parameter.
        max_datagram_frame_size_received: bool,
    },
    /// A datagram was received.
    DatagramReceived {
        /// Datagram contents.
        data: Bytes,
    },
    /// The peer raised a stream limit.
    MaxStreamsReceived {
        /// Whether the limit applies to unidirectional streams.
        is_unidirectional: bool,
    },
    /// The peer reset a stream.
    ResetStreamReceived {
        /// Error code of the reset.
        error_code: H3ErrorCode,
        /// Stream identifier.
        stream_id: StreamId,
    },
    /// The peer asked to stop sending on a stream.
    StopSendingReceived {
        /// Error code of the request.
        error_code: H3ErrorCode,
        /// Stream identifier.
        stream_id: StreamId,
    },
    /// A stream could not be created within the stream limit.
    StreamBlocked {
        /// Command the stream was created for.
        command_id: Option<CommandId>,
        /// Whether the stream is unidirectional.
        is_unidirectional: bool,
        /// Session the stream was created for.
        session_id: Option<SessionId>,
    },
    /// A stream was created.
    StreamCreated {
        /// Command the stream was created for.
        command_id: Option<CommandId>,
        /// Whether the stream is unidirectional.
        is_unidirectional: bool,
        /// Session the stream was created for.
        session_id: Option<SessionId>,
        /// Stream identifier.
        stream_id: StreamId,
    },
    /// The peer acknowledged all data of a stream.
    StreamDataAcknowledged {
        /// Stream identifier.
        stream_id: StreamId,
    },
    /// Stream data could not be sent in full.
    StreamDataBlocked {
        /// Stream identifier.
        stream_id: StreamId,
        /// Length of the data left unsent.
        unsent_length: usize,
    },
    /// Stream data was received.
    StreamDataReceived {
        /// Received data.
        data: Bytes,
        /// Whether the stream ended.
        stream_ended: bool,
        /// Stream identifier.
        stream_id: StreamId,
    },
    /// Stream data was sent in full.
    StreamDataSent {
        /// Stream identifier.
        stream_id: StreamId,
    },
    /// A blocked stream can send again.
    StreamDataUnblocked {
        /// Stream identifier.
        stream_id: StreamId,
    },
    /// The peer opened a stream.
    StreamReceived {
        /// Stream identifier.
        stream_id: StreamId,
    },
}

/// Event a session emits.
#[derive(Clone, Debug)]
pub enum SessionEvent {
    /// The session terminated.
    Closed {
        /// Termination record of the connection, when it ended the session.
        connection_error: Option<Arc<ConnectionError>>,
        /// Termination record of the session.
        error: Arc<SessionError>,
    },
    /// The peer is blocked by the stream data limit.
    DataBlocked,
    /// The session is draining.
    Draining,
    /// The peer raised the stream data limit.
    MaxDataUpdated {
        /// Peer stream data limit.
        peer_max_data: u64,
    },
    /// The peer raised the bidirectional stream limit.
    MaxStreamsBidiUpdated {
        /// Peer bidirectional stream limit.
        peer_max_streams_bidi: u64,
    },
    /// The peer raised the unidirectional stream limit.
    MaxStreamsUniUpdated {
        /// Peer unidirectional stream limit.
        peer_max_streams_uni: u64,
    },
    /// The session request was sent.
    Pending {
        /// Request headers.
        headers: Headers,
        /// Request path.
        path: String,
        /// Subprotocols offered.
        wt_available_protocols: Option<Vec<String>>,
    },
    /// The session was established.
    Ready {
        /// Response headers.
        response_headers: Headers,
        /// Response status code.
        status_code: u16,
        /// Subprotocol selected.
        wt_protocol: Option<String>,
    },
    /// A session request was received.
    RequestReceived {
        /// Request headers.
        headers: Headers,
        /// Request path.
        path: String,
        /// Subprotocols offered.
        wt_available_protocols: Option<Vec<String>>,
    },
    /// The peer is blocked by the bidirectional stream limit.
    StreamsBlockedBidi,
    /// The peer is blocked by the unidirectional stream limit.
    StreamsBlockedUni,
}

/// Event a stream emits.
#[derive(Clone, Debug)]
pub enum StreamEvent {
    /// The peer acknowledged all data.
    AllDataCommitted,
    /// The stream terminated.
    Closed {
        /// Error that failed reads.
        receive_error: Option<CommandError>,
        /// Error that failed writes.
        send_error: Option<CommandError>,
    },
    /// The stream was opened.
    Opened {
        /// Stream direction.
        direction: StreamDirection,
        /// Whether the peer initiated the stream.
        is_peer_initiated: bool,
        /// Session identifier.
        session_id: SessionId,
    },
    /// The peer reset the stream.
    ResetReceived {
        /// Application error code.
        error_code: Option<ApplicationErrorCode>,
    },
    /// The peer asked to stop sending.
    StopSendingReceived {
        /// Application error code.
        error_code: Option<ApplicationErrorCode>,
    },
}

/// Effect for the TLS implementation.
#[derive(Clone, Debug)]
pub enum TlsEffect {
    /// Export keying material.
    GetKeyingMaterial {
        /// Command identifier.
        command_id: CommandId,
        /// Exporter context.
        context: Bytes,
        /// Exporter label.
        label: String,
        /// Length of the keying material.
        length: u16,
    },
    /// Report the peer certificate chain.
    GetPeerCertificates {
        /// Command identifier.
        command_id: CommandId,
    },
}

/// Effect for the user.
#[derive(Clone, Debug)]
pub enum UserEffect {
    /// Complete a command.
    CompleteCommand {
        /// Command identifier.
        command_id: CommandId,
        /// Result of the command.
        result: CommandResult,
    },
    /// Emit a connection event.
    EmitConnectionEvent {
        /// Event to emit.
        event: ConnectionEvent,
    },
    /// Emit a session event.
    EmitSessionEvent {
        /// Event to emit.
        event: SessionEvent,
        /// Session identifier.
        session_id: SessionId,
    },
    /// Emit a stream event.
    EmitStreamEvent {
        /// Event to emit.
        event: StreamEvent,
        /// Stream identifier.
        stream_id: StreamId,
    },
    /// Fail a command.
    FailCommand {
        /// Command identifier.
        command_id: CommandId,
        /// Error of the command.
        error: CommandError,
        /// Reason phrase.
        reason: Cow<'static, str>,
    },
    /// Return a command whose target no longer exists.
    ReturnCommand {
        /// Command identifier.
        command_id: CommandId,
    },
}

/// Event from the user.
#[derive(Clone, Debug)]
pub enum UserEvent {
    /// Accept a session request.
    AcceptSession {
        /// Command identifier.
        command_id: CommandId,
        /// Response headers.
        headers: Headers,
        /// Session identifier.
        session_id: SessionId,
        /// Subprotocol to select.
        wt_protocol: Option<String>,
    },
    /// Cancel a command that creates a session.
    CancelCreateSessionCommand {
        /// Identifier of the command to cancel.
        command_id: CommandId,
    },
    /// Cancel a command that creates a stream.
    CancelCreateStreamCommand {
        /// Identifier of the command to cancel.
        command_id: CommandId,
        /// Session identifier.
        session_id: SessionId,
    },
    /// Close the connection.
    CloseConnection {
        /// Command identifier.
        command_id: CommandId,
        /// Error code of the close.
        error_code: H3ErrorCode,
        /// Reason phrase.
        reason: Option<Cow<'static, str>>,
    },
    /// Close a session.
    CloseSession {
        /// Command identifier.
        command_id: CommandId,
        /// Application error code.
        error_code: ApplicationErrorCode,
        /// Reason phrase.
        reason: Option<Cow<'static, str>>,
        /// Session identifier.
        session_id: SessionId,
    },
    /// Create a session.
    CreateSession {
        /// Command identifier.
        command_id: CommandId,
        /// Request headers.
        headers: Headers,
        /// Request path.
        path: String,
        /// Subprotocols to offer.
        wt_available_protocols: Option<Vec<String>>,
    },
    /// Create a stream.
    CreateStream {
        /// Command identifier.
        command_id: CommandId,
        /// Whether the stream is unidirectional.
        is_unidirectional: bool,
        /// Session identifier.
        session_id: SessionId,
    },
    /// Drain the connection.
    DrainConnection {
        /// Command identifier.
        command_id: CommandId,
    },
    /// Drain a session.
    DrainSession {
        /// Command identifier.
        command_id: CommandId,
        /// Session identifier.
        session_id: SessionId,
    },
    /// Get the connection diagnostics.
    GetConnectionDiagnostics {
        /// Command identifier.
        command_id: CommandId,
    },
    /// Export keying material.
    GetKeyingMaterial {
        /// Command identifier.
        command_id: CommandId,
        /// Exporter context.
        context: Bytes,
        /// Exporter label.
        label: String,
        /// Length of the keying material.
        length: u16,
        /// Session identifier.
        session_id: SessionId,
    },
    /// Get the maximum datagram size.
    GetMaxDatagramSize {
        /// Command identifier.
        command_id: CommandId,
        /// Session identifier.
        session_id: SessionId,
    },
    /// Get the peer certificate chain.
    GetPeerCertificates {
        /// Command identifier.
        command_id: CommandId,
    },
    /// Get the remote address.
    GetRemoteAddress {
        /// Command identifier.
        command_id: CommandId,
    },
    /// Get the diagnostics of a session.
    GetSessionDiagnostics {
        /// Command identifier.
        command_id: CommandId,
        /// Session identifier.
        session_id: SessionId,
    },
    /// Get the diagnostics of a stream.
    GetStreamDiagnostics {
        /// Command identifier.
        command_id: CommandId,
        /// Stream identifier.
        stream_id: StreamId,
    },
    /// Read a datagram.
    ReadDatagram {
        /// Command identifier.
        command_id: CommandId,
        /// Session identifier.
        session_id: SessionId,
    },
    /// Read stream data.
    ReadStream {
        /// Command identifier.
        command_id: CommandId,
        /// Maximum length of the data.
        max_size: u64,
        /// Stream identifier.
        stream_id: StreamId,
    },
    /// Reject a session request.
    RejectSession {
        /// Command identifier.
        command_id: CommandId,
        /// Response headers.
        headers: Headers,
        /// Session identifier.
        session_id: SessionId,
        /// Response status code.
        status_code: u16,
    },
    /// Reset a stream.
    ResetStream {
        /// Command identifier.
        command_id: CommandId,
        /// Application error code.
        error_code: ApplicationErrorCode,
        /// Stream identifier.
        stream_id: StreamId,
    },
    /// Send a datagram.
    SendDatagram {
        /// Command identifier.
        command_id: CommandId,
        /// Datagram contents.
        data: Bytes,
        /// Session identifier.
        session_id: SessionId,
    },
    /// Ask the peer to stop sending on a stream.
    StopStream {
        /// Command identifier.
        command_id: CommandId,
        /// Application error code.
        error_code: ApplicationErrorCode,
        /// Stream identifier.
        stream_id: StreamId,
    },
    /// Write stream data.
    WriteStream {
        /// Command identifier.
        command_id: CommandId,
        /// Data to write.
        data: Bytes,
        /// Whether the data ends the stream.
        end_stream: bool,
        /// Stream identifier.
        stream_id: StreamId,
    },
}

impl UserEvent {
    /// Returns the identifier of the command this event dispatches.
    pub fn dispatched_command_id(&self) -> Option<CommandId> {
        match self {
            Self::AcceptSession { command_id, .. }
            | Self::CloseConnection { command_id, .. }
            | Self::CloseSession { command_id, .. }
            | Self::CreateSession { command_id, .. }
            | Self::CreateStream { command_id, .. }
            | Self::DrainConnection { command_id }
            | Self::DrainSession { command_id, .. }
            | Self::GetConnectionDiagnostics { command_id }
            | Self::GetKeyingMaterial { command_id, .. }
            | Self::GetMaxDatagramSize { command_id, .. }
            | Self::GetPeerCertificates { command_id }
            | Self::GetRemoteAddress { command_id }
            | Self::GetSessionDiagnostics { command_id, .. }
            | Self::GetStreamDiagnostics { command_id, .. }
            | Self::ReadDatagram { command_id, .. }
            | Self::ReadStream { command_id, .. }
            | Self::RejectSession { command_id, .. }
            | Self::ResetStream { command_id, .. }
            | Self::SendDatagram { command_id, .. }
            | Self::StopStream { command_id, .. }
            | Self::WriteStream { command_id, .. } => Some(*command_id),
            Self::CancelCreateSessionCommand { .. } | Self::CancelCreateStreamCommand { .. } => {
                None
            }
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) enum H3Effect {
    CloseRequestStream {
        stream_id: StreamId,
    },
    CreateRequestStream {
        command_id: CommandId,
    },
    CreateWebTransportStream {
        command_id: CommandId,
        is_unidirectional: bool,
        session_id: SessionId,
    },
    GetMaxDatagramSize {
        command_id: CommandId,
        session_id: SessionId,
    },
    ReceiveCapsule {
        stream_id: StreamId,
    },
    ResetRequestStream {
        error_code: H3ErrorCode,
        stream_id: StreamId,
    },
    SendCapsule {
        capsule: H3Capsule,
        end_stream: bool,
        stream_id: StreamId,
    },
    SendDatagram {
        command_id: CommandId,
        data: Bytes,
        session_id: SessionId,
    },
    SendGoaway,
    SendHeaders {
        end_stream: bool,
        headers: Headers,
        stream_id: StreamId,
    },
    StopRequestStream {
        error_code: H3ErrorCode,
        stream_id: StreamId,
    },
}

#[derive(Clone, Debug)]
pub(crate) enum H3Event {
    CapsuleReceived {
        capsule: H3Capsule,
        stream_id: StreamId,
    },
    DatagramReceived {
        data: Bytes,
        session_id: SessionId,
    },
    GoawayReceived,
    HeadersReceived {
        headers: Headers,
        stream_id: StreamId,
    },
    RequestStreamBlocked {
        command_id: CommandId,
    },
    RequestStreamClosed {
        error_code: Option<H3ErrorCode>,
        stream_id: StreamId,
    },
    RequestStreamCreated {
        command_id: CommandId,
        stream_id: StreamId,
    },
    RequestStreamRejected {
        stream_id: StreamId,
    },
    ResetStreamReceived {
        error_code: H3ErrorCode,
        stream_id: StreamId,
    },
    SettingsReceived {
        settings: H3Settings,
    },
    StopSendingReceived {
        error_code: H3ErrorCode,
        stream_id: StreamId,
    },
    WebTransportStreamBlocked {
        command_id: CommandId,
        is_unidirectional: bool,
        session_id: SessionId,
    },
    WebTransportStreamCreated {
        command_id: CommandId,
        is_unidirectional: bool,
        session_id: SessionId,
        stream_id: StreamId,
    },
    WebTransportStreamReceived {
        session_id: SessionId,
        stream_id: StreamId,
    },
}

#[cfg(test)]
mod tests;
