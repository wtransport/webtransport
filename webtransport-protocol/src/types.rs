//! Protocol types.

use std::borrow::Cow;
use std::error::Error;
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;

/// HTTP field list in wire order.
pub type Headers = Vec<(Bytes, Bytes)>;

macro_rules! integer_type {
    ($(#[$attribute:meta])* $name:ident($value:ty)) => {
        $(#[$attribute])*
        #[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
        pub struct $name(pub(crate) $value);

        impl $name {
            /// Creates the value from its integer.
            pub const fn new(value: $value) -> Self {
                Self(value)
            }

            /// Returns the integer.
            pub const fn value(self) -> $value {
                self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Debug::fmt(&self.0, formatter)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(&self.0, formatter)
            }
        }

        impl fmt::LowerHex for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::LowerHex::fmt(&self.0, formatter)
            }
        }
    };
}

integer_type! {
    /// WebTransport application error code.
    ApplicationErrorCode(u32)
}

integer_type! {
    /// Identifier the caller assigns to a command.
    CommandId(u64)
}

integer_type! {
    /// HTTP/3 error code.
    H3ErrorCode(u64)
}

integer_type! {
    /// QUIC transport error code.
    QuicErrorCode(u64)
}

integer_type! {
    /// WebTransport session identifier.
    SessionId(u64)
}

integer_type! {
    /// QUIC stream identifier.
    StreamId(u64)
}

impl From<SessionId> for StreamId {
    fn from(session_id: SessionId) -> Self {
        Self(session_id.0)
    }
}

/// Reason a command failed.
#[derive(Clone, Debug)]
pub enum CommandError {
    /// The command was cancelled.
    Cancelled,
    /// The connection terminated.
    ConnectionTerminated {
        /// Termination record of the connection.
        error: Option<Arc<ConnectionError>>,
    },
    /// The command was invalid.
    Invalid,
    /// The session terminated.
    SessionTerminated {
        /// Termination record of the session.
        error: Option<Arc<SessionError>>,
    },
    /// The stream terminated.
    StreamTerminated {
        /// Application error code of the termination.
        error_code: Option<ApplicationErrorCode>,
    },
}

impl fmt::Display for CommandError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Cancelled => "command cancelled",
            Self::ConnectionTerminated { .. } => "connection terminated",
            Self::Invalid => "command invalid",
            Self::SessionTerminated { .. } => "session terminated",
            Self::StreamTerminated { .. } => "stream terminated",
        })
    }
}

impl Error for CommandError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ConnectionTerminated { error: Some(error) } => Some(error.as_ref()),
            Self::SessionTerminated { error: Some(error) } => Some(error.as_ref()),
            _ => None,
        }
    }
}

/// Result of a completed command.
#[allow(
    variant_size_differences,
    reason = "Optimized layout: 32B zero-copy hot-path vs 8B boxed cold-path."
)]
#[derive(Clone, Debug)]
pub enum CommandResult {
    /// Connection diagnostics.
    ConnectionDiagnostics(Box<ConnectionDiagnostics>),
    /// Received datagram.
    Datagram(Bytes),
    /// Whether the datagram was sent.
    DatagramSent(bool),
    /// Exported keying material.
    KeyingMaterial(Bytes),
    /// Maximum datagram size.
    MaxDatagramSize(u64),
    /// No value.
    None,
    /// Peer certificate chain.
    PeerCertificates(Vec<Bytes>),
    /// Remote address.
    RemoteAddress(SocketAddr),
    /// Session diagnostics.
    SessionDiagnostics(Box<SessionDiagnostics>),
    /// Identifier of the created session.
    SessionId(SessionId),
    /// Data read from a stream.
    StreamData(Bytes),
    /// Stream diagnostics.
    StreamDiagnostics(Box<StreamDiagnostics>),
    /// Identifier of the created stream.
    StreamId(StreamId),
}

/// Connection state snapshot.
#[derive(Clone, Debug)]
pub struct ConnectionDiagnostics {
    /// Time the connection was established.
    pub connected_at: Option<Instant>,
    /// Termination record.
    pub error: Option<Arc<ConnectionError>>,
    /// Whether the local endpoint is the client.
    pub is_client: bool,
    /// Whether a GOAWAY frame was sent.
    pub local_goaway_sent: bool,
    /// Peer `SETTINGS_ENABLE_CONNECT_PROTOCOL` value.
    pub peer_enable_connect_protocol: u64,
    /// Whether a GOAWAY frame was received.
    pub peer_goaway_received: bool,
    /// Peer `SETTINGS_H3_DATAGRAM` value.
    pub peer_h3_datagram: u64,
    /// Peer `SETTINGS_WT_INITIAL_MAX_DATA` value.
    pub peer_initial_max_data: u64,
    /// Peer `SETTINGS_WT_INITIAL_MAX_STREAMS_BIDI` value.
    pub peer_initial_max_streams_bidi: u64,
    /// Peer `SETTINGS_WT_INITIAL_MAX_STREAMS_UNI` value.
    pub peer_initial_max_streams_uni: u64,
    /// Whether the peer sent the `max_datagram_frame_size` transport parameter.
    pub peer_max_datagram_frame_size_received: bool,
    /// Peer `SETTINGS_MAX_FIELD_SECTION_SIZE` value.
    pub peer_max_field_section_size: Option<u64>,
    /// Whether the peer SETTINGS frame was received.
    pub peer_settings_received: bool,
    /// Peer `SETTINGS_WT_ENABLED` value.
    pub peer_wt_enabled: u64,
    /// Connection state.
    pub state: ConnectionState,
}

/// Termination record of a connection.
#[derive(Debug)]
pub struct ConnectionError {
    /// HTTP/3 error code.
    pub h3_error_code: Option<H3ErrorCode>,
    /// QUIC transport error code.
    pub quic_error_code: Option<QuicErrorCode>,
    /// Reason phrase.
    pub reason: Option<Cow<'static, str>>,
    /// How the connection terminated.
    pub termination: ConnectionTermination,
}

impl fmt::Display for ConnectionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("connection terminated")
    }
}

impl Error for ConnectionError {}

/// Connection state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectionState {
    /// The connection terminated.
    Closed,
    /// The connection is closing.
    Closing,
    /// The connection is established.
    Connected,
    /// The handshake completed and the peer settings are awaited.
    Connecting,
    /// The handshake is in progress.
    Handshaking,
}

/// How a connection terminated.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectionTermination {
    /// The idle timeout expired.
    IdleTimeout,
    /// The local endpoint closed the connection.
    LocalClose,
    /// The peer closed the connection.
    PeerClose,
    /// A stateless reset was received.
    StatelessReset,
    /// Version negotiation failed.
    VersionNegotiation,
}

/// Session state snapshot.
#[derive(Clone, Debug)]
pub struct SessionDiagnostics {
    /// Time the session was created.
    pub created_at: Instant,
    /// Stream data consumed by the application.
    pub data_consumed: u64,
    /// Stream data received.
    pub data_received: u64,
    /// Stream data sent.
    pub data_sent: u64,
    /// Whether flow control was negotiated.
    pub flow_control_negotiated: bool,
    /// Request headers.
    pub headers: Headers,
    /// Whether the local endpoint is the client.
    pub is_client: bool,
    /// Local stream data limit.
    pub local_max_data: u64,
    /// Local bidirectional stream limit.
    pub local_max_streams_bidi: u64,
    /// Local unidirectional stream limit.
    pub local_max_streams_uni: u64,
    /// Bidirectional streams opened locally.
    pub local_streams_bidi_opened: u64,
    /// Unidirectional streams opened locally.
    pub local_streams_uni_opened: u64,
    /// Request path.
    pub path: String,
    /// Peer stream data limit.
    pub peer_max_data: u64,
    /// Peer bidirectional stream limit.
    pub peer_max_streams_bidi: u64,
    /// Peer unidirectional stream limit.
    pub peer_max_streams_uni: u64,
    /// Peer-initiated bidirectional streams closed.
    pub peer_streams_bidi_closed: u64,
    /// Peer-initiated bidirectional streams opened.
    pub peer_streams_bidi_opened: u64,
    /// Peer-initiated unidirectional streams closed.
    pub peer_streams_uni_closed: u64,
    /// Peer-initiated unidirectional streams opened.
    pub peer_streams_uni_opened: u64,
    /// Time the session was established.
    pub ready_at: Option<Instant>,
    /// Response headers.
    pub response_headers: Option<Headers>,
    /// Session identifier.
    pub session_id: SessionId,
    /// Session state.
    pub state: SessionState,
    /// Response status code.
    pub status_code: Option<u16>,
    /// Subprotocols the client offered.
    pub wt_available_protocols: Option<Vec<String>>,
    /// Subprotocol the server selected.
    pub wt_protocol: Option<String>,
}

/// Termination record of a session.
#[derive(Debug)]
pub struct SessionError {
    /// Application error code.
    pub error_code: Option<ApplicationErrorCode>,
    /// Reason phrase.
    pub reason: Option<String>,
    /// Response headers of a rejected session.
    pub response_headers: Option<Headers>,
    /// Response status code of a rejected session.
    pub status_code: Option<u16>,
}

impl fmt::Display for SessionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("session terminated")
    }
}

impl Error for SessionError {}

/// Session state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionState {
    /// The session terminated.
    Closed,
    /// The session is closing.
    Closing,
    /// The session is established.
    Connected,
    /// The session awaits its response.
    Connecting,
    /// The session is draining.
    Draining,
}

/// Stream state snapshot.
#[derive(Clone, Debug)]
pub struct StreamDiagnostics {
    /// Time the stream was created.
    pub created_at: Instant,
    /// Stream direction.
    pub direction: StreamDirection,
    /// Whether the peer initiated the stream.
    pub is_peer_initiated: bool,
    /// Error that fails further reads.
    pub receive_error: Option<CommandError>,
    /// Receive state.
    pub receive_state: Option<StreamReceiveState>,
    /// Error that fails further writes.
    pub send_error: Option<CommandError>,
    /// Send state.
    pub send_state: Option<StreamSendState>,
    /// Session identifier.
    pub session_id: SessionId,
    /// Stream identifier.
    pub stream_id: StreamId,
}

/// Stream direction as seen by the local endpoint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamDirection {
    /// The stream carries data both ways.
    Bidirectional,
    /// The stream only receives.
    ReceiveOnly,
    /// The stream only sends.
    SendOnly,
}

/// Receive state of a stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamReceiveState {
    /// All data was read.
    DataRead,
    /// All data was received.
    DataReceived,
    /// Data is being received.
    Receive,
    /// The receive side was aborted.
    ResetRead,
}

/// Send state of a stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamSendState {
    /// The peer acknowledged all data.
    DataReceived,
    /// All data was sent.
    DataSent,
    /// Data can be sent.
    Ready,
    /// The send side was aborted.
    ResetSent,
}

#[derive(Clone, Debug)]
pub(crate) enum H3Capsule {
    CloseSession {
        error_code: ApplicationErrorCode,
        reason: String,
    },
    DataBlocked {
        max_data: u64,
    },
    DrainSession,
    MaxData {
        max_data: u64,
    },
    MaxStreams {
        is_unidirectional: bool,
        max_streams: u64,
    },
    StreamsBlocked {
        is_unidirectional: bool,
        max_streams: u64,
    },
}

#[derive(Clone, Debug, Default)]
pub(crate) struct H3Settings {
    pub(crate) enable_connect_protocol: Option<u64>,
    pub(crate) h3_datagram: Option<u64>,
    pub(crate) max_field_section_size: Option<u64>,
    pub(crate) qpack_blocked_streams: Option<u64>,
    pub(crate) qpack_max_table_capacity: Option<u64>,
    pub(crate) wt_enabled: Option<u64>,
    pub(crate) wt_initial_max_data: Option<u64>,
    pub(crate) wt_initial_max_streams_bidi: Option<u64>,
    pub(crate) wt_initial_max_streams_uni: Option<u64>,
}

#[cfg(test)]
mod tests;
