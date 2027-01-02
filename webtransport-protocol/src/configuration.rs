//! Protocol configuration.

use std::error::Error;
use std::fmt;
use std::time::Duration;

use crate::constants::{QUIC_VARINT_LIMIT, WT_STREAMS_LIMIT};

const H3_FIELD_SECTION_SIZE_LIMIT: u64 = 16 * 1024 * 1024;

/// Protocol configuration of a connection.
#[derive(Clone, Copy, Debug)]
pub struct Configuration {
    pub(crate) close_timeout: Duration,
    pub(crate) initial_max_data: u64,
    pub(crate) initial_max_streams_bidi: u64,
    pub(crate) initial_max_streams_uni: u64,
    pub(crate) max_capsule_size: u64,
    pub(crate) max_field_section_size: u64,
    pub(crate) max_pending_datagrams: u64,
    pub(crate) max_pending_streams: u64,
    pub(crate) max_sessions: u64,
    pub(crate) pending_datagram_ttl: Option<Duration>,
    pub(crate) session_receive_window: u64,
}

impl Configuration {
    /// Sets the time a closing connection waits for its sessions to end.
    pub fn set_close_timeout(&mut self, close_timeout: Duration) -> Result<(), ConfigurationError> {
        if close_timeout.is_zero() {
            return Err(ConfigurationError::new("close_timeout"));
        }

        self.close_timeout = close_timeout;

        Ok(())
    }

    /// Sets the initial stream data limit of a session.
    pub fn set_initial_max_data(
        &mut self,
        initial_max_data: u64,
    ) -> Result<(), ConfigurationError> {
        if initial_max_data > QUIC_VARINT_LIMIT {
            return Err(ConfigurationError::new("initial_max_data"));
        }

        self.initial_max_data = initial_max_data;

        Ok(())
    }

    /// Sets the initial bidirectional stream limit of a session.
    pub fn set_initial_max_streams_bidi(
        &mut self,
        initial_max_streams_bidi: u64,
    ) -> Result<(), ConfigurationError> {
        if initial_max_streams_bidi > WT_STREAMS_LIMIT {
            return Err(ConfigurationError::new("initial_max_streams_bidi"));
        }

        self.initial_max_streams_bidi = initial_max_streams_bidi;

        Ok(())
    }

    /// Sets the initial unidirectional stream limit of a session.
    pub fn set_initial_max_streams_uni(
        &mut self,
        initial_max_streams_uni: u64,
    ) -> Result<(), ConfigurationError> {
        if initial_max_streams_uni > WT_STREAMS_LIMIT {
            return Err(ConfigurationError::new("initial_max_streams_uni"));
        }

        self.initial_max_streams_uni = initial_max_streams_uni;

        Ok(())
    }

    /// Sets the maximum size of a received capsule.
    pub fn set_max_capsule_size(
        &mut self,
        max_capsule_size: u64,
    ) -> Result<(), ConfigurationError> {
        if max_capsule_size == 0 {
            return Err(ConfigurationError::new("max_capsule_size"));
        }

        self.max_capsule_size = max_capsule_size;

        Ok(())
    }

    /// Sets the maximum size of a received field section.
    pub fn set_max_field_section_size(
        &mut self,
        max_field_section_size: u64,
    ) -> Result<(), ConfigurationError> {
        if !(1..=H3_FIELD_SECTION_SIZE_LIMIT).contains(&max_field_section_size) {
            return Err(ConfigurationError::new("max_field_section_size"));
        }

        self.max_field_section_size = max_field_section_size;

        Ok(())
    }

    /// Sets the number of unread datagrams a session keeps.
    pub fn set_max_pending_datagrams(
        &mut self,
        max_pending_datagrams: u64,
    ) -> Result<(), ConfigurationError> {
        if max_pending_datagrams == 0 {
            return Err(ConfigurationError::new("max_pending_datagrams"));
        }

        self.max_pending_datagrams = max_pending_datagrams;

        Ok(())
    }

    /// Sets the number of streams a session keeps before it is established.
    pub fn set_max_pending_streams(
        &mut self,
        max_pending_streams: u64,
    ) -> Result<(), ConfigurationError> {
        if max_pending_streams == 0 {
            return Err(ConfigurationError::new("max_pending_streams"));
        }

        self.max_pending_streams = max_pending_streams;

        Ok(())
    }

    /// Sets the number of concurrent sessions.
    pub fn set_max_sessions(&mut self, max_sessions: u64) -> Result<(), ConfigurationError> {
        if max_sessions == 0 {
            return Err(ConfigurationError::new("max_sessions"));
        }

        self.max_sessions = max_sessions;

        Ok(())
    }

    /// Sets the time an unread datagram is kept, or none to keep it indefinitely.
    pub fn set_pending_datagram_ttl(
        &mut self,
        pending_datagram_ttl: Option<Duration>,
    ) -> Result<(), ConfigurationError> {
        if pending_datagram_ttl.is_some_and(|pending_datagram_ttl| pending_datagram_ttl.is_zero()) {
            return Err(ConfigurationError::new("pending_datagram_ttl"));
        }

        self.pending_datagram_ttl = pending_datagram_ttl;

        Ok(())
    }

    /// Sets the stream data window a session keeps open to the peer.
    pub fn set_session_receive_window(
        &mut self,
        session_receive_window: u64,
    ) -> Result<(), ConfigurationError> {
        if !(1..=QUIC_VARINT_LIMIT).contains(&session_receive_window) {
            return Err(ConfigurationError::new("session_receive_window"));
        }

        self.session_receive_window = session_receive_window;

        Ok(())
    }
}

impl Default for Configuration {
    fn default() -> Self {
        Self {
            close_timeout: Duration::from_secs(5),
            initial_max_data: 4 * 1024 * 1024,
            initial_max_streams_bidi: 10,
            initial_max_streams_uni: 10,
            max_capsule_size: 65536,
            max_field_section_size: 65536,
            max_pending_datagrams: 100,
            max_pending_streams: 10,
            max_sessions: 10,
            pending_datagram_ttl: None,
            session_receive_window: 4 * 1024 * 1024,
        }
    }
}

/// Error of a configuration value outside its valid range.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConfigurationError {
    name: &'static str,
}

impl ConfigurationError {
    /// Creates the error of the named item.
    pub const fn new(name: &'static str) -> Self {
        Self { name }
    }

    /// Returns the name of the rejected item.
    pub fn name(&self) -> &'static str {
        self.name
    }
}

impl fmt::Display for ConfigurationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} validate invalid", self.name)
    }
}

impl Error for ConfigurationError {}

/// Protocol configuration of early events on a server connection.
#[derive(Clone, Copy, Debug)]
pub struct EarlyEventConfiguration {
    pub(crate) early_event_ttl: Duration,
    pub(crate) max_connection_early_events: u64,
    pub(crate) max_session_early_events: u64,
}

impl EarlyEventConfiguration {
    /// Returns the time an early event is kept.
    pub fn early_event_ttl(&self) -> Duration {
        self.early_event_ttl
    }

    /// Sets the time an early event is kept.
    pub fn set_early_event_ttl(
        &mut self,
        early_event_ttl: Duration,
    ) -> Result<(), ConfigurationError> {
        if early_event_ttl.is_zero() {
            return Err(ConfigurationError::new("early_event_ttl"));
        }

        self.early_event_ttl = early_event_ttl;

        Ok(())
    }

    /// Sets the number of early events a connection keeps.
    pub fn set_max_connection_early_events(
        &mut self,
        max_connection_early_events: u64,
    ) -> Result<(), ConfigurationError> {
        if max_connection_early_events == 0 {
            return Err(ConfigurationError::new("max_connection_early_events"));
        }

        self.max_connection_early_events = max_connection_early_events;

        Ok(())
    }

    /// Sets the number of early events a connection keeps for one session.
    pub fn set_max_session_early_events(
        &mut self,
        max_session_early_events: u64,
    ) -> Result<(), ConfigurationError> {
        if max_session_early_events == 0 {
            return Err(ConfigurationError::new("max_session_early_events"));
        }

        self.max_session_early_events = max_session_early_events;

        Ok(())
    }
}

impl Default for EarlyEventConfiguration {
    fn default() -> Self {
        Self {
            early_event_ttl: Duration::from_secs(5),
            max_connection_early_events: 1000,
            max_session_early_events: 100,
        }
    }
}

#[cfg(test)]
mod tests;
