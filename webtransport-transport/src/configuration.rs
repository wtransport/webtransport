//! Transport configuration.

use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use webtransport_protocol::ConfigurationError;
use webtransport_protocol::constants::{
    H3_MIN_STREAM_DATA_UNI_LIMIT, H3_MIN_UNIDIRECTIONAL_STREAM_COUNT, QUIC_VARINT_LIMIT,
    WT_SESSION_CONNECT_STREAM_COUNT, WT_STREAMS_LIMIT,
};

use crate::constants::{
    QUIC_MIN_UDP_PAYLOAD_SIZE_LIMIT, QUIC_UDP_PAYLOAD_SIZE_LIMIT, SHA256_DIGEST_SIZE,
    UDP_IPV4_PAYLOAD_SIZE_LIMIT,
};

const HAPPY_EYEBALLS_MAX_CONNECTION_ATTEMPT_DELAY: Duration = Duration::from_secs(2);
const HAPPY_EYEBALLS_MIN_CONNECTION_ATTEMPT_DELAY: Duration = Duration::from_millis(100);

/// How a server verifies the certificate of a client.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ClientCertificateVerification {
    /// Request no certificate.
    Disabled,
    /// Verify a presented certificate against the given CA certificates.
    Optional(Vec<Vec<u8>>),
    /// Require a certificate and verify it against the given CA certificates.
    Required(Vec<Vec<u8>>),
}

/// Transport configuration of a client endpoint.
#[derive(Debug)]
pub struct ClientConfiguration {
    pub(crate) client_certificate: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
    pub(crate) connection_attempt_delay: Duration,
    pub(crate) keep_alive_interval: Option<Duration>,
    pub(crate) server_certificate_verification: ServerCertificateVerification,
}

impl ClientConfiguration {
    /// Sets the certificate chain and private key the client presents.
    pub fn set_client_certificate(
        &mut self,
        certificates: Vec<Vec<u8>>,
        private_key: Vec<u8>,
    ) -> Result<(), ConfigurationError> {
        self.client_certificate = Some(parse_certificate(
            certificates,
            private_key,
            "client_certificate",
        )?);

        Ok(())
    }

    /// Sets the delay between connection attempts to successive addresses.
    pub fn set_connection_attempt_delay(
        &mut self,
        connection_attempt_delay: Duration,
    ) -> Result<(), ConfigurationError> {
        if !(HAPPY_EYEBALLS_MIN_CONNECTION_ATTEMPT_DELAY
            ..=HAPPY_EYEBALLS_MAX_CONNECTION_ATTEMPT_DELAY)
            .contains(&connection_attempt_delay)
        {
            return Err(ConfigurationError::new("connection_attempt_delay"));
        }

        self.connection_attempt_delay = connection_attempt_delay;

        Ok(())
    }

    /// Sets the interval of keep-alive packets, or none to send none.
    pub fn set_keep_alive_interval(
        &mut self,
        keep_alive_interval: Option<Duration>,
    ) -> Result<(), ConfigurationError> {
        if keep_alive_interval.is_some_and(|keep_alive_interval| keep_alive_interval.is_zero()) {
            return Err(ConfigurationError::new("keep_alive_interval"));
        }

        self.keep_alive_interval = keep_alive_interval;

        Ok(())
    }

    /// Sets how the client verifies the certificate of a server.
    pub fn set_server_certificate_verification(
        &mut self,
        server_certificate_verification: ServerCertificateVerification,
    ) -> Result<(), ConfigurationError> {
        if let ServerCertificateVerification::Hashes(server_certificate_hashes) =
            &server_certificate_verification
            && server_certificate_hashes.is_empty()
        {
            return Err(ConfigurationError::new("server_certificate_verification"));
        }

        self.server_certificate_verification = server_certificate_verification;

        Ok(())
    }
}

impl Default for ClientConfiguration {
    fn default() -> Self {
        Self {
            client_certificate: None,
            connection_attempt_delay: Duration::from_millis(250),
            keep_alive_interval: Some(Duration::from_secs(30)),
            server_certificate_verification: ServerCertificateVerification::NativeRoots,
        }
    }
}

/// Transport configuration of an endpoint.
#[derive(Clone, Copy, Debug)]
pub struct Configuration {
    pub(crate) congestion_control_algorithm: CongestionControlAlgorithm,
    pub(crate) connection_receive_window: u64,
    pub(crate) connection_send_window: u64,
    pub(crate) datagram_send_buffer_size: u64,
    pub(crate) initial_rtt: Duration,
    pub(crate) max_connections: u64,
    pub(crate) max_idle_timeout: Duration,
    pub(crate) max_send_udp_payload_size: u64,
    pub(crate) max_streams_bidi: u64,
    pub(crate) max_streams_uni: u64,
    pub(crate) max_udp_payload_size: u64,
    pub(crate) stream_receive_window: u64,
}

impl Configuration {
    /// Sets the congestion control algorithm.
    pub fn set_congestion_control_algorithm(
        &mut self,
        congestion_control_algorithm: CongestionControlAlgorithm,
    ) {
        self.congestion_control_algorithm = congestion_control_algorithm;
    }

    /// Sets the data window a connection keeps open to the peer.
    pub fn set_connection_receive_window(
        &mut self,
        connection_receive_window: u64,
    ) -> Result<(), ConfigurationError> {
        if !(1..=QUIC_VARINT_LIMIT).contains(&connection_receive_window) {
            return Err(ConfigurationError::new("connection_receive_window"));
        }

        self.connection_receive_window = connection_receive_window;

        Ok(())
    }

    /// Sets the amount of unacknowledged data a connection buffers for sending.
    pub fn set_connection_send_window(
        &mut self,
        connection_send_window: u64,
    ) -> Result<(), ConfigurationError> {
        if connection_send_window == 0 {
            return Err(ConfigurationError::new("connection_send_window"));
        }

        self.connection_send_window = connection_send_window;

        Ok(())
    }

    /// Sets the amount of datagram data a connection buffers for sending.
    pub fn set_datagram_send_buffer_size(
        &mut self,
        datagram_send_buffer_size: u64,
    ) -> Result<(), ConfigurationError> {
        if datagram_send_buffer_size == 0 {
            return Err(ConfigurationError::new("datagram_send_buffer_size"));
        }

        self.datagram_send_buffer_size = datagram_send_buffer_size;

        Ok(())
    }

    /// Sets the round-trip time assumed before the first measurement.
    pub fn set_initial_rtt(&mut self, initial_rtt: Duration) -> Result<(), ConfigurationError> {
        if initial_rtt.is_zero() {
            return Err(ConfigurationError::new("initial_rtt"));
        }

        self.initial_rtt = initial_rtt;

        Ok(())
    }

    /// Sets the number of connections an endpoint holds.
    pub fn set_max_connections(&mut self, max_connections: u64) -> Result<(), ConfigurationError> {
        if max_connections == 0 {
            return Err(ConfigurationError::new("max_connections"));
        }

        self.max_connections = max_connections;

        Ok(())
    }

    /// Sets the time after which an idle connection terminates.
    pub fn set_max_idle_timeout(
        &mut self,
        max_idle_timeout: Duration,
    ) -> Result<(), ConfigurationError> {
        if max_idle_timeout.is_zero()
            || max_idle_timeout.as_millis() > u128::from(QUIC_VARINT_LIMIT)
        {
            return Err(ConfigurationError::new("max_idle_timeout"));
        }

        self.max_idle_timeout = max_idle_timeout;

        Ok(())
    }

    /// Sets the largest UDP payload a connection sends.
    pub fn set_max_send_udp_payload_size(
        &mut self,
        max_send_udp_payload_size: u64,
    ) -> Result<(), ConfigurationError> {
        if !(QUIC_MIN_UDP_PAYLOAD_SIZE_LIMIT..=UDP_IPV4_PAYLOAD_SIZE_LIMIT)
            .contains(&max_send_udp_payload_size)
        {
            return Err(ConfigurationError::new("max_send_udp_payload_size"));
        }

        self.max_send_udp_payload_size = max_send_udp_payload_size;

        Ok(())
    }

    /// Sets the number of bidirectional streams the peer may have open.
    pub fn set_max_streams_bidi(
        &mut self,
        max_streams_bidi: u64,
    ) -> Result<(), ConfigurationError> {
        if !(WT_SESSION_CONNECT_STREAM_COUNT..=WT_STREAMS_LIMIT).contains(&max_streams_bidi) {
            return Err(ConfigurationError::new("max_streams_bidi"));
        }

        self.max_streams_bidi = max_streams_bidi;

        Ok(())
    }

    /// Sets the number of unidirectional streams the peer may have open.
    pub fn set_max_streams_uni(&mut self, max_streams_uni: u64) -> Result<(), ConfigurationError> {
        if !(H3_MIN_UNIDIRECTIONAL_STREAM_COUNT..=WT_STREAMS_LIMIT).contains(&max_streams_uni) {
            return Err(ConfigurationError::new("max_streams_uni"));
        }

        self.max_streams_uni = max_streams_uni;

        Ok(())
    }

    /// Sets the largest UDP payload an endpoint accepts.
    pub fn set_max_udp_payload_size(
        &mut self,
        max_udp_payload_size: u64,
    ) -> Result<(), ConfigurationError> {
        if !(QUIC_MIN_UDP_PAYLOAD_SIZE_LIMIT..=QUIC_UDP_PAYLOAD_SIZE_LIMIT)
            .contains(&max_udp_payload_size)
        {
            return Err(ConfigurationError::new("max_udp_payload_size"));
        }

        self.max_udp_payload_size = max_udp_payload_size;

        Ok(())
    }

    /// Sets the data window a stream keeps open to the peer.
    pub fn set_stream_receive_window(
        &mut self,
        stream_receive_window: u64,
    ) -> Result<(), ConfigurationError> {
        if !(H3_MIN_STREAM_DATA_UNI_LIMIT..=QUIC_VARINT_LIMIT).contains(&stream_receive_window) {
            return Err(ConfigurationError::new("stream_receive_window"));
        }

        self.stream_receive_window = stream_receive_window;

        Ok(())
    }
}

impl Default for Configuration {
    fn default() -> Self {
        Self {
            congestion_control_algorithm: CongestionControlAlgorithm::Cubic,
            connection_receive_window: 16 * 1024 * 1024,
            connection_send_window: 16 * 1024 * 1024,
            datagram_send_buffer_size: 128 * 1024,
            initial_rtt: Duration::from_millis(333),
            max_connections: 100,
            max_idle_timeout: Duration::from_secs(60),
            max_send_udp_payload_size: 1452,
            max_streams_bidi: 100,
            max_streams_uni: 100,
            max_udp_payload_size: 1472,
            stream_receive_window: 1024 * 1024,
        }
    }
}

/// Congestion control algorithm of a connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CongestionControlAlgorithm {
    /// BBR.
    Bbr,
    /// CUBIC.
    Cubic,
    /// Reno.
    Reno,
}

/// How a client verifies the certificate of a server.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ServerCertificateVerification {
    /// Accept any certificate.
    Disabled,
    /// Accept a certificate whose SHA-256 digest is one of the given digests.
    Hashes(Vec<[u8; SHA256_DIGEST_SIZE]>),
    /// Verify against the root certificates of the platform.
    NativeRoots,
    /// Verify against the given CA certificates.
    Roots(Vec<Vec<u8>>),
}

/// Transport configuration of a server endpoint.
#[derive(Debug)]
pub struct ServerConfiguration {
    pub(crate) client_certificate_verification: ClientCertificateVerification,
    pub(crate) server_certificate: (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>),
}

impl ServerConfiguration {
    /// Creates the configuration with the certificate chain and private key the server presents.
    pub fn new(
        certificates: Vec<Vec<u8>>,
        private_key: Vec<u8>,
    ) -> Result<Self, ConfigurationError> {
        Ok(Self {
            client_certificate_verification: ClientCertificateVerification::Disabled,
            server_certificate: parse_certificate(certificates, private_key, "server_certificate")?,
        })
    }

    /// Sets how the server verifies the certificate of a client.
    pub fn set_client_certificate_verification(
        &mut self,
        client_certificate_verification: ClientCertificateVerification,
    ) {
        self.client_certificate_verification = client_certificate_verification;
    }
}

fn parse_certificate(
    certificates: Vec<Vec<u8>>,
    private_key: Vec<u8>,
    name: &'static str,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), ConfigurationError> {
    if certificates.is_empty() {
        return Err(ConfigurationError::new(name));
    }

    let certificates = certificates.into_iter().map(CertificateDer::from).collect();
    let Ok(private_key) = PrivateKeyDer::try_from(private_key) else {
        return Err(ConfigurationError::new(name));
    };

    Ok((certificates, private_key))
}

#[cfg(test)]
mod tests;
