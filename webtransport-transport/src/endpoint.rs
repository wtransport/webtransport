//! QUIC endpoint manager.

use std::borrow::Cow;
use std::collections::VecDeque;
use std::fmt;
use std::io::{self, Error, ErrorKind};
use std::iter;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use quinn_proto::congestion::{
    BbrConfig as QuicBbrConfig, CubicConfig as QuicCubicConfig, NewRenoConfig as QuicNewRenoConfig,
};
use quinn_proto::crypto::rustls::{
    QuicClientConfig as QuicCryptoClientConfig, QuicServerConfig as QuicCryptoServerConfig,
};
use quinn_proto::{
    ClientConfig as QuicClientConfig, ConnectError as QuicConnectError,
    Connection as QuicConnection, ConnectionHandle as QuicConnectionHandle,
    DatagramEvent as QuicDatagramEvent, EcnCodepoint as QuicEcnCodepoint, Endpoint as QuicEndpoint,
    EndpointConfig as QuicEndpointConfig, IdleTimeout as QuicIdleTimeout,
    MtuDiscoveryConfig as QuicMtuDiscoveryConfig, ServerConfig as QuicServerConfig,
    Transmit as QuicTransmit, TransportConfig as QuicTransportConfig, VarInt as QuicVarInt,
};
use rustc_hash::FxHashMap;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::CertificateDer;
use rustls::server::WebPkiClientVerifier;
use rustls::version::TLS13;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use tracing::{debug, debug_span};
use webpki_roots::TLS_SERVER_ROOTS;
use webtransport_protocol::constants::H3_ALPN_PROTOCOL_ID;
use webtransport_protocol::{
    CommandError, CommandId, Configuration as ProtocolConfiguration, ConnectionError,
    EarlyEventConfiguration, Engine, InternalEvent, UserEffect, UserEvent,
};

use crate::certificate::{NoCertificateVerification, ServerCertificateHashVerification};
use crate::configuration::{
    ClientCertificateVerification, ClientConfiguration, Configuration, CongestionControlAlgorithm,
    ServerCertificateVerification, ServerConfiguration,
};
use crate::connection::Connection;

static NATIVE_ROOT_CERTIFICATES: LazyLock<RootCertStore> = LazyLock::new(|| {
    let mut store = RootCertStore::empty();
    let native_certificates = rustls_native_certs::load_native_certs();
    let mut valid_count = 0;

    for certificate in native_certificates.certs {
        if store.add(certificate).is_ok() {
            valid_count += 1;
        }
    }

    if valid_count == 0 {
        store.extend(TLS_SERVER_ROOTS.iter().cloned());
    }

    store
});

/// Identifier of a connection within its endpoint.
#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ConnectionHandle(u64);

impl ConnectionHandle {
    /// Creates the value from its integer.
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Returns the integer.
    pub const fn value(self) -> u64 {
        self.0
    }
}

impl fmt::Debug for ConnectionHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, formatter)
    }
}

impl fmt::Display for ConnectionHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, formatter)
    }
}

/// Explicit congestion notification codepoint of a UDP datagram.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EcnCodepoint {
    /// Congestion experienced.
    Ce,
    /// ECN-capable transport, codepoint 0.
    Ect0,
    /// ECN-capable transport, codepoint 1.
    Ect1,
}

/// Output of an endpoint.
#[derive(Debug)]
pub enum Effect {
    /// Complete a create-connection command.
    CompleteCommand {
        /// Command identifier.
        command_id: CommandId,
        /// Handle of the established connection.
        handle: ConnectionHandle,
    },
    /// Fail a create-connection command.
    FailCommand {
        /// Command identifier.
        command_id: CommandId,
        /// Error of the failure.
        error: CommandError,
        /// Reason phrase.
        reason: Cow<'static, str>,
    },
    /// Create the counterpart of a new connection.
    SpawnConnection {
        /// Handle of the connection.
        handle: ConnectionHandle,
    },
    /// Carry out the effects of a connection.
    User {
        /// Effects for the user.
        effects: Vec<UserEffect>,
        /// Handle of the connection.
        handle: ConnectionHandle,
    },
}

/// QUIC endpoint and its connections.
#[derive(Debug)]
pub struct Endpoint {
    client_configuration: Option<(QuicClientConfig, Duration)>,
    configuration: Configuration,
    connections: FxHashMap<ConnectionHandle, Connection>,
    create_connection_commands: FxHashMap<CommandId, CreateConnectionCommand>,
    early_event_configuration: Option<EarlyEventConfiguration>,
    effects: VecDeque<Effect>,
    handles: FxHashMap<QuicConnectionHandle, ConnectionHandle>,
    handles_workspace: Vec<ConnectionHandle>,
    is_shutdown: bool,
    local_addresses: Vec<SocketAddr>,
    next_command_sequence_number: u64,
    next_handle: u64,
    protocol_configuration: ProtocolConfiguration,
    quic: QuicEndpoint,
    transmit_workspace: Vec<u8>,
}

impl Endpoint {
    /// Creates a client endpoint.
    pub fn client(
        protocol_configuration: &ProtocolConfiguration,
        configuration: &Configuration,
        client_configuration: &ClientConfiguration,
        local_addresses: Vec<SocketAddr>,
        may_fragment: bool,
    ) -> io::Result<Self> {
        let connection_attempt_delay = client_configuration.connection_attempt_delay;
        let client_configuration = build_client_configuration(configuration, client_configuration)?;
        let endpoint_configuration = build_endpoint_configuration(configuration)?;
        let quic = QuicEndpoint::new(Arc::new(endpoint_configuration), None, !may_fragment, None);

        Ok(Self {
            client_configuration: Some((client_configuration, connection_attempt_delay)),
            configuration: *configuration,
            connections: FxHashMap::default(),
            create_connection_commands: FxHashMap::default(),
            early_event_configuration: None,
            effects: VecDeque::new(),
            handles: FxHashMap::default(),
            handles_workspace: Vec::new(),
            is_shutdown: false,
            local_addresses,
            next_command_sequence_number: 0,
            next_handle: 0,
            protocol_configuration: *protocol_configuration,
            quic,
            transmit_workspace: Vec::new(),
        })
    }

    /// Creates a server endpoint.
    pub fn server(
        protocol_configuration: &ProtocolConfiguration,
        early_event_configuration: &EarlyEventConfiguration,
        configuration: &Configuration,
        server_configuration: &ServerConfiguration,
        local_addresses: Vec<SocketAddr>,
        may_fragment: bool,
    ) -> io::Result<Self> {
        let server_configuration = build_server_configuration(configuration, server_configuration)?;
        let endpoint_configuration = build_endpoint_configuration(configuration)?;
        let quic = QuicEndpoint::new(
            Arc::new(endpoint_configuration),
            Some(Arc::new(server_configuration)),
            !may_fragment,
            None,
        );

        Ok(Self {
            client_configuration: None,
            configuration: *configuration,
            connections: FxHashMap::default(),
            create_connection_commands: FxHashMap::default(),
            early_event_configuration: Some(*early_event_configuration),
            effects: VecDeque::new(),
            handles: FxHashMap::default(),
            handles_workspace: Vec::new(),
            is_shutdown: false,
            local_addresses,
            next_command_sequence_number: 0,
            next_handle: 0,
            protocol_configuration: *protocol_configuration,
            quic,
            transmit_workspace: Vec::new(),
        })
    }

    /// Handles a received UDP datagram and returns a response to send at once.
    pub fn handle_datagram(
        &mut self,
        remote_address: SocketAddr,
        local_ip: Option<IpAddr>,
        ecn: Option<EcnCodepoint>,
        data: BytesMut,
        now: Instant,
    ) -> Option<Transmit> {
        self.transmit_workspace.clear();

        match self.quic.handle(
            now,
            remote_address,
            local_ip,
            ecn.map(quic_ecn_codepoint),
            data,
            &mut self.transmit_workspace,
        ) {
            None => None,
            Some(QuicDatagramEvent::ConnectionEvent(quic_handle, event)) => {
                let handle = *self.handles.get(&quic_handle)?;
                let connection = self.connections.get_mut(&handle)?;

                connection.handle_quic_connection_event(event);
                self.flush_connection(handle, now);

                None
            }
            Some(QuicDatagramEvent::NewConnection(incoming)) => {
                let early_event_configuration = match self.early_event_configuration {
                    Some(early_event_configuration) if !self.is_shutdown => {
                        early_event_configuration
                    }
                    _ => {
                        debug!("quic_endpoint validate failed");
                        let transmit = self.quic.refuse(incoming, &mut self.transmit_workspace);

                        return Some(Transmit::new(&transmit));
                    }
                };

                if self.connections.len() as u64 >= self.configuration.max_connections {
                    debug!(
                        "wt_connection validate exceeded actual={:?} expected=max_connections limit={:?}",
                        self.connections.len(),
                        self.configuration.max_connections
                    );
                    let transmit = self.quic.refuse(incoming, &mut self.transmit_workspace);

                    return Some(Transmit::new(&transmit));
                }

                match self
                    .quic
                    .accept(incoming, now, &mut self.transmit_workspace, None)
                {
                    Err(e) => {
                        debug!(
                            "wt_connection create failed actual={remote_address:?} error={:?}",
                            e.cause
                        );
                        e.response.as_ref().map(Transmit::new)
                    }
                    Ok((quic_handle, quic_connection)) => {
                        let engine = Engine::server(
                            &self.protocol_configuration,
                            &early_event_configuration,
                            self.configuration.max_streams_bidi,
                            rand::random(),
                        );
                        let handle = self.spawn_connection(
                            quic_handle,
                            quic_connection,
                            engine,
                            Some(early_event_configuration.early_event_ttl()),
                            now,
                        );
                        self.flush_connection(handle, now);

                        None
                    }
                }
            }
            Some(QuicDatagramEvent::Response(transmit)) => Some(Transmit::new(&transmit)),
        }
    }

    /// Handles an event.
    pub fn handle_event(&mut self, event: Event, now: Instant) {
        match event {
            Event::CancelCreateConnectionCommand { command_id } => {
                self.cancel_create_connection_command(command_id, now);
            }
            Event::CreateConnection {
                authority,
                command_id,
                remote_addresses,
                server_name,
            } => {
                self.create_connection(command_id, authority, remote_addresses, server_name, now);
            }
            Event::Shutdown => self.shutdown(now),
            Event::User { event, handle } => self.handle_user_event(handle, event, now),
        }
    }

    /// Handles the timeouts that expired.
    pub fn handle_timeout(&mut self, now: Instant) {
        let mut handles: Vec<ConnectionHandle> = self
            .connections
            .iter_mut()
            .filter_map(|(handle, connection)| {
                connection
                    .poll_timeout()
                    .is_some_and(|timeout| now >= timeout)
                    .then_some(*handle)
            })
            .collect();
        handles.sort_unstable();

        for handle in handles {
            let Some(connection) = self.connections.get_mut(&handle) else {
                continue;
            };

            let _entered =
                debug_span!(parent: None, "connection", connection_handle = handle.value())
                    .entered();
            connection.handle_timeout(now);
            self.flush_connection(handle, now);
        }

        if !self.create_connection_commands.is_empty()
            && let Some((configuration, connection_attempt_delay)) =
                self.client_configuration.clone()
        {
            let mut commands: Vec<(CommandId, CreateConnectionCommand)> = self
                .create_connection_commands
                .extract_if(|_, command| {
                    !command.remote_addresses.is_empty() && now >= command.next_attempt_time
                })
                .collect();
            commands.sort_unstable_by_key(|(_, command)| command.sequence_number);

            for (command_id, command) in commands {
                self.start_connection_attempt(
                    command_id,
                    command,
                    &configuration,
                    connection_attempt_delay,
                    now,
                );
            }
        }
    }

    /// Returns whether the endpoint holds a connection.
    pub fn has_connections(&self) -> bool {
        !self.connections.is_empty()
    }

    /// Returns whether the endpoint was shut down.
    pub fn is_shutdown(&self) -> bool {
        self.is_shutdown
    }

    /// Returns the local addresses of the endpoint.
    pub fn local_addresses(&self) -> &[SocketAddr] {
        &self.local_addresses
    }

    /// Returns the next effect.
    pub fn poll_effect(&mut self) -> Option<Effect> {
        self.effects.pop_front()
    }

    /// Returns the time of the next timeout.
    pub fn poll_timeout(&mut self) -> Option<Instant> {
        let mut earliest: Option<Instant> = None;

        self.handles_workspace.clear();
        self.handles_workspace
            .extend(self.connections.keys().copied());
        self.handles_workspace.sort_unstable();

        for handle in &self.handles_workspace {
            if let Some(timeout) = self
                .connections
                .get_mut(handle)
                .and_then(Connection::poll_timeout)
            {
                earliest = Some(
                    earliest.map_or(timeout, |earliest_timeout| earliest_timeout.min(timeout)),
                );
            }
        }

        self.create_connection_commands
            .values()
            .filter(|command| !command.remote_addresses.is_empty())
            .map(|command| command.next_attempt_time)
            .chain(earliest)
            .min()
    }

    /// Returns the next UDP datagrams to send, written to the transmit workspace.
    pub fn poll_transmit(&mut self, max_datagrams: usize, now: Instant) -> Option<Transmit> {
        let mut drained_handles = Vec::new();

        self.transmit_workspace.clear();

        self.handles_workspace.clear();
        self.handles_workspace
            .extend(self.connections.keys().copied());
        self.handles_workspace.sort_unstable();

        for handle in &self.handles_workspace {
            let Some(connection) = self.connections.get_mut(handle) else {
                continue;
            };

            if let Some(transmit) =
                connection.poll_transmit(&mut self.transmit_workspace, max_datagrams, now)
            {
                return Some(Transmit::new(&transmit));
            }

            if connection.is_drained() {
                drained_handles.push(*handle);
            }
        }

        for handle in drained_handles {
            self.flush_connection(handle, now);
        }

        None
    }

    /// Returns the contents of the UDP datagrams last returned.
    pub fn transmit_workspace(&self) -> &[u8] {
        &self.transmit_workspace
    }

    fn cancel_create_connection_command(&mut self, command_id: CommandId, now: Instant) {
        let Some(command) = self.create_connection_commands.remove(&command_id) else {
            return;
        };

        debug!("wt_connection establish failed command_id={command_id}");
        self.effects.push_back(Effect::FailCommand {
            command_id,
            error: CommandError::Cancelled,
            reason: "wt_connection establish failed".into(),
        });

        for handle in command.attempt_handles {
            self.close_connection(handle, now);
        }
    }

    fn close_connection(&mut self, handle: ConnectionHandle, now: Instant) {
        let Some(connection) = self.connections.get_mut(&handle) else {
            return;
        };

        let _entered =
            debug_span!(parent: None, "connection", connection_handle = handle.value()).entered();
        connection.handle_event(InternalEvent::CloseConnection.into(), now);
        self.flush_connection(handle, now);
    }

    fn create_connection(
        &mut self,
        command_id: CommandId,
        authority: String,
        mut remote_addresses: Vec<SocketAddr>,
        server_name: String,
        now: Instant,
    ) {
        let Some((configuration, connection_attempt_delay)) = self.client_configuration.clone()
        else {
            debug!("quic_endpoint validate invalid command_id={command_id}");
            self.effects.push_back(Effect::FailCommand {
                command_id,
                error: CommandError::Invalid,
                reason: "quic_endpoint validate invalid".into(),
            });
            return;
        };

        if self.is_shutdown {
            debug!("quic_endpoint validate failed command_id={command_id}");
            self.effects.push_back(Effect::FailCommand {
                command_id,
                error: CommandError::Invalid,
                reason: "quic_endpoint validate failed".into(),
            });
            return;
        }

        remote_addresses.retain(|remote_address| {
            self.local_addresses
                .iter()
                .any(|local_address| local_address.is_ipv4() == remote_address.is_ipv4())
        });

        if remote_addresses.is_empty() {
            debug!("runtime_socket resolve failed command_id={command_id}");
            self.effects.push_back(Effect::FailCommand {
                command_id,
                error: CommandError::ConnectionTerminated { error: None },
                reason: "runtime_socket resolve failed".into(),
            });
            return;
        }

        let command = CreateConnectionCommand {
            attempt_handles: Vec::new(),
            authority,
            next_attempt_time: now,
            remote_addresses: Self::interleave_addresses(remote_addresses),
            sequence_number: self.next_command_sequence_number,
            server_name,
        };
        self.next_command_sequence_number += 1;

        self.start_connection_attempt(
            command_id,
            command,
            &configuration,
            connection_attempt_delay,
            now,
        );
    }

    fn flush_connection(&mut self, handle: ConnectionHandle, now: Instant) {
        let Some(connection) = self.connections.get_mut(&handle) else {
            return;
        };
        let _entered =
            debug_span!(parent: None, "connection", connection_handle = handle.value()).entered();
        let quic_handle = connection.quic_handle();

        loop {
            connection.process_quic_events(now);

            let Some(endpoint_event) = connection.poll_endpoint_events() else {
                break;
            };

            if let Some(event) = self.quic.handle_event(quic_handle, endpoint_event) {
                connection.handle_quic_connection_event(event);
            }
        }

        let effects: Vec<UserEffect> = iter::from_fn(|| connection.poll_effect()).collect();
        let error = connection.error().cloned();
        let is_drained = connection.is_drained();
        let is_handshaking = connection.is_handshaking();

        if !effects.is_empty() {
            self.effects.push_back(Effect::User { effects, handle });
        }

        if let Some(error) = error {
            self.handle_connection_closed(handle, error);
        } else if !is_handshaking {
            self.handle_connection_established(handle, now);
        }

        if is_drained {
            debug!("wt_connection destroy");
            self.handles.remove(&quic_handle);
            self.connections.remove(&handle);
        }
    }

    fn handle_connection_closed(&mut self, handle: ConnectionHandle, error: Arc<ConnectionError>) {
        let Some((command_id, mut command)) = self
            .create_connection_commands
            .extract_if(|_, command| command.attempt_handles.contains(&handle))
            .next()
        else {
            return;
        };

        command
            .attempt_handles
            .retain(|attempt_handle| *attempt_handle != handle);

        if command.attempt_handles.is_empty() && command.remote_addresses.is_empty() {
            debug!("wt_connection establish failed command_id={command_id} error={error:?}");
            self.effects.push_back(Effect::FailCommand {
                command_id,
                error: CommandError::ConnectionTerminated { error: Some(error) },
                reason: "wt_connection establish failed".into(),
            });
            return;
        }

        self.create_connection_commands.insert(command_id, command);
    }

    fn handle_connection_established(&mut self, handle: ConnectionHandle, now: Instant) {
        let Some((command_id, command)) = self
            .create_connection_commands
            .extract_if(|_, command| command.attempt_handles.contains(&handle))
            .next()
        else {
            return;
        };

        self.effects
            .push_back(Effect::CompleteCommand { command_id, handle });

        for attempt_handle in command.attempt_handles {
            if attempt_handle != handle {
                self.close_connection(attempt_handle, now);
            }
        }
    }

    fn handle_user_event(&mut self, handle: ConnectionHandle, event: UserEvent, now: Instant) {
        let Some(connection) = self.connections.get_mut(&handle) else {
            if let Some(command_id) = event.dispatched_command_id() {
                debug!(
                    "wt_connection resolve failed command_id={command_id} connection_handle={handle}"
                );
                self.effects.push_back(Effect::User {
                    effects: vec![UserEffect::ReturnCommand { command_id }],
                    handle,
                });
            }
            return;
        };

        let _entered =
            debug_span!(parent: None, "connection", connection_handle = handle.value()).entered();
        connection.handle_event(event.into(), now);
        self.flush_connection(handle, now);
    }

    fn interleave_addresses(remote_addresses: Vec<SocketAddr>) -> VecDeque<SocketAddr> {
        let is_ipv4 = remote_addresses.first().is_some_and(SocketAddr::is_ipv4);
        let (mut first_family_addresses, mut other_family_addresses): (
            VecDeque<SocketAddr>,
            VecDeque<SocketAddr>,
        ) = remote_addresses
            .into_iter()
            .partition(|remote_address| remote_address.is_ipv4() == is_ipv4);

        let mut interleaved_addresses =
            VecDeque::with_capacity(first_family_addresses.len() + other_family_addresses.len());

        while let Some(remote_address) = first_family_addresses.pop_front() {
            interleaved_addresses.push_back(remote_address);
            interleaved_addresses.extend(other_family_addresses.pop_front());
        }
        interleaved_addresses.extend(other_family_addresses);

        interleaved_addresses
    }

    fn shutdown(&mut self, now: Instant) {
        self.is_shutdown = true;

        let mut commands: Vec<(u64, CommandId)> = self
            .create_connection_commands
            .drain()
            .map(|(command_id, command)| (command.sequence_number, command_id))
            .collect();
        commands.sort_unstable();

        for (_, command_id) in commands {
            debug!("wt_connection establish failed command_id={command_id}");
            self.effects.push_back(Effect::FailCommand {
                command_id,
                error: CommandError::ConnectionTerminated { error: None },
                reason: "wt_connection establish failed".into(),
            });
        }

        let mut handles: Vec<ConnectionHandle> = self.connections.keys().copied().collect();
        handles.sort_unstable();

        for handle in handles {
            self.close_connection(handle, now);
        }
    }

    fn spawn_connection(
        &mut self,
        quic_handle: QuicConnectionHandle,
        quic_connection: QuicConnection,
        engine: Engine,
        early_event_ttl: Option<Duration>,
        now: Instant,
    ) -> ConnectionHandle {
        let handle = ConnectionHandle::new(self.next_handle);
        self.next_handle += 1;

        let _entered =
            debug_span!(parent: None, "connection", connection_handle = handle.value()).entered();
        debug!(
            "wt_connection create actual={:?}",
            quic_connection.remote_address()
        );

        let connection =
            Connection::new(quic_handle, quic_connection, engine, early_event_ttl, now);

        self.handles.insert(quic_handle, handle);
        self.connections.insert(handle, connection);

        self.effects.push_back(Effect::SpawnConnection { handle });

        handle
    }

    fn start_connection_attempt(
        &mut self,
        command_id: CommandId,
        mut command: CreateConnectionCommand,
        configuration: &QuicClientConfig,
        connection_attempt_delay: Duration,
        now: Instant,
    ) {
        if self.connections.len() as u64 >= self.configuration.max_connections {
            if command.attempt_handles.is_empty() {
                debug!(
                    "wt_connection validate exceeded actual={:?} command_id={command_id} expected=max_connections limit={:?}",
                    self.connections.len(),
                    self.configuration.max_connections
                );
                self.effects.push_back(Effect::FailCommand {
                    command_id,
                    error: CommandError::ConnectionTerminated { error: None },
                    reason: "wt_connection validate exceeded".into(),
                });
                return;
            }

            command.next_attempt_time = now + connection_attempt_delay;
        } else {
            while let Some(remote_address) = command.remote_addresses.pop_front() {
                match self.quic.connect(
                    now,
                    configuration.clone(),
                    remote_address,
                    &command.server_name,
                ) {
                    Err(e @ QuicConnectError::InvalidServerName(_)) => {
                        debug!(
                            "tls_server_name validate invalid actual={:?} command_id={command_id} error={e:?}",
                            command.server_name
                        );
                        self.effects.push_back(Effect::FailCommand {
                            command_id,
                            error: CommandError::Invalid,
                            reason: "tls_server_name validate invalid".into(),
                        });
                        return;
                    }
                    Err(e) => {
                        debug!(
                            "wt_connection create failed actual={remote_address:?} command_id={command_id} error={e:?}"
                        );
                    }
                    Ok((quic_handle, quic_connection)) => {
                        let engine = Engine::client(
                            command.authority.clone(),
                            &self.protocol_configuration,
                            self.configuration.max_streams_bidi,
                            rand::random(),
                        );
                        let handle =
                            self.spawn_connection(quic_handle, quic_connection, engine, None, now);

                        command.attempt_handles.push(handle);
                        command.next_attempt_time = now + connection_attempt_delay;
                        break;
                    }
                }
            }

            if command.attempt_handles.is_empty() {
                self.effects.push_back(Effect::FailCommand {
                    command_id,
                    error: CommandError::ConnectionTerminated { error: None },
                    reason: "wt_connection create failed".into(),
                });
                return;
            }
        }

        self.create_connection_commands.insert(command_id, command);
    }
}

/// Input of an endpoint.
#[derive(Debug)]
pub enum Event {
    /// Cancel a create-connection command.
    CancelCreateConnectionCommand {
        /// Command identifier.
        command_id: CommandId,
    },
    /// Create a connection.
    CreateConnection {
        /// Authority of the server.
        authority: String,
        /// Command identifier.
        command_id: CommandId,
        /// Addresses of the server.
        remote_addresses: Vec<SocketAddr>,
        /// Name the server certificate is verified against.
        server_name: String,
    },
    /// Shut the endpoint down.
    Shutdown,
    /// Hand an event of the user to a connection.
    User {
        /// Event from the user.
        event: UserEvent,
        /// Handle of the connection.
        handle: ConnectionHandle,
    },
}

/// UDP datagrams to send.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Transmit {
    /// Address the datagrams are sent to.
    pub destination: SocketAddr,
    /// Explicit congestion notification codepoint of the datagrams.
    pub ecn: Option<EcnCodepoint>,
    /// Length of each datagram but the last, or none for a single datagram.
    pub segment_size: Option<usize>,
    /// Length of the contents.
    pub size: usize,
    /// Address the datagrams are sent from.
    pub source_ip: Option<IpAddr>,
}

impl Transmit {
    fn new(transmit: &QuicTransmit) -> Self {
        Self {
            destination: transmit.destination,
            ecn: transmit.ecn.map(|ecn| match ecn {
                QuicEcnCodepoint::Ce => EcnCodepoint::Ce,
                QuicEcnCodepoint::Ect0 => EcnCodepoint::Ect0,
                QuicEcnCodepoint::Ect1 => EcnCodepoint::Ect1,
            }),
            segment_size: transmit.segment_size,
            size: transmit.size,
            source_ip: transmit.src_ip,
        }
    }
}

#[derive(Debug)]
struct CreateConnectionCommand {
    attempt_handles: Vec<ConnectionHandle>,
    authority: String,
    next_attempt_time: Instant,
    remote_addresses: VecDeque<SocketAddr>,
    sequence_number: u64,
    server_name: String,
}

fn build_client_configuration(
    configuration: &Configuration,
    client_configuration: &ClientConfiguration,
) -> io::Result<QuicClientConfig> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&TLS13])
        .map_err(|e| Error::new(ErrorKind::Unsupported, e))?;

    let builder = match &client_configuration.server_certificate_verification {
        ServerCertificateVerification::Disabled => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification::new(&provider))),
        ServerCertificateVerification::Hashes(server_certificate_hashes) => {
            let verifier = ServerCertificateHashVerification::new(
                server_certificate_hashes.clone(),
                &provider,
            )?;

            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(verifier))
        }
        ServerCertificateVerification::NativeRoots => {
            builder.with_root_certificates(NATIVE_ROOT_CERTIFICATES.clone())
        }
        ServerCertificateVerification::Roots(ca_certificates) => {
            let mut root_store = RootCertStore::empty();

            for certificate in ca_certificates {
                root_store
                    .add(CertificateDer::from(certificate.clone()))
                    .map_err(|e| Error::new(ErrorKind::InvalidData, e))?;
            }

            builder.with_root_certificates(root_store)
        }
    };

    let mut crypto =
        if let Some((certificates, private_key)) = &client_configuration.client_certificate {
            builder
                .with_client_auth_cert(certificates.clone(), private_key.clone_key())
                .map_err(|e| Error::new(ErrorKind::InvalidData, e))?
        } else {
            builder.with_no_client_auth()
        };

    crypto.alpn_protocols = vec![H3_ALPN_PROTOCOL_ID.to_vec()];

    let crypto = QuicCryptoClientConfig::try_from(crypto)
        .map_err(|e| Error::new(ErrorKind::Unsupported, e))?;
    let mut quic_client_configuration = QuicClientConfig::new(Arc::new(crypto));
    let mut transport_configuration = build_transport_configuration(configuration)?;

    transport_configuration.keep_alive_interval(client_configuration.keep_alive_interval);

    quic_client_configuration.transport_config(Arc::new(transport_configuration));

    Ok(quic_client_configuration)
}

fn build_endpoint_configuration(configuration: &Configuration) -> io::Result<QuicEndpointConfig> {
    let mut endpoint_configuration = QuicEndpointConfig::default();

    let max_udp_payload_size = u16::try_from(configuration.max_udp_payload_size)
        .map_err(|e| Error::new(ErrorKind::InvalidInput, e))?;

    endpoint_configuration
        .max_udp_payload_size(max_udp_payload_size)
        .map_err(|e| Error::new(ErrorKind::InvalidInput, e))?;

    Ok(endpoint_configuration)
}

fn build_server_configuration(
    configuration: &Configuration,
    server_configuration: &ServerConfiguration,
) -> io::Result<QuicServerConfig> {
    let (certificates, private_key) = &server_configuration.server_certificate;

    let provider = Arc::new(aws_lc_rs::default_provider());
    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&TLS13])
        .map_err(|e| Error::new(ErrorKind::Unsupported, e))?;

    let builder = match &server_configuration.client_certificate_verification {
        ClientCertificateVerification::Disabled => builder.with_no_client_auth(),
        verification @ (ClientCertificateVerification::Optional(ca_certificates)
        | ClientCertificateVerification::Required(ca_certificates)) => {
            let mut root_store = RootCertStore::empty();

            for certificate in ca_certificates {
                root_store
                    .add(CertificateDer::from(certificate.clone()))
                    .map_err(|e| Error::new(ErrorKind::InvalidData, e))?;
            }

            let verifier_builder =
                WebPkiClientVerifier::builder_with_provider(Arc::new(root_store), provider);
            let verifier_builder =
                if matches!(verification, ClientCertificateVerification::Required(_)) {
                    verifier_builder
                } else {
                    verifier_builder.allow_unauthenticated()
                };
            let verifier = verifier_builder
                .build()
                .map_err(|e| Error::new(ErrorKind::InvalidData, e))?;

            builder.with_client_cert_verifier(verifier)
        }
    };

    let mut crypto = builder
        .with_single_cert(certificates.clone(), private_key.clone_key())
        .map_err(|e| Error::new(ErrorKind::InvalidData, e))?;

    crypto.alpn_protocols = vec![H3_ALPN_PROTOCOL_ID.to_vec()];

    let crypto = QuicCryptoServerConfig::try_from(crypto)
        .map_err(|e| Error::new(ErrorKind::Unsupported, e))?;
    let mut quic_server_configuration = QuicServerConfig::with_crypto(Arc::new(crypto));
    let transport_configuration = build_transport_configuration(configuration)?;

    quic_server_configuration.transport_config(Arc::new(transport_configuration));

    Ok(quic_server_configuration)
}

fn build_transport_configuration(configuration: &Configuration) -> io::Result<QuicTransportConfig> {
    let mut transport_configuration = QuicTransportConfig::default();

    match configuration.congestion_control_algorithm {
        CongestionControlAlgorithm::Bbr => {
            transport_configuration
                .congestion_controller_factory(Arc::new(QuicBbrConfig::default()));
        }
        CongestionControlAlgorithm::Cubic => {
            transport_configuration
                .congestion_controller_factory(Arc::new(QuicCubicConfig::default()));
        }
        CongestionControlAlgorithm::Reno => {
            transport_configuration
                .congestion_controller_factory(Arc::new(QuicNewRenoConfig::default()));
        }
    }

    transport_configuration.datagram_send_buffer_size(
        usize::try_from(configuration.datagram_send_buffer_size).unwrap_or(usize::MAX),
    );

    transport_configuration.initial_rtt(configuration.initial_rtt);

    let max_streams_bidi = QuicVarInt::try_from(configuration.max_streams_bidi)
        .map_err(|e| Error::new(ErrorKind::InvalidInput, e))?;
    transport_configuration.max_concurrent_bidi_streams(max_streams_bidi);

    let max_streams_uni = QuicVarInt::try_from(configuration.max_streams_uni)
        .map_err(|e| Error::new(ErrorKind::InvalidInput, e))?;
    transport_configuration.max_concurrent_uni_streams(max_streams_uni);

    let max_idle_timeout = QuicIdleTimeout::try_from(configuration.max_idle_timeout)
        .map_err(|e| Error::new(ErrorKind::InvalidInput, e))?;
    transport_configuration.max_idle_timeout(Some(max_idle_timeout));

    let max_send_udp_payload_size = u16::try_from(configuration.max_send_udp_payload_size)
        .map_err(|e| Error::new(ErrorKind::InvalidInput, e))?;
    let mut mtu_discovery_configuration = QuicMtuDiscoveryConfig::default();
    mtu_discovery_configuration.upper_bound(max_send_udp_payload_size);
    transport_configuration.mtu_discovery_config(Some(mtu_discovery_configuration));

    let connection_receive_window = QuicVarInt::try_from(configuration.connection_receive_window)
        .map_err(|e| Error::new(ErrorKind::InvalidInput, e))?;
    transport_configuration.receive_window(connection_receive_window);

    transport_configuration.send_window(configuration.connection_send_window);

    let stream_receive_window = QuicVarInt::try_from(configuration.stream_receive_window)
        .map_err(|e| Error::new(ErrorKind::InvalidInput, e))?;
    transport_configuration.stream_receive_window(stream_receive_window);

    Ok(transport_configuration)
}

fn quic_ecn_codepoint(ecn: EcnCodepoint) -> QuicEcnCodepoint {
    match ecn {
        EcnCodepoint::Ce => QuicEcnCodepoint::Ce,
        EcnCodepoint::Ect0 => QuicEcnCodepoint::Ect0,
        EcnCodepoint::Ect1 => QuicEcnCodepoint::Ect1,
    }
}

#[cfg(test)]
mod tests;
