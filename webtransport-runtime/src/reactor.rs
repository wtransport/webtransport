//! Runtime reactor.

use std::future;
use std::io::{self, Error, ErrorKind, IoSliceMut};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::slice;
use std::task::Poll;
use std::time::Instant;

use bytes::BytesMut;
use quinn_udp::{
    EcnCodepoint as UdpEcnCodepoint, RecvMeta, Transmit as UdpTransmit, UdpSocketState,
};
use tokio::io::Interest;
use tokio::net::UdpSocket as TokioUdpSocket;
use tokio::select;
use tokio::time::{self, Instant as TokioInstant};
use tracing::debug;
use webtransport_protocol::{Configuration as ProtocolConfiguration, EarlyEventConfiguration};
use webtransport_transport::{
    ClientConfiguration, Configuration, EcnCodepoint, Endpoint, ServerConfiguration, Transmit,
};

use crate::channel::{EffectTx, EventRx};

const UDP_DATAGRAM_WORKSPACE_SIZE: usize = 65536;
const UDP_POLL_DATAGRAMS: usize = 64;

/// Loop that drives an endpoint over its sockets and timers.
#[derive(Debug)]
pub struct Reactor {
    datagram_workspace: Box<[u8]>,
    effect_tx: EffectTx,
    endpoint: Endpoint,
    event_rx: EventRx,
    sockets: Vec<BoundSocket>,
}

impl Reactor {
    fn new(
        event_rx: EventRx,
        endpoint: Endpoint,
        effect_tx: EffectTx,
        sockets: Vec<(UdpSocket, UdpSocketState)>,
    ) -> io::Result<Self> {
        let mut bound_sockets = Vec::new();

        for (socket, state) in sockets {
            let socket = TokioUdpSocket::from_std(socket)?;
            let is_ipv4 = socket.local_addr().is_ok_and(|address| address.is_ipv4());

            bound_sockets.push(BoundSocket {
                is_ipv4,
                socket,
                state,
            });
        }

        debug!(
            "runtime_reactor create actual={:?}",
            endpoint.local_addresses()
        );

        Ok(Self {
            datagram_workspace: vec![0u8; UDP_DATAGRAM_WORKSPACE_SIZE].into_boxed_slice(),
            effect_tx,
            endpoint,
            event_rx,
            sockets: bound_sockets,
        })
    }

    /// Creates a client reactor bound to wildcard addresses, within a Tokio runtime.
    pub fn client(
        event_rx: EventRx,
        protocol_configuration: &ProtocolConfiguration,
        configuration: &Configuration,
        client_configuration: &ClientConfiguration,
        effect_tx: EffectTx,
    ) -> io::Result<Self> {
        let addresses = [
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        ];
        let sockets = Self::bind_sockets(&addresses, false)?;
        let local_addresses = sockets
            .iter()
            .map(|(socket, _)| socket.local_addr())
            .collect::<io::Result<Vec<_>>>()?;
        let may_fragment = sockets.iter().any(|(_, state)| state.may_fragment());
        let endpoint = Endpoint::client(
            protocol_configuration,
            configuration,
            client_configuration,
            local_addresses,
            may_fragment,
        )?;

        Self::new(event_rx, endpoint, effect_tx, sockets)
    }

    /// Creates a server reactor bound to the given addresses, within a Tokio runtime.
    pub fn server(
        event_rx: EventRx,
        protocol_configuration: &ProtocolConfiguration,
        early_event_configuration: &EarlyEventConfiguration,
        configuration: &Configuration,
        server_configuration: &ServerConfiguration,
        addresses: &[SocketAddr],
        effect_tx: EffectTx,
    ) -> io::Result<Self> {
        let sockets = Self::bind_sockets(addresses, true)?;
        let local_addresses = sockets
            .iter()
            .map(|(socket, _)| socket.local_addr())
            .collect::<io::Result<Vec<_>>>()?;
        let may_fragment = sockets.iter().any(|(_, state)| state.may_fragment());
        let endpoint = Endpoint::server(
            protocol_configuration,
            early_event_configuration,
            configuration,
            server_configuration,
            local_addresses,
            may_fragment,
        )?;

        Self::new(event_rx, endpoint, effect_tx, sockets)
    }

    /// Returns the addresses the reactor is bound to.
    pub fn local_addresses(&self) -> &[SocketAddr] {
        self.endpoint.local_addresses()
    }

    /// Runs the reactor until its endpoint is shut down and drained, or the event channel closes.
    pub async fn run(mut self) {
        while !self.endpoint.is_shutdown() || self.endpoint.has_connections() {
            let timeout = self.endpoint.poll_timeout();
            let sleep_future = async {
                if let Some(timeout) = timeout {
                    time::sleep_until(TokioInstant::from_std(timeout)).await;
                } else {
                    future::pending::<()>().await;
                }
            };
            let readable_future = future::poll_fn(|context| {
                let mut readable = Poll::Pending;

                for bound_socket in &self.sockets {
                    if bound_socket.socket.poll_recv_ready(context).is_ready() {
                        readable = Poll::Ready(());
                    }
                }

                readable
            });

            select! {
                event = self.event_rx.recv() => {
                    let Some(event) = event else { break; };

                    self.endpoint.handle_event(event, Instant::now());
                }
                () = readable_future => {
                    self.receive_datagrams().await;
                }
                () = sleep_future => {
                    self.endpoint.handle_timeout(Instant::now());
                }
            }

            self.flush_transmits().await;
            self.flush_effects();
        }
    }

    fn bind_sockets(
        addresses: &[SocketAddr],
        is_port_shared: bool,
    ) -> io::Result<Vec<(UdpSocket, UdpSocketState)>> {
        let mut sockets = Vec::new();
        let mut ipv4_bound = false;
        let mut ipv6_bound = false;
        let mut last_error = None;
        let mut shared_port = None;

        for mut address in addresses.iter().copied() {
            if address.is_ipv4() && ipv4_bound {
                continue;
            }
            if address.is_ipv6() && ipv6_bound {
                continue;
            }

            if let Some(port) = shared_port {
                address.set_port(port);
            }

            match UdpSocket::bind(address) {
                Err(e) => {
                    debug!("runtime_socket create failed actual={address:?} error={e:?}");
                    last_error = Some(e);
                }
                Ok(socket) => {
                    socket.set_nonblocking(true)?;
                    let state = UdpSocketState::new((&socket).into())?;
                    if is_port_shared && shared_port.is_none() {
                        shared_port = Some(socket.local_addr()?.port());
                    }
                    sockets.push((socket, state));
                    if address.is_ipv4() {
                        ipv4_bound = true;
                    }
                    if address.is_ipv6() {
                        ipv6_bound = true;
                    }
                }
            }
        }

        if sockets.is_empty() {
            return Err(last_error.unwrap_or_else(|| Error::from(ErrorKind::InvalidInput)));
        }

        Ok(sockets)
    }

    fn flush_effects(&mut self) {
        while let Some(effect) = self.endpoint.poll_effect() {
            self.effect_tx.send(effect).ok();
        }
    }

    async fn flush_transmits(&mut self) {
        loop {
            let max_datagrams = self
                .sockets
                .iter()
                .map(|bound_socket| bound_socket.state.max_gso_segments())
                .min()
                .unwrap_or(1);

            let Some(transmit) = self.endpoint.poll_transmit(max_datagrams, Instant::now()) else {
                break;
            };

            self.send_transmit(&transmit).await;
        }
    }

    async fn receive_datagrams(&mut self) {
        let mut datagrams = Vec::new();

        for bound_socket in &self.sockets {
            let mut count = 0;

            while count < UDP_POLL_DATAGRAMS {
                let mut metadata = RecvMeta::default();

                let result = bound_socket.socket.try_io(Interest::READABLE, || {
                    bound_socket.state.recv(
                        (&bound_socket.socket).into(),
                        &mut [IoSliceMut::new(&mut self.datagram_workspace)],
                        slice::from_mut(&mut metadata),
                    )
                });

                if result.is_err() {
                    break;
                }

                let received = self
                    .datagram_workspace
                    .get(..metadata.len)
                    .unwrap_or_default();

                let mut data = BytesMut::from(received);
                let ecn = metadata.ecn.map(|ecn| match ecn {
                    UdpEcnCodepoint::Ce => EcnCodepoint::Ce,
                    UdpEcnCodepoint::Ect0 => EcnCodepoint::Ect0,
                    UdpEcnCodepoint::Ect1 => EcnCodepoint::Ect1,
                });

                loop {
                    let datagram = data.split_to(metadata.stride.min(data.len()));

                    datagrams.push((metadata.addr, metadata.dst_ip, ecn, datagram));
                    count += 1;

                    if data.is_empty() {
                        break;
                    }
                }
            }
        }

        for (remote_address, local_ip, ecn, data) in datagrams {
            let transmit =
                self.endpoint
                    .handle_datagram(remote_address, local_ip, ecn, data, Instant::now());

            if let Some(transmit) = transmit {
                self.send_transmit(&transmit).await;
            }
        }
    }

    async fn send_transmit(&self, transmit: &Transmit) {
        let address = transmit.destination;
        let workspace = self.endpoint.transmit_workspace();

        if let Some(contents) = workspace.get(..transmit.size) {
            let is_ipv4 = address.is_ipv4();
            let target_socket = self
                .sockets
                .iter()
                .find(|bound_socket| bound_socket.is_ipv4 == is_ipv4);

            if let Some(bound_socket) = target_socket {
                let udp_transmit = UdpTransmit {
                    destination: address,
                    ecn: transmit.ecn.map(|ecn| match ecn {
                        EcnCodepoint::Ce => UdpEcnCodepoint::Ce,
                        EcnCodepoint::Ect0 => UdpEcnCodepoint::Ect0,
                        EcnCodepoint::Ect1 => UdpEcnCodepoint::Ect1,
                    }),
                    contents,
                    segment_size: transmit.segment_size,
                    src_ip: transmit.source_ip,
                };

                let result = bound_socket
                    .socket
                    .async_io(Interest::WRITABLE, || {
                        bound_socket
                            .state
                            .try_send((&bound_socket.socket).into(), &udp_transmit)
                    })
                    .await;

                if let Err(e) = result {
                    debug!("runtime_socket send failed actual={address:?} error={e:?}");
                }
            }
        }
    }
}

impl Drop for Reactor {
    fn drop(&mut self) {
        debug!("runtime_reactor destroy");
    }
}

#[derive(Debug)]
struct BoundSocket {
    is_ipv4: bool,
    socket: TokioUdpSocket,
    state: UdpSocketState,
}

#[cfg(test)]
mod tests;
