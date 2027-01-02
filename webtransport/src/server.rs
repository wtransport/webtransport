//! WebTransport server.

use std::net::SocketAddr;

use tokio::net::{self, ToSocketAddrs};
use tokio::sync::mpsc::{self, UnboundedReceiver};
use tokio::sync::{Mutex, oneshot, watch};
use webtransport_protocol::{
    CommandError, Configuration as ProtocolConfiguration, EarlyEventConfiguration,
};
use webtransport_runtime::{Channels, Reactor};
use webtransport_transport::{Configuration as TransportConfiguration, ServerConfiguration};

use crate::connection::Connection;
use crate::dispatcher::{self, Command, CommandTx, ConnectionRx};
use crate::error::Error;

/// Endpoint that accepts connections.
#[derive(Debug)]
pub struct Server {
    closed: watch::Receiver<bool>,
    incoming_connections: Mutex<UnboundedReceiver<ConnectionRx>>,
    local_addresses: Vec<SocketAddr>,
    tx: CommandTx,
}

impl Server {
    /// Binds a server to the given addresses, within a Tokio runtime.
    pub async fn bind(
        protocol_configuration: &ProtocolConfiguration,
        early_event_configuration: &EarlyEventConfiguration,
        transport_configuration: &TransportConfiguration,
        server_configuration: &ServerConfiguration,
        addresses: impl ToSocketAddrs,
    ) -> Result<Self, Error> {
        let addresses: Vec<SocketAddr> = net::lookup_host(addresses).await?.collect();
        let channels = Channels::new();
        let reactor = Reactor::server(
            channels.event_rx,
            protocol_configuration,
            early_event_configuration,
            transport_configuration,
            server_configuration,
            &addresses,
            channels.effect_tx,
        )?;
        let local_addresses = reactor.local_addresses().to_vec();
        let (incoming_connections_tx, incoming_connections) = mpsc::unbounded_channel();
        let (tx, closed) = dispatcher::spawn(
            reactor,
            channels.effect_rx,
            channels.event_tx,
            Some(incoming_connections_tx),
        );

        Ok(Self {
            closed,
            incoming_connections: Mutex::new(incoming_connections),
            local_addresses,
            tx,
        })
    }

    /// Closes the server and waits for its connections to terminate.
    pub async fn close(&self) {
        let (reply, answer) = oneshot::channel();

        if self.tx.send(Command::Shutdown { reply: Some(reply) }) {
            answer.await.ok();
        }
    }

    /// Waits for the next established connection.
    pub async fn incoming_connection(&self) -> Result<Connection, Error> {
        let rx = self.incoming_connections.lock().await.recv().await;

        if let Some(rx) = rx {
            return Ok(Connection::new(rx, self.tx.clone()));
        }

        let mut closed = self.closed.clone();

        Err(match closed.wait_for(|is_closed| *is_closed).await {
            Err(_) => Error::reactor_aborted(),
            Ok(_) => Error::command(CommandError::Invalid, "wt_server validate failed"),
        })
    }

    /// Returns the addresses the server is bound to.
    pub fn local_addresses(&self) -> &[SocketAddr] {
        &self.local_addresses
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.tx.send(Command::Shutdown { reply: None });
    }
}

#[cfg(test)]
mod tests;
