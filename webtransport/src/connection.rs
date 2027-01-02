//! WebTransport connection.

use std::borrow::Cow;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use tokio::sync::mpsc::{self, UnboundedReceiver};
use tokio::sync::{Mutex, watch};
use webtransport_protocol::constants::ERR_H3_NO_ERROR;
use webtransport_protocol::{
    CommandError, CommandResult, ConnectionDiagnostics, ConnectionEvent, H3ErrorCode, Headers,
    UserEvent,
};
use webtransport_transport::{ConnectionHandle, Event};

use crate::dispatcher::{self, Answer, Command, CommandTx, ConnectionRx, SessionRx};
use crate::error::Error;
use crate::session::Session;

/// Handle to a connection.
#[derive(Clone, Debug)]
pub struct Connection {
    inner: Arc<ConnectionInner>,
}

impl Connection {
    pub(crate) fn new(rx: ConnectionRx, tx: CommandTx) -> Self {
        Self {
            inner: Arc::new(ConnectionInner {
                closed: rx.closed,
                handle: rx.handle,
                incoming_sessions: Mutex::new(rx.incoming_sessions),
                tx,
            }),
        }
    }

    /// Closes the connection.
    pub async fn close(
        &self,
        error_code: H3ErrorCode,
        reason: Option<String>,
    ) -> Result<(), Error> {
        let event = UserEvent::CloseConnection {
            command_id: self.inner.tx.command_id(),
            error_code,
            reason: reason.map(Cow::Owned),
        };

        self.execute(event, true, None).await.map(drop)
    }

    /// Waits for the connection to terminate and returns its termination.
    pub async fn closed(&self) -> Error {
        dispatcher::terminated(&self.inner.closed, "wt_connection validate failed").await
    }

    /// Creates a session on the connection.
    pub async fn create_session(
        &self,
        path: &str,
        mut headers: Headers,
        wt_available_protocols: Option<Vec<String>>,
    ) -> Result<Session, Error> {
        if !headers.iter().any(|(key, _)| key.as_ref() == b"user-agent") {
            headers.push((
                Bytes::from_static(b"user-agent"),
                Bytes::from_static(
                    concat!(env!("CARGO_PKG_NAME"), "/", env!("CARGO_PKG_VERSION")).as_bytes(),
                ),
            ));
        }

        let command_id = self.inner.tx.command_id();
        let event = UserEvent::CreateSession {
            command_id,
            headers,
            path: path.to_owned(),
            wt_available_protocols,
        };
        let cancel_event = UserEvent::CancelCreateSessionCommand { command_id };

        match self.execute(event, false, Some(cancel_event)).await? {
            Answer::Session(rx) => Ok(Session::new(rx, self.clone(), self.inner.tx.clone())),
            _ => Err(Error::effect_invalid()),
        }
    }

    /// Returns a snapshot of the connection state.
    pub async fn diagnostics(&self) -> Result<ConnectionDiagnostics, Error> {
        let event = UserEvent::GetConnectionDiagnostics {
            command_id: self.inner.tx.command_id(),
        };

        match self.execute(event, false, None).await? {
            Answer::Result(CommandResult::ConnectionDiagnostics(diagnostics)) => Ok(*diagnostics),
            _ => Err(Error::effect_invalid()),
        }
    }

    /// Asks the peer to stop creating sessions on the connection.
    pub async fn drain(&self) -> Result<(), Error> {
        let event = UserEvent::DrainConnection {
            command_id: self.inner.tx.command_id(),
        };

        self.execute(event, false, None).await.map(drop)
    }

    /// Subscribes to the events of the connection.
    pub fn events(&self) -> UnboundedReceiver<ConnectionEvent> {
        let (tx, rx) = mpsc::unbounded_channel();

        self.inner.tx.send(Command::SubscribeConnection {
            handle: self.inner.handle,
            tx,
        });

        rx
    }

    /// Returns the handle of the connection.
    pub fn handle(&self) -> ConnectionHandle {
        self.inner.handle
    }

    /// Waits for the next session the peer requests.
    pub async fn incoming_session(&self) -> Result<Session, Error> {
        let rx = self.inner.incoming_sessions.lock().await.recv().await;

        match rx {
            None => Err(self.closed().await),
            Some(rx) => Ok(Session::new(rx, self.clone(), self.inner.tx.clone())),
        }
    }

    /// Returns the certificate chain the peer presented.
    pub async fn peer_certificates(&self) -> Result<Vec<Bytes>, Error> {
        let event = UserEvent::GetPeerCertificates {
            command_id: self.inner.tx.command_id(),
        };

        match self.execute(event, false, None).await? {
            Answer::Result(CommandResult::PeerCertificates(certificates)) => Ok(certificates),
            _ => Err(Error::effect_invalid()),
        }
    }

    /// Returns the address of the peer.
    pub async fn remote_address(&self) -> Result<SocketAddr, Error> {
        let event = UserEvent::GetRemoteAddress {
            command_id: self.inner.tx.command_id(),
        };

        match self.execute(event, false, None).await? {
            Answer::Result(CommandResult::RemoteAddress(remote_address)) => Ok(remote_address),
            _ => Err(Error::effect_invalid()),
        }
    }

    async fn execute(
        &self,
        event: UserEvent,
        is_terminal: bool,
        cancel_event: Option<UserEvent>,
    ) -> Result<Answer, Error> {
        let handle = self.inner.handle;

        dispatcher::execute(
            &self.inner.tx,
            &self.inner.closed,
            "wt_connection validate failed",
            Event::User { event, handle },
            is_terminal,
            cancel_event.map(|event| Event::User { event, handle }),
        )
        .await
    }
}

#[derive(Debug)]
struct ConnectionInner {
    closed: watch::Receiver<Option<CommandError>>,
    handle: ConnectionHandle,
    incoming_sessions: Mutex<UnboundedReceiver<SessionRx>>,
    tx: CommandTx,
}

impl Drop for ConnectionInner {
    fn drop(&mut self) {
        if self.closed.borrow().is_some() {
            return;
        }

        self.tx.send(Command::Execute {
            event: Event::User {
                event: UserEvent::CloseConnection {
                    command_id: self.tx.command_id(),
                    error_code: ERR_H3_NO_ERROR,
                    reason: None,
                },
                handle: self.handle,
            },
            reply: None,
        });
    }
}

#[cfg(test)]
mod tests;
