//! WebTransport session.

use std::borrow::Cow;
use std::sync::Arc;

use bytes::Bytes;
use tokio::sync::mpsc::{self, UnboundedReceiver};
use tokio::sync::oneshot::Receiver;
use tokio::sync::{Mutex, watch};
use webtransport_protocol::{
    ApplicationErrorCode, CommandError, CommandResult, Headers, SessionDiagnostics, SessionEvent,
    SessionId, UserEvent,
};
use webtransport_transport::{ConnectionHandle, Event};

use crate::connection::Connection;
use crate::dispatcher::{self, Answer, Command, CommandTx, Outcome, SessionRx, StreamRx};
use crate::error::Error;
use crate::stream::{self, ReceiveStream, SendStream};

/// Handle to a session.
#[derive(Clone, Debug)]
pub struct Session {
    connection: Connection,
    inner: Arc<SessionInner>,
}

impl Session {
    pub(crate) fn new(rx: SessionRx, connection: Connection, tx: CommandTx) -> Self {
        Self {
            connection,
            inner: Arc::new(SessionInner {
                closed: rx.closed,
                handle: rx.handle,
                headers: rx.headers,
                incoming_bidirectional_streams: Mutex::new(rx.incoming_bidirectional_streams),
                incoming_unidirectional_streams: Mutex::new(rx.incoming_unidirectional_streams),
                path: rx.path,
                pending_datagram_read: Mutex::new(None),
                ready: rx.ready,
                session_id: rx.session_id,
                tx,
                wt_available_protocols: rx.wt_available_protocols,
            }),
        }
    }

    /// Accepts the session request.
    pub async fn accept(&self, headers: Headers, wt_protocol: Option<String>) -> Result<(), Error> {
        let event = UserEvent::AcceptSession {
            command_id: self.inner.tx.command_id(),
            headers,
            session_id: self.inner.session_id,
            wt_protocol,
        };

        self.execute(event, false, None).await.map(drop)
    }

    /// Closes the session.
    pub async fn close(
        &self,
        error_code: ApplicationErrorCode,
        reason: Option<String>,
    ) -> Result<(), Error> {
        let event = UserEvent::CloseSession {
            command_id: self.inner.tx.command_id(),
            error_code,
            reason: reason.map(Cow::Owned),
            session_id: self.inner.session_id,
        };

        self.execute(event, true, None).await.map(drop)
    }

    /// Waits for the session to terminate and returns its termination.
    pub async fn closed(&self) -> Error {
        dispatcher::terminated(&self.inner.closed, "wt_session validate failed").await
    }

    /// Returns the connection of the session.
    pub fn connection(&self) -> &Connection {
        &self.connection
    }

    /// Creates a bidirectional stream.
    pub async fn create_bidirectional_stream(&self) -> Result<(SendStream, ReceiveStream), Error> {
        match stream::split(&self.create_stream(false).await?, self, &self.inner.tx) {
            (Some(send_stream), Some(receive_stream)) => Ok((send_stream, receive_stream)),
            _ => Err(Error::effect_invalid()),
        }
    }

    /// Creates a unidirectional stream.
    pub async fn create_unidirectional_stream(&self) -> Result<SendStream, Error> {
        match stream::split(&self.create_stream(true).await?, self, &self.inner.tx) {
            (Some(send_stream), None) => Ok(send_stream),
            _ => Err(Error::effect_invalid()),
        }
    }

    /// Returns a snapshot of the session state.
    pub async fn diagnostics(&self) -> Result<SessionDiagnostics, Error> {
        let event = UserEvent::GetSessionDiagnostics {
            command_id: self.inner.tx.command_id(),
            session_id: self.inner.session_id,
        };

        match self.execute(event, false, None).await? {
            Answer::Result(CommandResult::SessionDiagnostics(diagnostics)) => Ok(*diagnostics),
            _ => Err(Error::effect_invalid()),
        }
    }

    /// Asks the peer to terminate the session gracefully.
    pub async fn drain(&self) -> Result<(), Error> {
        let event = UserEvent::DrainSession {
            command_id: self.inner.tx.command_id(),
            session_id: self.inner.session_id,
        };

        self.execute(event, false, None).await.map(drop)
    }

    /// Subscribes to the events of the session.
    pub fn events(&self) -> UnboundedReceiver<SessionEvent> {
        let (tx, rx) = mpsc::unbounded_channel();

        self.inner.tx.send(Command::SubscribeSession {
            handle: self.inner.handle,
            session_id: self.inner.session_id,
            tx,
        });

        rx
    }

    /// Returns the headers of the session request.
    pub fn headers(&self) -> &Headers {
        &self.inner.headers
    }

    /// Waits for the next bidirectional stream the peer creates.
    pub async fn incoming_bidirectional_stream(
        &self,
    ) -> Result<(SendStream, ReceiveStream), Error> {
        let rx = self
            .inner
            .incoming_bidirectional_streams
            .lock()
            .await
            .recv()
            .await;

        match rx.map(|rx| stream::split(&rx, self, &self.inner.tx)) {
            None => Err(self.closed().await),
            Some((Some(send_stream), Some(receive_stream))) => Ok((send_stream, receive_stream)),
            Some(_) => Err(Error::effect_invalid()),
        }
    }

    /// Waits for the next unidirectional stream the peer creates.
    pub async fn incoming_unidirectional_stream(&self) -> Result<ReceiveStream, Error> {
        let rx = self
            .inner
            .incoming_unidirectional_streams
            .lock()
            .await
            .recv()
            .await;

        match rx.map(|rx| stream::split(&rx, self, &self.inner.tx)) {
            None => Err(self.closed().await),
            Some((None, Some(receive_stream))) => Ok(receive_stream),
            Some(_) => Err(Error::effect_invalid()),
        }
    }

    /// Derives keying material bound to the session.
    pub async fn keying_material(
        &self,
        label: String,
        context: Bytes,
        length: u16,
    ) -> Result<Bytes, Error> {
        let event = UserEvent::GetKeyingMaterial {
            command_id: self.inner.tx.command_id(),
            context,
            label,
            length,
            session_id: self.inner.session_id,
        };

        match self.execute(event, false, None).await? {
            Answer::Result(CommandResult::KeyingMaterial(keying_material)) => Ok(keying_material),
            _ => Err(Error::effect_invalid()),
        }
    }

    /// Returns the largest datagram the session can send.
    pub async fn max_datagram_size(&self) -> Result<u64, Error> {
        let event = UserEvent::GetMaxDatagramSize {
            command_id: self.inner.tx.command_id(),
            session_id: self.inner.session_id,
        };

        match self.execute(event, false, None).await? {
            Answer::Result(CommandResult::MaxDatagramSize(max_datagram_size)) => {
                Ok(max_datagram_size)
            }
            _ => Err(Error::effect_invalid()),
        }
    }

    /// Returns the path of the session request.
    pub fn path(&self) -> &str {
        &self.inner.path
    }

    /// Waits for the next datagram.
    pub async fn read_datagram(&self) -> Result<Bytes, Error> {
        let mut pending_datagram_read = self.inner.pending_datagram_read.lock().await;

        if pending_datagram_read.is_none() {
            if let Some(error) = self.inner.closed.borrow().clone() {
                return Err(Error::command(error, "wt_session validate failed"));
            }

            *pending_datagram_read = self.inner.tx.dispatch(Event::User {
                event: UserEvent::ReadDatagram {
                    command_id: self.inner.tx.command_id(),
                    session_id: self.inner.session_id,
                },
                handle: self.inner.handle,
            });
        }

        let outcome = match pending_datagram_read.as_mut() {
            None => None,
            Some(answer) => answer.await.ok(),
        };
        *pending_datagram_read = None;

        match outcome {
            None | Some(Outcome::Returned) => Err(self.closed().await),
            Some(Outcome::Completed(Answer::Result(CommandResult::Datagram(data)))) => Ok(data),
            Some(Outcome::Completed(_)) => Err(Error::effect_invalid()),
            Some(Outcome::Failed { error, reason }) => Err(Error::Command { error, reason }),
        }
    }

    /// Waits for the response to the session request.
    pub async fn ready(&self) -> Result<SessionResponse, Error> {
        let mut ready = self.inner.ready.clone();

        match ready.wait_for(Option::is_some).await {
            Err(_) => Err(self.closed().await),
            Ok(response) => response.clone().ok_or_else(Error::effect_invalid),
        }
    }

    /// Rejects the session request.
    pub async fn reject(&self, headers: Headers, status_code: u16) -> Result<(), Error> {
        let event = UserEvent::RejectSession {
            command_id: self.inner.tx.command_id(),
            headers,
            session_id: self.inner.session_id,
            status_code,
        };

        self.execute(event, false, None).await.map(drop)
    }

    /// Sends a datagram and returns whether it was queued.
    pub async fn send_datagram(&self, data: Bytes) -> Result<bool, Error> {
        let event = UserEvent::SendDatagram {
            command_id: self.inner.tx.command_id(),
            data,
            session_id: self.inner.session_id,
        };

        match self.execute(event, false, None).await? {
            Answer::Result(CommandResult::DatagramSent(is_sent)) => Ok(is_sent),
            _ => Err(Error::effect_invalid()),
        }
    }

    /// Returns the identifier of the session.
    pub fn session_id(&self) -> SessionId {
        self.inner.session_id
    }

    /// Returns the protocols the session request offers.
    pub fn wt_available_protocols(&self) -> Option<&[String]> {
        self.inner.wt_available_protocols.as_deref()
    }

    async fn create_stream(&self, is_unidirectional: bool) -> Result<StreamRx, Error> {
        let command_id = self.inner.tx.command_id();
        let session_id = self.inner.session_id;
        let event = UserEvent::CreateStream {
            command_id,
            is_unidirectional,
            session_id,
        };
        let cancel_event = UserEvent::CancelCreateStreamCommand {
            command_id,
            session_id,
        };

        match self.execute(event, false, Some(cancel_event)).await? {
            Answer::Stream(rx) => Ok(rx),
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
            "wt_session validate failed",
            Event::User { event, handle },
            is_terminal,
            cancel_event.map(|event| Event::User { event, handle }),
        )
        .await
    }
}

/// Response to a session request.
#[derive(Clone, Debug)]
pub struct SessionResponse {
    /// Headers of the response.
    pub headers: Headers,
    /// Status code of the response.
    pub status_code: u16,
    /// Protocol the server selected.
    pub wt_protocol: Option<String>,
}

#[derive(Debug)]
struct SessionInner {
    closed: watch::Receiver<Option<CommandError>>,
    handle: ConnectionHandle,
    headers: Headers,
    incoming_bidirectional_streams: Mutex<UnboundedReceiver<StreamRx>>,
    incoming_unidirectional_streams: Mutex<UnboundedReceiver<StreamRx>>,
    path: String,
    pending_datagram_read: Mutex<Option<Receiver<Outcome>>>,
    ready: watch::Receiver<Option<SessionResponse>>,
    session_id: SessionId,
    tx: CommandTx,
    wt_available_protocols: Option<Vec<String>>,
}

impl Drop for SessionInner {
    fn drop(&mut self) {
        if self.closed.borrow().is_some() {
            return;
        }

        self.tx.send(Command::Execute {
            event: Event::User {
                event: UserEvent::CloseSession {
                    command_id: self.tx.command_id(),
                    error_code: ApplicationErrorCode::new(0),
                    reason: None,
                    session_id: self.session_id,
                },
                handle: self.handle,
            },
            reply: None,
        });
    }
}

#[cfg(test)]
mod tests;
