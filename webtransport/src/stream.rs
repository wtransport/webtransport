//! WebTransport stream.

use std::future::{self, Future};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc::{self, UnboundedReceiver};
use tokio::sync::oneshot::Receiver;
use tokio::sync::watch;
use webtransport_protocol::{
    ApplicationErrorCode, CommandError, CommandResult, StreamDiagnostics, StreamDirection,
    StreamEvent, StreamId, UserEvent,
};
use webtransport_transport::{ConnectionHandle, Event};

use crate::dispatcher::{Answer, Command, CommandTx, Outcome, StreamClosed, StreamRx};
use crate::error::Error;
use crate::session::Session;

/// Handle to the receive direction of a stream.
#[derive(Debug)]
pub struct ReceiveStream {
    closed: watch::Receiver<Option<StreamClosed>>,
    handle: ConnectionHandle,
    pending_read: Option<Receiver<Outcome>>,
    read_buffer: Bytes,
    session: Session,
    stream_ended: bool,
    stream_id: StreamId,
    tx: CommandTx,
}

impl ReceiveStream {
    /// Waits for the stream to close and returns how this direction ended.
    pub async fn closed(&self) -> Result<(), Error> {
        match wait_closed(&self.closed).await?.receive_error {
            None => Ok(()),
            Some(error) => Err(Error::command(error, "wt_receive_stream validate failed")),
        }
    }

    /// Returns a snapshot of the stream state.
    pub async fn diagnostics(&self) -> Result<StreamDiagnostics, Error> {
        if let Some(error) = self.termination("wt_stream validate failed") {
            return Err(error);
        }

        get_diagnostics(&self.tx, self.handle, self.stream_id)
            .await
            .unwrap_or_else(|| Err(self.terminated("wt_stream validate failed")))
    }

    /// Subscribes to the events of the stream.
    pub fn events(&self) -> UnboundedReceiver<StreamEvent> {
        subscribe(&self.tx, self.handle, self.stream_id)
    }

    /// Reads up to `max_size` bytes, returning no bytes once the stream has ended.
    pub async fn read(&mut self, max_size: usize) -> Result<Bytes, Error> {
        future::poll_fn(|context| self.poll_data(context, max_size)).await
    }

    /// Returns the session of the stream.
    pub fn session(&self) -> &Session {
        &self.session
    }

    /// Asks the peer to stop sending on the stream.
    pub async fn stop(&mut self, error_code: ApplicationErrorCode) -> Result<(), Error> {
        if self.closed.borrow().is_some() {
            return Ok(());
        }

        let event = UserEvent::StopStream {
            command_id: self.tx.command_id(),
            error_code,
            stream_id: self.stream_id,
        };

        terminate(&self.tx, self.handle, event).await
    }

    /// Returns the identifier of the stream.
    pub fn stream_id(&self) -> StreamId {
        self.stream_id
    }

    fn poll_data(
        &mut self,
        context: &mut Context<'_>,
        max_size: usize,
    ) -> Poll<Result<Bytes, Error>> {
        if !self.read_buffer.is_empty() {
            let size = max_size.min(self.read_buffer.len());

            return Poll::Ready(Ok(self.read_buffer.split_to(size)));
        }
        if self.stream_ended || max_size == 0 {
            return Poll::Ready(Ok(Bytes::new()));
        }

        if self.pending_read.is_none() {
            if let Some(error) = self.termination("wt_receive_stream validate failed") {
                return Poll::Ready(Err(error));
            }

            self.pending_read = self.tx.dispatch(Event::User {
                event: UserEvent::ReadStream {
                    command_id: self.tx.command_id(),
                    max_size: u64::try_from(max_size).unwrap_or(u64::MAX),
                    stream_id: self.stream_id,
                },
                handle: self.handle,
            });
        }

        let outcome = match self.pending_read.as_mut() {
            None => None,
            Some(answer) => ready!(Pin::new(answer).poll(context)).ok(),
        };
        self.pending_read = None;

        Poll::Ready(match outcome {
            None | Some(Outcome::Returned) => {
                Err(self.terminated("wt_receive_stream validate failed"))
            }
            Some(Outcome::Completed(Answer::Result(CommandResult::StreamData(mut data)))) => {
                self.stream_ended = data.is_empty();
                if data.len() > max_size {
                    self.read_buffer = data.split_off(max_size);
                }

                Ok(data)
            }
            Some(Outcome::Completed(_)) => Err(Error::effect_invalid()),
            Some(Outcome::Failed { error, reason }) => Err(Error::Command { error, reason }),
        })
    }

    fn terminated(&self, reason: &'static str) -> Error {
        self.termination(reason)
            .unwrap_or_else(Error::reactor_aborted)
    }

    fn termination(&self, reason: &'static str) -> Option<Error> {
        self.closed.borrow().as_ref().map(|closed| {
            let error = closed
                .receive_error
                .clone()
                .unwrap_or(CommandError::StreamTerminated { error_code: None });

            Error::command(error, reason)
        })
    }
}

impl AsyncRead for ReceiveStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let data = ready!(self.poll_data(context, buffer.remaining()))?;

        buffer.put_slice(&data);

        Poll::Ready(Ok(()))
    }
}

impl Drop for ReceiveStream {
    fn drop(&mut self) {
        if self.stream_ended || self.closed.borrow().is_some() {
            return;
        }

        self.tx.send(Command::Execute {
            event: Event::User {
                event: UserEvent::StopStream {
                    command_id: self.tx.command_id(),
                    error_code: ApplicationErrorCode::new(0),
                    stream_id: self.stream_id,
                },
                handle: self.handle,
            },
            reply: None,
        });
    }
}

/// Handle to the send direction of a stream.
#[derive(Debug)]
pub struct SendStream {
    closed: watch::Receiver<Option<StreamClosed>>,
    end_stream_sent: bool,
    handle: ConnectionHandle,
    pending_write: Option<Receiver<Outcome>>,
    session: Session,
    stream_id: StreamId,
    tx: CommandTx,
}

impl SendStream {
    /// Waits for the stream to close and returns how this direction ended.
    pub async fn closed(&self) -> Result<(), Error> {
        match wait_closed(&self.closed).await?.send_error {
            None => Ok(()),
            Some(error) => Err(Error::command(error, "wt_send_stream validate failed")),
        }
    }

    /// Returns a snapshot of the stream state.
    pub async fn diagnostics(&self) -> Result<StreamDiagnostics, Error> {
        if let Some(error) = self.termination("wt_stream validate failed") {
            return Err(error);
        }

        get_diagnostics(&self.tx, self.handle, self.stream_id)
            .await
            .unwrap_or_else(|| Err(self.terminated("wt_stream validate failed")))
    }

    /// Subscribes to the events of the stream.
    pub fn events(&self) -> UnboundedReceiver<StreamEvent> {
        subscribe(&self.tx, self.handle, self.stream_id)
    }

    /// Abandons sending on the stream.
    pub async fn reset(&mut self, error_code: ApplicationErrorCode) -> Result<(), Error> {
        if self.closed.borrow().is_some() {
            return Ok(());
        }

        let event = UserEvent::ResetStream {
            command_id: self.tx.command_id(),
            error_code,
            stream_id: self.stream_id,
        };

        terminate(&self.tx, self.handle, event).await
    }

    /// Returns the session of the stream.
    pub fn session(&self) -> &Session {
        &self.session
    }

    /// Returns the identifier of the stream.
    pub fn stream_id(&self) -> StreamId {
        self.stream_id
    }

    /// Writes data to the stream, ending it when `end_stream` is set.
    pub async fn write(&mut self, data: Bytes, end_stream: bool) -> Result<(), Error> {
        self.send_data(data, end_stream)?;

        future::poll_fn(|context| self.poll_pending_write(context)).await
    }

    fn poll_pending_write(&mut self, context: &mut Context<'_>) -> Poll<Result<(), Error>> {
        let Some(answer) = self.pending_write.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        let outcome = ready!(Pin::new(answer).poll(context)).ok();
        self.pending_write = None;

        Poll::Ready(match outcome {
            None | Some(Outcome::Returned) => {
                Err(self.terminated("wt_send_stream validate failed"))
            }
            Some(Outcome::Completed(_)) => Ok(()),
            Some(Outcome::Failed { error, reason }) => Err(Error::Command { error, reason }),
        })
    }

    fn send_data(&mut self, data: Bytes, end_stream: bool) -> Result<(), Error> {
        if let Some(error) = self.termination("wt_send_stream validate failed") {
            return if data.is_empty() && end_stream {
                Ok(())
            } else {
                Err(error)
            };
        }

        self.pending_write = self.tx.dispatch(Event::User {
            event: UserEvent::WriteStream {
                command_id: self.tx.command_id(),
                data,
                end_stream,
                stream_id: self.stream_id,
            },
            handle: self.handle,
        });
        self.end_stream_sent |= end_stream;

        Ok(())
    }

    fn terminated(&self, reason: &'static str) -> Error {
        self.termination(reason)
            .unwrap_or_else(Error::reactor_aborted)
    }

    fn termination(&self, reason: &'static str) -> Option<Error> {
        self.closed.borrow().as_ref().map(|closed| {
            let error = closed
                .send_error
                .clone()
                .unwrap_or(CommandError::StreamTerminated { error_code: None });

            Error::command(error, reason)
        })
    }
}

impl AsyncWrite for SendStream {
    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_pending_write(context).map_err(io::Error::from)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_pending_write(context))?;
        if !self.end_stream_sent {
            self.send_data(Bytes::new(), true)?;
        }

        self.poll_pending_write(context).map_err(io::Error::from)
    }

    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.poll_pending_write(context))?;
        if !buffer.is_empty() {
            self.send_data(Bytes::copy_from_slice(buffer), false)?;
        }

        Poll::Ready(Ok(buffer.len()))
    }
}

impl Drop for SendStream {
    fn drop(&mut self) {
        if self.end_stream_sent || self.closed.borrow().is_some() {
            return;
        }

        self.tx.send(Command::Execute {
            event: Event::User {
                event: UserEvent::ResetStream {
                    command_id: self.tx.command_id(),
                    error_code: ApplicationErrorCode::new(0),
                    stream_id: self.stream_id,
                },
                handle: self.handle,
            },
            reply: None,
        });
    }
}

pub(crate) fn split(
    rx: &StreamRx,
    session: &Session,
    tx: &CommandTx,
) -> (Option<SendStream>, Option<ReceiveStream>) {
    let send_stream = (rx.direction != StreamDirection::ReceiveOnly).then(|| SendStream {
        closed: rx.closed.clone(),
        end_stream_sent: false,
        handle: rx.handle,
        pending_write: None,
        session: session.clone(),
        stream_id: rx.stream_id,
        tx: tx.clone(),
    });
    let receive_stream = (rx.direction != StreamDirection::SendOnly).then(|| ReceiveStream {
        closed: rx.closed.clone(),
        handle: rx.handle,
        pending_read: None,
        read_buffer: Bytes::new(),
        session: session.clone(),
        stream_ended: false,
        stream_id: rx.stream_id,
        tx: tx.clone(),
    });

    (send_stream, receive_stream)
}

async fn get_diagnostics(
    tx: &CommandTx,
    handle: ConnectionHandle,
    stream_id: StreamId,
) -> Option<Result<StreamDiagnostics, Error>> {
    let answer = tx.dispatch(Event::User {
        event: UserEvent::GetStreamDiagnostics {
            command_id: tx.command_id(),
            stream_id,
        },
        handle,
    })?;

    match answer.await.ok()? {
        Outcome::Completed(Answer::Result(CommandResult::StreamDiagnostics(diagnostics))) => {
            Some(Ok(*diagnostics))
        }
        Outcome::Completed(_) => Some(Err(Error::effect_invalid())),
        Outcome::Failed { error, reason } => Some(Err(Error::Command { error, reason })),
        Outcome::Returned => None,
    }
}

fn subscribe(
    tx: &CommandTx,
    handle: ConnectionHandle,
    stream_id: StreamId,
) -> UnboundedReceiver<StreamEvent> {
    let (subscriber, events) = mpsc::unbounded_channel();

    tx.send(Command::SubscribeStream {
        handle,
        stream_id,
        tx: subscriber,
    });

    events
}

async fn terminate(
    tx: &CommandTx,
    handle: ConnectionHandle,
    event: UserEvent,
) -> Result<(), Error> {
    let Some(answer) = tx.dispatch(Event::User { event, handle }) else {
        return Ok(());
    };

    match answer.await {
        Err(_) | Ok(Outcome::Completed(_) | Outcome::Returned) => Ok(()),
        Ok(Outcome::Failed { error, reason }) => Err(Error::Command { error, reason }),
    }
}

async fn wait_closed(
    closed: &watch::Receiver<Option<StreamClosed>>,
) -> Result<StreamClosed, Error> {
    let mut closed = closed.clone();

    match closed.wait_for(Option::is_some).await {
        Err(_) => Err(Error::reactor_aborted()),
        Ok(closed) => closed.clone().ok_or_else(Error::reactor_aborted),
    }
}

#[cfg(test)]
mod tests;
