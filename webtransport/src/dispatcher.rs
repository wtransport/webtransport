//! Endpoint dispatcher.

use std::borrow::Cow;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use rustc_hash::FxHashMap;
use tokio::select;
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};
use tokio::sync::oneshot::{self, Receiver, Sender};
use tokio::sync::watch;
use tracing::debug;
use webtransport_protocol::constants::ERR_H3_NO_ERROR;
use webtransport_protocol::{
    ApplicationErrorCode, CommandError, CommandId, CommandResult, ConnectionEvent, Headers,
    SessionEvent, SessionId, StreamDirection, StreamEvent, StreamId, UserEffect, UserEvent,
};
use webtransport_runtime::{EffectRx, EventTx, Reactor};
use webtransport_transport::{ConnectionHandle, Effect, Event};

use crate::error::Error;
use crate::session::SessionResponse;

const DISPATCH_MESSAGES: usize = 64;

#[derive(Debug)]
pub(crate) enum Answer {
    Connection(ConnectionRx),
    Result(CommandResult),
    Session(SessionRx),
    Stream(StreamRx),
}

impl Answer {
    fn release_events(&self, tx: &CommandTx) -> Vec<Event> {
        match self {
            Self::Connection(rx) => vec![Event::User {
                event: UserEvent::CloseConnection {
                    command_id: tx.command_id(),
                    error_code: ERR_H3_NO_ERROR,
                    reason: None,
                },
                handle: rx.handle,
            }],
            Self::Result(_) => Vec::new(),
            Self::Session(rx) => vec![Event::User {
                event: UserEvent::CloseSession {
                    command_id: tx.command_id(),
                    error_code: ApplicationErrorCode::new(0),
                    reason: None,
                    session_id: rx.session_id,
                },
                handle: rx.handle,
            }],
            Self::Stream(rx) => {
                let mut events = Vec::new();

                if rx.direction != StreamDirection::ReceiveOnly {
                    events.push(Event::User {
                        event: UserEvent::ResetStream {
                            command_id: tx.command_id(),
                            error_code: ApplicationErrorCode::new(0),
                            stream_id: rx.stream_id,
                        },
                        handle: rx.handle,
                    });
                }
                if rx.direction != StreamDirection::SendOnly {
                    events.push(Event::User {
                        event: UserEvent::StopStream {
                            command_id: tx.command_id(),
                            error_code: ApplicationErrorCode::new(0),
                            stream_id: rx.stream_id,
                        },
                        handle: rx.handle,
                    });
                }

                events
            }
        }
    }
}

#[derive(Debug)]
pub(crate) struct CancelGuard {
    answer: Option<Receiver<Outcome>>,
    cancel_event: Option<Event>,
    tx: CommandTx,
}

impl CancelGuard {
    pub(crate) fn new(
        answer: Option<Receiver<Outcome>>,
        cancel_event: Option<Event>,
        tx: CommandTx,
    ) -> Self {
        Self {
            answer,
            cancel_event,
            tx,
        }
    }

    pub(crate) async fn outcome(mut self) -> Option<Outcome> {
        let outcome = match self.answer.as_mut() {
            None => None,
            Some(answer) => answer.await.ok(),
        };
        self.answer = None;

        outcome
    }
}

impl Drop for CancelGuard {
    fn drop(&mut self) {
        let Some(mut answer) = self.answer.take() else {
            return;
        };

        answer.close();
        match answer.try_recv() {
            Err(_) => {
                if let Some(event) = self.cancel_event.take() {
                    self.tx.send(Command::Execute { event, reply: None });
                }
            }
            Ok(Outcome::Completed(answer)) => {
                for event in answer.release_events(&self.tx) {
                    self.tx.send(Command::Execute { event, reply: None });
                }
            }
            Ok(Outcome::Failed { .. } | Outcome::Returned) => {}
        }
    }
}

#[derive(Debug)]
pub(crate) enum Command {
    Execute {
        event: Event,
        reply: Option<Sender<Outcome>>,
    },
    Shutdown {
        reply: Option<Sender<()>>,
    },
    SubscribeConnection {
        handle: ConnectionHandle,
        tx: UnboundedSender<ConnectionEvent>,
    },
    SubscribeSession {
        handle: ConnectionHandle,
        session_id: SessionId,
        tx: UnboundedSender<SessionEvent>,
    },
    SubscribeStream {
        handle: ConnectionHandle,
        stream_id: StreamId,
        tx: UnboundedSender<StreamEvent>,
    },
}

#[derive(Clone, Debug)]
pub(crate) struct CommandTx {
    next_command_id: Arc<AtomicU64>,
    tx: UnboundedSender<Command>,
}

impl CommandTx {
    pub(crate) fn command_id(&self) -> CommandId {
        CommandId::new(self.next_command_id.fetch_add(1, Ordering::Relaxed))
    }

    pub(crate) fn dispatch(&self, event: Event) -> Option<Receiver<Outcome>> {
        let (reply, answer) = oneshot::channel();

        self.send(Command::Execute {
            event,
            reply: Some(reply),
        })
        .then_some(answer)
    }

    pub(crate) fn send(&self, command: Command) -> bool {
        self.tx.send(command).is_ok()
    }
}

#[derive(Debug)]
pub(crate) struct ConnectionRx {
    pub(crate) closed: watch::Receiver<Option<CommandError>>,
    pub(crate) handle: ConnectionHandle,
    pub(crate) incoming_sessions: UnboundedReceiver<SessionRx>,
}

#[derive(Debug)]
pub(crate) enum Outcome {
    Completed(Answer),
    Failed {
        error: CommandError,
        reason: Cow<'static, str>,
    },
    Returned,
}

#[derive(Debug)]
pub(crate) struct SessionRx {
    pub(crate) closed: watch::Receiver<Option<CommandError>>,
    pub(crate) handle: ConnectionHandle,
    pub(crate) headers: Headers,
    pub(crate) incoming_bidirectional_streams: UnboundedReceiver<StreamRx>,
    pub(crate) incoming_unidirectional_streams: UnboundedReceiver<StreamRx>,
    pub(crate) path: String,
    pub(crate) ready: watch::Receiver<Option<SessionResponse>>,
    pub(crate) session_id: SessionId,
    pub(crate) wt_available_protocols: Option<Vec<String>>,
}

#[derive(Clone, Debug)]
pub(crate) struct StreamClosed {
    pub(crate) receive_error: Option<CommandError>,
    pub(crate) send_error: Option<CommandError>,
}

#[derive(Debug)]
pub(crate) struct StreamRx {
    pub(crate) closed: watch::Receiver<Option<StreamClosed>>,
    pub(crate) direction: StreamDirection,
    pub(crate) handle: ConnectionHandle,
    pub(crate) stream_id: StreamId,
}

pub(crate) async fn execute(
    tx: &CommandTx,
    closed: &watch::Receiver<Option<CommandError>>,
    reason: &'static str,
    event: Event,
    is_terminal: bool,
    cancel_event: Option<Event>,
) -> Result<Answer, Error> {
    if let Some(error) = closed.borrow().clone() {
        return if is_terminal {
            Ok(Answer::Result(CommandResult::None))
        } else {
            Err(Error::command(error, reason))
        };
    }

    let guard = CancelGuard::new(tx.dispatch(event), cancel_event, tx.clone());

    match guard.outcome().await {
        None | Some(Outcome::Returned) if is_terminal => Ok(Answer::Result(CommandResult::None)),
        None | Some(Outcome::Returned) => Err(terminated(closed, reason).await),
        Some(Outcome::Completed(answer)) => Ok(answer),
        Some(Outcome::Failed { error, reason }) => Err(Error::Command { error, reason }),
    }
}

pub(crate) fn spawn(
    reactor: Reactor,
    effect_rx: EffectRx,
    event_tx: EventTx,
    incoming_connections: Option<UnboundedSender<ConnectionRx>>,
) -> (CommandTx, watch::Receiver<bool>) {
    let (dispatcher, closed) = Dispatcher::new(effect_rx, event_tx, incoming_connections);
    let tx = dispatcher.tx.clone();

    drop(tokio::spawn(reactor.run()));
    drop(tokio::spawn(dispatcher.run()));

    (tx, closed)
}

pub(crate) async fn terminated(
    closed: &watch::Receiver<Option<CommandError>>,
    reason: &'static str,
) -> Error {
    let mut closed = closed.clone();

    match closed.wait_for(Option::is_some).await {
        Err(_) => Error::reactor_aborted(),
        Ok(error) => error.clone().map_or_else(Error::reactor_aborted, |error| {
            Error::command(error, reason)
        }),
    }
}

#[derive(Debug)]
struct ConnectionTx {
    closed: watch::Sender<Option<CommandError>>,
    incoming_sessions: UnboundedSender<SessionRx>,
    rx: Option<ConnectionRx>,
    sessions: FxHashMap<SessionId, SessionTx>,
    streams: FxHashMap<StreamId, StreamTx>,
    subscribers: Vec<UnboundedSender<ConnectionEvent>>,
}

#[derive(Debug)]
struct Dispatcher {
    command_rx: UnboundedReceiver<Command>,
    connections: FxHashMap<ConnectionHandle, ConnectionTx>,
    effect_rx: EffectRx,
    endpoint_closed: watch::Sender<bool>,
    event_tx: EventTx,
    incoming_connections: Option<UnboundedSender<ConnectionRx>>,
    is_shutdown: bool,
    pending_commands: FxHashMap<CommandId, Sender<Outcome>>,
    shutdown_replies: Vec<Sender<()>>,
    tx: CommandTx,
}

impl Dispatcher {
    fn new(
        effect_rx: EffectRx,
        event_tx: EventTx,
        incoming_connections: Option<UnboundedSender<ConnectionRx>>,
    ) -> (Self, watch::Receiver<bool>) {
        let (tx, command_rx) = mpsc::unbounded_channel();
        let (endpoint_closed, closed) = watch::channel(false);
        let dispatcher = Self {
            command_rx,
            connections: FxHashMap::default(),
            effect_rx,
            endpoint_closed,
            event_tx,
            incoming_connections,
            is_shutdown: false,
            pending_commands: FxHashMap::default(),
            shutdown_replies: Vec::new(),
            tx: CommandTx {
                next_command_id: Arc::new(AtomicU64::new(0)),
                tx,
            },
        };

        (dispatcher, closed)
    }

    fn answer(&self, reply: Sender<Outcome>, outcome: Outcome) {
        if let Err(Outcome::Completed(answer)) = reply.send(outcome) {
            for event in answer.release_events(&self.tx) {
                self.event_tx.send(event).ok();
            }
        }
    }

    fn handle_command(&mut self, command: Command) {
        match command {
            Command::Execute { event, reply } => {
                let command_id = match &event {
                    Event::CancelCreateConnectionCommand { .. } | Event::Shutdown => None,
                    Event::CreateConnection { command_id, .. } => Some(*command_id),
                    Event::User { event, .. } => event.dispatched_command_id(),
                };

                if let (Some(command_id), Some(reply)) = (command_id, reply) {
                    self.pending_commands.insert(command_id, reply);
                }
                self.event_tx.send(event).ok();
            }
            Command::Shutdown { reply } => {
                self.shutdown_replies.extend(reply);
                if !self.is_shutdown {
                    self.is_shutdown = true;
                    self.incoming_connections = None;
                    self.event_tx.send(Event::Shutdown).ok();
                }
            }
            Command::SubscribeConnection { handle, tx } => {
                if let Some(connection) = self.connections.get_mut(&handle) {
                    connection.subscribers.push(tx);
                }
            }
            Command::SubscribeSession {
                handle,
                session_id,
                tx,
            } => {
                if let Some(session) = self
                    .connections
                    .get_mut(&handle)
                    .and_then(|connection| connection.sessions.get_mut(&session_id))
                {
                    session.subscribers.push(tx);
                }
            }
            Command::SubscribeStream {
                handle,
                stream_id,
                tx,
            } => {
                if let Some(stream) = self
                    .connections
                    .get_mut(&handle)
                    .and_then(|connection| connection.streams.get_mut(&stream_id))
                {
                    stream.subscribers.push(tx);
                }
            }
        }
    }

    fn handle_effect(&mut self, effect: Effect) {
        match effect {
            Effect::CompleteCommand { command_id, handle } => {
                let Some(reply) = self.pending_commands.remove(&command_id) else {
                    return;
                };
                let outcome = self
                    .connections
                    .get_mut(&handle)
                    .and_then(|connection| connection.rx.take())
                    .map_or(Outcome::Returned, |rx| {
                        Outcome::Completed(Answer::Connection(rx))
                    });

                self.answer(reply, outcome);
            }
            Effect::FailCommand {
                command_id,
                error,
                reason,
            } => {
                if let Some(reply) = self.pending_commands.remove(&command_id) {
                    self.answer(reply, Outcome::Failed { error, reason });
                }
            }
            Effect::SpawnConnection { handle } => {
                let (closed_tx, closed) = watch::channel(None);
                let (incoming_sessions_tx, incoming_sessions) = mpsc::unbounded_channel();

                self.connections.insert(
                    handle,
                    ConnectionTx {
                        closed: closed_tx,
                        incoming_sessions: incoming_sessions_tx,
                        rx: Some(ConnectionRx {
                            closed,
                            handle,
                            incoming_sessions,
                        }),
                        sessions: FxHashMap::default(),
                        streams: FxHashMap::default(),
                        subscribers: Vec::new(),
                    },
                );
            }
            Effect::User { effects, handle } => {
                for effect in effects {
                    self.handle_user_effect(handle, effect);
                }
            }
        }
    }

    fn handle_user_effect(&mut self, handle: ConnectionHandle, effect: UserEffect) {
        match effect {
            UserEffect::CompleteCommand { command_id, result } => {
                let Some(reply) = self.pending_commands.remove(&command_id) else {
                    return;
                };
                let connection = self.connections.get_mut(&handle);
                let answer = match (result, connection) {
                    (CommandResult::SessionId(session_id), Some(connection)) => connection
                        .sessions
                        .get_mut(&session_id)
                        .and_then(|session| session.rx.take())
                        .map(Answer::Session),
                    (CommandResult::StreamId(stream_id), Some(connection)) => connection
                        .streams
                        .get_mut(&stream_id)
                        .and_then(|stream| stream.rx.take())
                        .map(Answer::Stream),
                    (result, _) => Some(Answer::Result(result)),
                };

                self.answer(reply, answer.map_or(Outcome::Returned, Outcome::Completed));
            }
            UserEffect::EmitConnectionEvent { event } => {
                let Some(connection) = self.connections.get_mut(&handle) else {
                    return;
                };

                match &event {
                    ConnectionEvent::Closed { error } => {
                        connection
                            .closed
                            .send_replace(Some(CommandError::ConnectionTerminated {
                                error: Some(Arc::clone(error)),
                            }));
                    }
                    ConnectionEvent::Established => {
                        if let Some(incoming_connections) = &self.incoming_connections
                            && let Some(rx) = connection.rx.take()
                        {
                            incoming_connections.send(rx).ok();
                        }
                    }
                    ConnectionEvent::MaxStreamsBidiUpdated
                    | ConnectionEvent::MaxStreamsUniUpdated => {}
                }

                let is_closed = matches!(event, ConnectionEvent::Closed { .. });
                connection
                    .subscribers
                    .retain(|tx| tx.send(event.clone()).is_ok());
                if is_closed {
                    self.connections.remove(&handle);
                }
            }
            UserEffect::EmitSessionEvent { event, session_id } => {
                let Some(connection) = self.connections.get_mut(&handle) else {
                    return;
                };

                if let SessionEvent::Pending {
                    headers,
                    path,
                    wt_available_protocols,
                }
                | SessionEvent::RequestReceived {
                    headers,
                    path,
                    wt_available_protocols,
                } = &event
                {
                    let (mut session, rx) = SessionTx::new(
                        handle,
                        headers.clone(),
                        path.clone(),
                        session_id,
                        wt_available_protocols.clone(),
                    );

                    if matches!(event, SessionEvent::RequestReceived { .. }) {
                        connection.incoming_sessions.send(rx).ok();
                    } else {
                        session.rx = Some(rx);
                    }
                    connection.sessions.insert(session_id, session);
                }

                let Some(session) = connection.sessions.get_mut(&session_id) else {
                    return;
                };

                match &event {
                    SessionEvent::Closed {
                        connection_error,
                        error,
                    } => {
                        session.closed.send_replace(Some(match connection_error {
                            None => CommandError::SessionTerminated {
                                error: Some(Arc::clone(error)),
                            },
                            Some(connection_error) => CommandError::ConnectionTerminated {
                                error: Some(Arc::clone(connection_error)),
                            },
                        }));
                    }
                    SessionEvent::Ready {
                        response_headers,
                        status_code,
                        wt_protocol,
                    } => {
                        session.ready.send_replace(Some(SessionResponse {
                            headers: response_headers.clone(),
                            status_code: *status_code,
                            wt_protocol: wt_protocol.clone(),
                        }));
                    }
                    _ => {}
                }

                let is_closed = matches!(event, SessionEvent::Closed { .. });
                session
                    .subscribers
                    .retain(|tx| tx.send(event.clone()).is_ok());
                if is_closed {
                    connection.sessions.remove(&session_id);
                }
            }
            UserEffect::EmitStreamEvent { event, stream_id } => {
                let Some(connection) = self.connections.get_mut(&handle) else {
                    return;
                };

                if let StreamEvent::Opened {
                    direction,
                    is_peer_initiated,
                    session_id,
                } = &event
                {
                    let (closed_tx, closed) = watch::channel(None);
                    let rx = StreamRx {
                        closed,
                        direction: *direction,
                        handle,
                        stream_id,
                    };
                    let mut stream = StreamTx {
                        closed: closed_tx,
                        rx: None,
                        subscribers: Vec::new(),
                    };

                    match connection.sessions.get(session_id) {
                        Some(session) if *is_peer_initiated => {
                            if *direction == StreamDirection::Bidirectional {
                                session.incoming_bidirectional_streams.send(rx).ok();
                            } else {
                                session.incoming_unidirectional_streams.send(rx).ok();
                            }
                        }
                        _ => stream.rx = Some(rx),
                    }
                    connection.streams.insert(stream_id, stream);
                }

                let Some(stream) = connection.streams.get_mut(&stream_id) else {
                    return;
                };

                if let StreamEvent::Closed {
                    receive_error,
                    send_error,
                } = &event
                {
                    stream.closed.send_replace(Some(StreamClosed {
                        receive_error: receive_error.clone(),
                        send_error: send_error.clone(),
                    }));
                }

                let is_closed = matches!(event, StreamEvent::Closed { .. });
                stream
                    .subscribers
                    .retain(|tx| tx.send(event.clone()).is_ok());
                if is_closed {
                    connection.streams.remove(&stream_id);
                }
            }
            UserEffect::FailCommand {
                command_id,
                error,
                reason,
            } => {
                if let Some(reply) = self.pending_commands.remove(&command_id) {
                    self.answer(reply, Outcome::Failed { error, reason });
                }
            }
            UserEffect::ReturnCommand { command_id } => {
                if let Some(reply) = self.pending_commands.remove(&command_id) {
                    self.answer(reply, Outcome::Returned);
                }
            }
        }
    }

    async fn run(mut self) {
        let mut commands = Vec::new();
        let mut effects = Vec::new();

        loop {
            select! {
                count = self.effect_rx.recv_many(&mut effects, DISPATCH_MESSAGES) => {
                    if count == 0 {
                        break;
                    }

                    for effect in effects.drain(..) {
                        self.handle_effect(effect);
                    }
                }
                _ = self.command_rx.recv_many(&mut commands, DISPATCH_MESSAGES) => {
                    for command in commands.drain(..) {
                        self.handle_command(command);
                    }
                }
            }
        }

        if self.is_shutdown {
            self.endpoint_closed.send_replace(true);
        } else {
            debug!("runtime_reactor abort");
        }
        for reply in self.shutdown_replies.drain(..) {
            reply.send(()).ok();
        }
    }
}

#[derive(Debug)]
struct SessionTx {
    closed: watch::Sender<Option<CommandError>>,
    incoming_bidirectional_streams: UnboundedSender<StreamRx>,
    incoming_unidirectional_streams: UnboundedSender<StreamRx>,
    ready: watch::Sender<Option<SessionResponse>>,
    rx: Option<SessionRx>,
    subscribers: Vec<UnboundedSender<SessionEvent>>,
}

impl SessionTx {
    fn new(
        handle: ConnectionHandle,
        headers: Headers,
        path: String,
        session_id: SessionId,
        wt_available_protocols: Option<Vec<String>>,
    ) -> (Self, SessionRx) {
        let (closed_tx, closed) = watch::channel(None);
        let (ready_tx, ready) = watch::channel(None);
        let (incoming_bidirectional_streams_tx, incoming_bidirectional_streams) =
            mpsc::unbounded_channel();
        let (incoming_unidirectional_streams_tx, incoming_unidirectional_streams) =
            mpsc::unbounded_channel();
        let tx = Self {
            closed: closed_tx,
            incoming_bidirectional_streams: incoming_bidirectional_streams_tx,
            incoming_unidirectional_streams: incoming_unidirectional_streams_tx,
            ready: ready_tx,
            rx: None,
            subscribers: Vec::new(),
        };
        let rx = SessionRx {
            closed,
            handle,
            headers,
            incoming_bidirectional_streams,
            incoming_unidirectional_streams,
            path,
            ready,
            session_id,
            wt_available_protocols,
        };

        (tx, rx)
    }
}

#[derive(Debug)]
struct StreamTx {
    closed: watch::Sender<Option<StreamClosed>>,
    rx: Option<StreamRx>,
    subscribers: Vec<UnboundedSender<StreamEvent>>,
}

#[cfg(test)]
mod tests;
