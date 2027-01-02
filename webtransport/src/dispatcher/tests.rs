//! Unit tests for the `crate::dispatcher` module.

use std::sync::Arc;

use bytes::Bytes;
use rstest::rstest;
use tokio::sync::mpsc::{self, UnboundedReceiver};
use tokio::sync::oneshot::error::{RecvError, TryRecvError};
use tokio::sync::oneshot::{self, Receiver};
use tokio::sync::watch;
use tokio::test as tokio_test;
use webtransport_protocol::constants::ERR_H3_NO_ERROR;
use webtransport_protocol::{
    ApplicationErrorCode, CommandError, CommandId, CommandResult, ConnectionError, ConnectionEvent,
    ConnectionTermination, SessionError, SessionEvent, SessionId, StreamDirection, StreamEvent,
    StreamId, UserEffect, UserEvent,
};
use webtransport_runtime::{Channels, EffectTx, EventRx};
use webtransport_transport::{ConnectionHandle, Effect, Event};

use super::*;
use crate::error::Error;
use crate::session::SessionResponse;

fn close_connection(dispatcher: &mut Dispatcher) {
    dispatcher.handle_user_effect(
        mock_handle(),
        UserEffect::EmitConnectionEvent {
            event: ConnectionEvent::Closed {
                error: mock_connection_error(),
            },
        },
    );
}

fn create_dispatcher() -> (Dispatcher, EffectTx, EventRx) {
    let channels = Channels::new();
    let (dispatcher, _closed) = Dispatcher::new(channels.effect_rx, channels.event_tx, None);

    (dispatcher, channels.effect_tx, channels.event_rx)
}

fn create_server_dispatcher() -> (Dispatcher, EventRx, UnboundedReceiver<ConnectionRx>) {
    let channels = Channels::new();
    let (incoming_connections_tx, incoming_connections) = mpsc::unbounded_channel();
    let (dispatcher, _closed) = Dispatcher::new(
        channels.effect_rx,
        channels.event_tx,
        Some(incoming_connections_tx),
    );

    (dispatcher, channels.event_rx, incoming_connections)
}

fn execute_command(dispatcher: &mut Dispatcher, command_id: u64) -> Receiver<Outcome> {
    let (reply, answer) = oneshot::channel();

    dispatcher.handle_command(Command::Execute {
        event: mock_event(command_id),
        reply: Some(reply),
    });

    answer
}

fn mock_connection_error() -> Arc<ConnectionError> {
    Arc::new(ConnectionError {
        h3_error_code: None,
        quic_error_code: None,
        reason: None,
        termination: ConnectionTermination::LocalClose,
    })
}

fn mock_event(command_id: u64) -> Event {
    Event::User {
        event: UserEvent::GetConnectionDiagnostics {
            command_id: CommandId::new(command_id),
        },
        handle: mock_handle(),
    }
}

fn mock_handle() -> ConnectionHandle {
    ConnectionHandle::new(1)
}

fn mock_session_error() -> Arc<SessionError> {
    Arc::new(SessionError {
        error_code: Some(ApplicationErrorCode::new(7)),
        reason: None,
        response_headers: None,
        status_code: None,
    })
}

fn open_connection(dispatcher: &mut Dispatcher) -> ConnectionRx {
    let (reply, mut answer) = oneshot::channel();
    dispatcher.handle_command(Command::Execute {
        event: Event::CreateConnection {
            authority: "localhost".to_owned(),
            command_id: CommandId::new(100),
            remote_addresses: Vec::new(),
            server_name: "localhost".to_owned(),
        },
        reply: Some(reply),
    });
    dispatcher.handle_effect(Effect::SpawnConnection {
        handle: mock_handle(),
    });
    dispatcher.handle_effect(Effect::CompleteCommand {
        command_id: CommandId::new(100),
        handle: mock_handle(),
    });
    let Ok(Outcome::Completed(Answer::Connection(rx))) = answer.try_recv() else {
        assert_eq!("connection", "other");
        unreachable!()
    };

    rx
}

fn open_session(dispatcher: &mut Dispatcher, session_id: u64) -> SessionRx {
    let mut answer = execute_command(dispatcher, 200);
    dispatcher.handle_user_effect(
        mock_handle(),
        UserEffect::EmitSessionEvent {
            event: SessionEvent::Pending {
                headers: Vec::new(),
                path: "/".to_owned(),
                wt_available_protocols: None,
            },
            session_id: SessionId::new(session_id),
        },
    );
    dispatcher.handle_user_effect(
        mock_handle(),
        UserEffect::CompleteCommand {
            command_id: CommandId::new(200),
            result: CommandResult::SessionId(SessionId::new(session_id)),
        },
    );
    let Ok(Outcome::Completed(Answer::Session(rx))) = answer.try_recv() else {
        assert_eq!("session", "other");
        unreachable!()
    };

    rx
}

fn open_stream(
    dispatcher: &mut Dispatcher,
    stream_id: u64,
    direction: StreamDirection,
    is_peer_initiated: bool,
) {
    dispatcher.handle_user_effect(
        mock_handle(),
        UserEffect::EmitStreamEvent {
            event: StreamEvent::Opened {
                direction,
                is_peer_initiated,
                session_id: SessionId::new(0),
            },
            stream_id: StreamId::new(stream_id),
        },
    );
}

#[test]
fn test_answer_to_dropped_reply_releases_entity() {
    let (mut dispatcher, _effect_tx, mut event_rx) = create_dispatcher();
    let _connection = open_connection(&mut dispatcher);
    let answer = execute_command(&mut dispatcher, 200);
    dispatcher.handle_user_effect(
        mock_handle(),
        UserEffect::EmitSessionEvent {
            event: SessionEvent::Pending {
                headers: Vec::new(),
                path: "/".to_owned(),
                wt_available_protocols: None,
            },
            session_id: SessionId::new(0),
        },
    );
    while event_rx.try_recv().is_ok() {}
    drop(answer);

    dispatcher.handle_user_effect(
        mock_handle(),
        UserEffect::CompleteCommand {
            command_id: CommandId::new(200),
            result: CommandResult::SessionId(SessionId::new(0)),
        },
    );

    assert!(matches!(
        event_rx.try_recv(),
        Ok(Event::User {
            event: UserEvent::CloseSession { session_id, .. },
            ..
        }) if session_id == SessionId::new(0)
    ));
}

#[tokio_test]
async fn test_cancel_guard_dropped_after_completion_releases_connection() {
    let (mut dispatcher, _effect_tx, event_rx) = create_dispatcher();
    let tx = dispatcher.tx.clone();
    let rx = open_connection(&mut dispatcher);
    let (reply, answer) = oneshot::channel();
    let guard = CancelGuard::new(Some(answer), Some(mock_event(1)), tx);
    let Ok(()) = reply.send(Outcome::Completed(Answer::Connection(rx))) else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    drop(guard);

    assert!(matches!(
        dispatcher.command_rx.try_recv(),
        Ok(Command::Execute {
            event: Event::User {
                event: UserEvent::CloseConnection { error_code, reason: None, .. },
                handle,
            },
            reply: None,
        }) if error_code == ERR_H3_NO_ERROR && handle == mock_handle()
    ));
    assert!(dispatcher.command_rx.is_empty());
    assert!(!event_rx.is_empty());
}

#[tokio_test]
async fn test_cancel_guard_dropped_after_completion_releases_session() {
    let (mut dispatcher, _effect_tx, _event_rx) = create_dispatcher();
    let tx = dispatcher.tx.clone();
    let _connection = open_connection(&mut dispatcher);
    let rx = open_session(&mut dispatcher, 4);
    let (reply, answer) = oneshot::channel();
    let guard = CancelGuard::new(Some(answer), Some(mock_event(1)), tx);
    let Ok(()) = reply.send(Outcome::Completed(Answer::Session(rx))) else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    drop(guard);

    assert!(matches!(
        dispatcher.command_rx.try_recv(),
        Ok(Command::Execute {
            event: Event::User {
                event: UserEvent::CloseSession { error_code, reason: None, session_id, .. },
                ..
            },
            reply: None,
        }) if error_code == ApplicationErrorCode::new(0) && session_id == SessionId::new(4)
    ));
    assert!(dispatcher.command_rx.is_empty());
}

#[rstest]
#[case::bidirectional(StreamDirection::Bidirectional, true, true)]
#[case::receive_only(StreamDirection::ReceiveOnly, false, true)]
#[case::send_only(StreamDirection::SendOnly, true, false)]
#[tokio::test]
async fn test_cancel_guard_dropped_after_completion_releases_stream(
    #[case] direction: StreamDirection,
    #[case] is_reset: bool,
    #[case] is_stopped: bool,
) {
    let (mut dispatcher, _effect_tx, _event_rx) = create_dispatcher();
    let tx = dispatcher.tx.clone();
    let (_closed_tx, closed) = watch::channel(None);
    let rx = StreamRx {
        closed,
        direction,
        handle: mock_handle(),
        stream_id: StreamId::new(8),
    };
    let (reply, answer) = oneshot::channel();
    let guard = CancelGuard::new(Some(answer), Some(mock_event(1)), tx);
    let Ok(()) = reply.send(Outcome::Completed(Answer::Stream(rx))) else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let mut events = Vec::new();

    drop(guard);

    while let Ok(Command::Execute { event, reply: None }) = dispatcher.command_rx.try_recv() {
        events.push(event);
    }
    assert_eq!(
        events.len(),
        usize::from(is_reset) + usize::from(is_stopped)
    );
    assert_eq!(
        events.iter().any(|event| matches!(
            event,
            Event::User {
                event: UserEvent::ResetStream { stream_id, .. },
                ..
            } if *stream_id == StreamId::new(8)
        )),
        is_reset
    );
    assert_eq!(
        events.iter().any(|event| matches!(
            event,
            Event::User {
                event: UserEvent::StopStream { stream_id, .. },
                ..
            } if *stream_id == StreamId::new(8)
        )),
        is_stopped
    );
}

#[rstest]
#[case::failed(Outcome::Failed { error: CommandError::Invalid, reason: "failed".into() })]
#[case::result(Outcome::Completed(Answer::Result(CommandResult::None)))]
#[case::returned(Outcome::Returned)]
#[tokio::test]
async fn test_cancel_guard_dropped_after_other_outcome_sends_nothing(#[case] outcome: Outcome) {
    let (dispatcher, _effect_tx, _event_rx) = create_dispatcher();
    let (reply, answer) = oneshot::channel();
    let guard = CancelGuard::new(Some(answer), Some(mock_event(1)), dispatcher.tx.clone());
    let Ok(()) = reply.send(outcome) else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    drop(guard);

    assert!(dispatcher.command_rx.is_empty());
}

#[tokio_test]
async fn test_cancel_guard_dropped_before_answer_sends_cancel_event() {
    let (mut dispatcher, _effect_tx, _event_rx) = create_dispatcher();
    let (_reply, answer) = oneshot::channel();
    let cancel_event = Event::CancelCreateConnectionCommand {
        command_id: CommandId::new(1),
    };
    let guard = CancelGuard::new(Some(answer), Some(cancel_event), dispatcher.tx.clone());

    drop(guard);

    assert!(matches!(
        dispatcher.command_rx.try_recv(),
        Ok(Command::Execute {
            event: Event::CancelCreateConnectionCommand { command_id },
            reply: None,
        }) if command_id == CommandId::new(1)
    ));
}

#[tokio_test]
async fn test_cancel_guard_dropped_before_answer_without_cancel_event_sends_nothing() {
    let (dispatcher, _effect_tx, _event_rx) = create_dispatcher();
    let (_reply, answer) = oneshot::channel();
    let guard = CancelGuard::new(Some(answer), None, dispatcher.tx.clone());

    drop(guard);

    assert!(dispatcher.command_rx.is_empty());
}

#[tokio_test]
async fn test_cancel_guard_outcome_returns_outcome_without_cancelling() {
    let (dispatcher, _effect_tx, _event_rx) = create_dispatcher();
    let (reply, answer) = oneshot::channel();
    let guard = CancelGuard::new(Some(answer), Some(mock_event(1)), dispatcher.tx.clone());
    let Ok(()) = reply.send(Outcome::Returned) else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    let outcome = guard.outcome().await;

    assert!(matches!(outcome, Some(Outcome::Returned)));
    assert!(dispatcher.command_rx.is_empty());
}

#[tokio_test]
async fn test_cancel_guard_outcome_with_dropped_reply_returns_none() {
    let (dispatcher, _effect_tx, _event_rx) = create_dispatcher();
    let (reply, answer) = oneshot::channel();
    let guard = CancelGuard::new(Some(answer), None, dispatcher.tx.clone());
    drop(reply);

    let outcome = guard.outcome().await;

    assert!(outcome.is_none());
}

#[tokio_test]
async fn test_cancel_guard_outcome_without_answer_returns_none() {
    let (dispatcher, _effect_tx, _event_rx) = create_dispatcher();
    let guard = CancelGuard::new(None, Some(mock_event(1)), dispatcher.tx.clone());

    let outcome = guard.outcome().await;

    assert!(outcome.is_none());
}

#[test]
fn test_command_tx_command_id_allocates_consecutive_identifiers() {
    let (dispatcher, _effect_tx, _event_rx) = create_dispatcher();
    let tx = dispatcher.tx.clone();

    let command_ids = [tx.command_id(), dispatcher.tx.command_id(), tx.command_id()];

    assert_eq!(
        command_ids,
        [CommandId::new(0), CommandId::new(1), CommandId::new(2)]
    );
}

#[test]
fn test_command_tx_dispatch_after_dispatcher_dropped_returns_none() {
    let (dispatcher, _effect_tx, _event_rx) = create_dispatcher();
    let tx = dispatcher.tx.clone();
    drop(dispatcher);

    let answer = tx.dispatch(mock_event(1));

    assert!(answer.is_none());
    assert!(!tx.send(Command::Shutdown { reply: None }));
}

#[test]
fn test_command_tx_dispatch_sends_execute_command() {
    let (mut dispatcher, _effect_tx, _event_rx) = create_dispatcher();

    let answer = dispatcher.tx.dispatch(mock_event(1));

    assert!(answer.is_some());
    assert!(matches!(
        dispatcher.command_rx.try_recv(),
        Ok(Command::Execute {
            event: Event::User { .. },
            reply: Some(_),
        })
    ));
}

#[tokio_test]
async fn test_execute_completed_returns_answer() {
    let (dispatcher, effect_tx, mut event_rx) = create_dispatcher();
    let tx = dispatcher.tx.clone();
    let (_closed_tx, closed) = watch::channel(None);
    drop(tokio::spawn(dispatcher.run()));
    let reactor = async {
        let Some(Event::User { .. }) = event_rx.recv().await else {
            assert_eq!("user", "other");
            unreachable!()
        };
        let Ok(()) = effect_tx.send(Effect::User {
            effects: vec![UserEffect::CompleteCommand {
                command_id: CommandId::new(1),
                result: CommandResult::DatagramSent(true),
            }],
            handle: mock_handle(),
        }) else {
            assert_eq!("ok", "err");
            unreachable!()
        };
    };

    let (result, ()) = tokio::join!(
        execute(
            &tx,
            &closed,
            "wt_session validate failed",
            mock_event(1),
            false,
            None
        ),
        reactor
    );

    assert!(matches!(
        result,
        Ok(Answer::Result(CommandResult::DatagramSent(true)))
    ));
}

#[tokio_test]
async fn test_execute_failed_returns_command_error() {
    let (dispatcher, effect_tx, mut event_rx) = create_dispatcher();
    let tx = dispatcher.tx.clone();
    let (_closed_tx, closed) = watch::channel(None);
    drop(tokio::spawn(dispatcher.run()));
    let reactor = async {
        let Some(Event::User { .. }) = event_rx.recv().await else {
            assert_eq!("user", "other");
            unreachable!()
        };
        let Ok(()) = effect_tx.send(Effect::User {
            effects: vec![UserEffect::FailCommand {
                command_id: CommandId::new(1),
                error: CommandError::Invalid,
                reason: "wt_stream validate failed".into(),
            }],
            handle: mock_handle(),
        }) else {
            assert_eq!("ok", "err");
            unreachable!()
        };
    };

    let (result, ()) = tokio::join!(
        execute(
            &tx,
            &closed,
            "wt_session validate failed",
            mock_event(1),
            true,
            None
        ),
        reactor
    );

    assert!(matches!(
        result,
        Err(Error::Command {
            error: CommandError::Invalid,
            reason,
        }) if reason == "wt_stream validate failed"
    ));
}

#[rstest]
#[case::non_terminal(false)]
#[case::terminal(true)]
#[tokio::test]
async fn test_execute_on_terminated_entity_sends_nothing(#[case] is_terminal: bool) {
    let (dispatcher, _effect_tx, _event_rx) = create_dispatcher();
    let (_closed_tx, closed) = watch::channel(Some(CommandError::Cancelled));

    let result = execute(
        &dispatcher.tx,
        &closed,
        "wt_session validate failed",
        mock_event(1),
        is_terminal,
        None,
    )
    .await;

    if is_terminal {
        assert!(matches!(result, Ok(Answer::Result(CommandResult::None))));
    } else {
        assert!(matches!(
            result,
            Err(Error::Command {
                error: CommandError::Cancelled,
                reason,
            }) if reason == "wt_session validate failed"
        ));
    }
    assert!(dispatcher.command_rx.is_empty());
}

#[tokio_test]
async fn test_execute_returned_reports_termination() {
    let (dispatcher, effect_tx, mut event_rx) = create_dispatcher();
    let tx = dispatcher.tx.clone();
    let (closed_tx, closed) = watch::channel(None);
    drop(tokio::spawn(dispatcher.run()));
    let reactor = async {
        let Some(Event::User { .. }) = event_rx.recv().await else {
            assert_eq!("user", "other");
            unreachable!()
        };
        let Ok(()) = effect_tx.send(Effect::User {
            effects: vec![UserEffect::ReturnCommand {
                command_id: CommandId::new(1),
            }],
            handle: mock_handle(),
        }) else {
            assert_eq!("ok", "err");
            unreachable!()
        };
        closed_tx.send_replace(Some(CommandError::SessionTerminated { error: None }));
    };

    let (result, ()) = tokio::join!(
        execute(
            &tx,
            &closed,
            "wt_session validate failed",
            mock_event(1),
            false,
            None
        ),
        reactor
    );

    assert!(matches!(
        result,
        Err(Error::Command {
            error: CommandError::SessionTerminated { error: None },
            reason,
        }) if reason == "wt_session validate failed"
    ));
}

#[tokio_test]
async fn test_execute_returned_terminal_succeeds() {
    let (dispatcher, effect_tx, mut event_rx) = create_dispatcher();
    let tx = dispatcher.tx.clone();
    let (_closed_tx, closed) = watch::channel(None);
    drop(tokio::spawn(dispatcher.run()));
    let reactor = async {
        let Some(Event::User { .. }) = event_rx.recv().await else {
            assert_eq!("user", "other");
            unreachable!()
        };
        let Ok(()) = effect_tx.send(Effect::User {
            effects: vec![UserEffect::ReturnCommand {
                command_id: CommandId::new(1),
            }],
            handle: mock_handle(),
        }) else {
            assert_eq!("ok", "err");
            unreachable!()
        };
    };

    let (result, ()) = tokio::join!(
        execute(
            &tx,
            &closed,
            "wt_session validate failed",
            mock_event(1),
            true,
            None
        ),
        reactor
    );

    assert!(matches!(result, Ok(Answer::Result(CommandResult::None))));
}

#[rstest]
#[case::non_terminal(false)]
#[case::terminal(true)]
#[tokio::test]
async fn test_execute_without_dispatcher_and_termination(#[case] is_terminal: bool) {
    let (dispatcher, _effect_tx, _event_rx) = create_dispatcher();
    let tx = dispatcher.tx.clone();
    let (closed_tx, closed) = watch::channel(None);
    drop(dispatcher);
    drop(closed_tx);

    let result = execute(
        &tx,
        &closed,
        "wt_session validate failed",
        mock_event(1),
        is_terminal,
        None,
    )
    .await;

    if is_terminal {
        assert!(matches!(result, Ok(Answer::Result(CommandResult::None))));
    } else {
        assert!(matches!(
            result,
            Err(Error::Internal { reason }) if reason == "runtime_reactor abort"
        ));
    }
}

#[test]
fn test_handle_command_execute_cancel_event_forwards_event_without_tracking() {
    let (mut dispatcher, _effect_tx, mut event_rx) = create_dispatcher();
    let (reply, mut answer) = oneshot::channel();

    dispatcher.handle_command(Command::Execute {
        event: Event::CancelCreateConnectionCommand {
            command_id: CommandId::new(1),
        },
        reply: Some(reply),
    });

    assert!(matches!(
        event_rx.try_recv(),
        Ok(Event::CancelCreateConnectionCommand { command_id }) if command_id == CommandId::new(1)
    ));
    assert!(dispatcher.pending_commands.is_empty());
    assert!(matches!(answer.try_recv(), Err(TryRecvError::Closed)));
}

#[test]
fn test_handle_command_execute_forwards_event_and_tracks_reply() {
    let (mut dispatcher, _effect_tx, mut event_rx) = create_dispatcher();

    let _answer = execute_command(&mut dispatcher, 1);

    assert!(matches!(
        event_rx.try_recv(),
        Ok(Event::User {
            event: UserEvent::GetConnectionDiagnostics { command_id },
            handle,
        }) if command_id == CommandId::new(1) && handle == mock_handle()
    ));
    assert!(dispatcher.pending_commands.contains_key(&CommandId::new(1)));
}

#[test]
fn test_handle_command_execute_without_reply_forwards_event_without_tracking() {
    let (mut dispatcher, _effect_tx, mut event_rx) = create_dispatcher();

    dispatcher.handle_command(Command::Execute {
        event: mock_event(1),
        reply: None,
    });

    assert!(matches!(event_rx.try_recv(), Ok(Event::User { .. })));
    assert!(dispatcher.pending_commands.is_empty());
}

#[test]
fn test_handle_command_shutdown_forwards_shutdown_once() {
    let (mut dispatcher, mut event_rx, mut incoming_connections) = create_server_dispatcher();
    let (first_reply, _first_answer) = oneshot::channel();
    let (second_reply, _second_answer) = oneshot::channel();

    dispatcher.handle_command(Command::Shutdown {
        reply: Some(first_reply),
    });
    dispatcher.handle_command(Command::Shutdown {
        reply: Some(second_reply),
    });
    dispatcher.handle_command(Command::Shutdown { reply: None });

    assert!(matches!(event_rx.try_recv(), Ok(Event::Shutdown)));
    assert!(event_rx.is_empty());
    assert!(dispatcher.is_shutdown);
    assert_eq!(dispatcher.shutdown_replies.len(), 2);
    assert!(incoming_connections.blocking_recv().is_none());
}

#[test]
fn test_handle_command_subscribe_connection_relays_events() {
    let (mut dispatcher, _effect_tx, _event_rx) = create_dispatcher();
    let _connection = open_connection(&mut dispatcher);
    let (tx, mut events) = mpsc::unbounded_channel();

    dispatcher.handle_command(Command::SubscribeConnection {
        handle: mock_handle(),
        tx,
    });
    dispatcher.handle_user_effect(
        mock_handle(),
        UserEffect::EmitConnectionEvent {
            event: ConnectionEvent::MaxStreamsBidiUpdated,
        },
    );
    close_connection(&mut dispatcher);

    assert!(matches!(
        events.try_recv(),
        Ok(ConnectionEvent::MaxStreamsBidiUpdated)
    ));
    assert!(matches!(
        events.try_recv(),
        Ok(ConnectionEvent::Closed { .. })
    ));
    assert!(events.blocking_recv().is_none());
}

#[test]
fn test_handle_command_subscribe_session_relays_events() {
    let (mut dispatcher, _effect_tx, _event_rx) = create_dispatcher();
    let _connection = open_connection(&mut dispatcher);
    let _session = open_session(&mut dispatcher, 0);
    let (tx, mut events) = mpsc::unbounded_channel();

    dispatcher.handle_command(Command::SubscribeSession {
        handle: mock_handle(),
        session_id: SessionId::new(0),
        tx,
    });
    dispatcher.handle_user_effect(
        mock_handle(),
        UserEffect::EmitSessionEvent {
            event: SessionEvent::Draining,
            session_id: SessionId::new(0),
        },
    );

    assert!(matches!(events.try_recv(), Ok(SessionEvent::Draining)));
    assert!(events.is_empty());
}

#[test]
fn test_handle_command_subscribe_stream_relays_events() {
    let (mut dispatcher, _effect_tx, _event_rx) = create_dispatcher();
    let _connection = open_connection(&mut dispatcher);
    open_stream(&mut dispatcher, 0, StreamDirection::Bidirectional, false);
    let (tx, mut events) = mpsc::unbounded_channel();

    dispatcher.handle_command(Command::SubscribeStream {
        handle: mock_handle(),
        stream_id: StreamId::new(0),
        tx,
    });
    dispatcher.handle_user_effect(
        mock_handle(),
        UserEffect::EmitStreamEvent {
            event: StreamEvent::AllDataCommitted,
            stream_id: StreamId::new(0),
        },
    );

    assert!(matches!(
        events.try_recv(),
        Ok(StreamEvent::AllDataCommitted)
    ));
    assert!(events.is_empty());
}

#[test]
fn test_handle_command_subscribe_to_dropped_subscriber_removes_subscriber() {
    let (mut dispatcher, _effect_tx, _event_rx) = create_dispatcher();
    let _connection = open_connection(&mut dispatcher);
    let (tx, events) = mpsc::unbounded_channel();
    dispatcher.handle_command(Command::SubscribeConnection {
        handle: mock_handle(),
        tx,
    });
    drop(events);

    dispatcher.handle_user_effect(
        mock_handle(),
        UserEffect::EmitConnectionEvent {
            event: ConnectionEvent::MaxStreamsUniUpdated,
        },
    );

    assert!(
        dispatcher
            .connections
            .get(&mock_handle())
            .is_some_and(|connection| connection.subscribers.is_empty())
    );
}

#[test]
fn test_handle_command_subscribe_to_unknown_entity_closes_subscription() {
    let (mut dispatcher, _effect_tx, _event_rx) = create_dispatcher();
    let (connection_tx, mut connection_events) = mpsc::unbounded_channel();
    let (session_tx, mut session_events) = mpsc::unbounded_channel();
    let (stream_tx, mut stream_events) = mpsc::unbounded_channel();

    dispatcher.handle_command(Command::SubscribeConnection {
        handle: mock_handle(),
        tx: connection_tx,
    });
    dispatcher.handle_command(Command::SubscribeSession {
        handle: mock_handle(),
        session_id: SessionId::new(0),
        tx: session_tx,
    });
    dispatcher.handle_command(Command::SubscribeStream {
        handle: mock_handle(),
        stream_id: StreamId::new(0),
        tx: stream_tx,
    });

    assert!(connection_events.blocking_recv().is_none());
    assert!(session_events.blocking_recv().is_none());
    assert!(stream_events.blocking_recv().is_none());
}

#[test]
fn test_handle_effect_complete_command_answers_connection() {
    let (mut dispatcher, _effect_tx, _event_rx) = create_dispatcher();

    let rx = open_connection(&mut dispatcher);

    assert_eq!(rx.handle, mock_handle());
    assert!(rx.closed.borrow().is_none());
    assert!(dispatcher.pending_commands.is_empty());
}

#[test]
fn test_handle_effect_complete_command_for_unknown_command_keeps_connection() {
    let (mut dispatcher, _effect_tx, _event_rx) = create_dispatcher();
    dispatcher.handle_effect(Effect::SpawnConnection {
        handle: mock_handle(),
    });

    dispatcher.handle_effect(Effect::CompleteCommand {
        command_id: CommandId::new(1),
        handle: mock_handle(),
    });

    assert!(
        dispatcher
            .connections
            .get(&mock_handle())
            .is_some_and(|connection| connection.rx.is_some())
    );
}

#[test]
fn test_handle_effect_complete_command_without_connection_answers_returned() {
    let (mut dispatcher, _effect_tx, _event_rx) = create_dispatcher();
    let mut answer = execute_command(&mut dispatcher, 1);

    dispatcher.handle_effect(Effect::CompleteCommand {
        command_id: CommandId::new(1),
        handle: mock_handle(),
    });

    assert!(matches!(answer.try_recv(), Ok(Outcome::Returned)));
}

#[test]
fn test_handle_effect_fail_command_answers_failed() {
    let (mut dispatcher, _effect_tx, _event_rx) = create_dispatcher();
    let mut answer = execute_command(&mut dispatcher, 1);

    dispatcher.handle_effect(Effect::FailCommand {
        command_id: CommandId::new(1),
        error: CommandError::Invalid,
        reason: "quic_endpoint validate failed".into(),
    });

    assert!(matches!(
        answer.try_recv(),
        Ok(Outcome::Failed {
            error: CommandError::Invalid,
            reason,
        }) if reason == "quic_endpoint validate failed"
    ));
    assert!(dispatcher.pending_commands.is_empty());
}

#[test]
fn test_handle_effect_spawn_connection_registers_connection() {
    let (mut dispatcher, _effect_tx, _event_rx) = create_dispatcher();

    dispatcher.handle_effect(Effect::SpawnConnection {
        handle: mock_handle(),
    });

    assert!(
        dispatcher
            .connections
            .get(&mock_handle())
            .is_some_and(|connection| connection.rx.is_some())
    );
}

#[test]
fn test_handle_effect_user_handles_each_effect() {
    let (mut dispatcher, _effect_tx, _event_rx) = create_dispatcher();
    let mut first_answer = execute_command(&mut dispatcher, 1);
    let mut second_answer = execute_command(&mut dispatcher, 2);

    dispatcher.handle_effect(Effect::User {
        effects: vec![
            UserEffect::ReturnCommand {
                command_id: CommandId::new(1),
            },
            UserEffect::ReturnCommand {
                command_id: CommandId::new(2),
            },
        ],
        handle: mock_handle(),
    });

    assert!(matches!(first_answer.try_recv(), Ok(Outcome::Returned)));
    assert!(matches!(second_answer.try_recv(), Ok(Outcome::Returned)));
}

#[test]
fn test_handle_user_effect_complete_command_answers_result() {
    let (mut dispatcher, _effect_tx, _event_rx) = create_dispatcher();
    let mut answer = execute_command(&mut dispatcher, 1);

    dispatcher.handle_user_effect(
        mock_handle(),
        UserEffect::CompleteCommand {
            command_id: CommandId::new(1),
            result: CommandResult::Datagram(Bytes::from_static(b"data")),
        },
    );

    assert!(matches!(
        answer.try_recv(),
        Ok(Outcome::Completed(Answer::Result(CommandResult::Datagram(data)))) if data == "data"
    ));
}

#[test]
fn test_handle_user_effect_complete_command_answers_session() {
    let (mut dispatcher, _effect_tx, _event_rx) = create_dispatcher();
    let _connection = open_connection(&mut dispatcher);

    let rx = open_session(&mut dispatcher, 4);

    assert_eq!(rx.session_id, SessionId::new(4));
    assert_eq!(rx.handle, mock_handle());
    assert_eq!(rx.path, "/");
    assert!(rx.ready.borrow().is_none());
    assert!(rx.closed.borrow().is_none());
}

#[test]
fn test_handle_user_effect_complete_command_answers_stream() {
    let (mut dispatcher, _effect_tx, _event_rx) = create_dispatcher();
    let _connection = open_connection(&mut dispatcher);
    let mut answer = execute_command(&mut dispatcher, 1);
    open_stream(&mut dispatcher, 2, StreamDirection::SendOnly, false);

    dispatcher.handle_user_effect(
        mock_handle(),
        UserEffect::CompleteCommand {
            command_id: CommandId::new(1),
            result: CommandResult::StreamId(StreamId::new(2)),
        },
    );

    assert!(matches!(
        answer.try_recv(),
        Ok(Outcome::Completed(Answer::Stream(rx)))
            if rx.stream_id == StreamId::new(2) && rx.direction == StreamDirection::SendOnly
    ));
}

#[rstest]
#[case::session(CommandResult::SessionId(SessionId::new(4)))]
#[case::stream(CommandResult::StreamId(StreamId::new(2)))]
fn test_handle_user_effect_complete_command_for_unknown_entity_answers_returned(
    #[case] result: CommandResult,
) {
    let (mut dispatcher, _effect_tx, _event_rx) = create_dispatcher();
    let _connection = open_connection(&mut dispatcher);
    let mut answer = execute_command(&mut dispatcher, 1);

    dispatcher.handle_user_effect(
        mock_handle(),
        UserEffect::CompleteCommand {
            command_id: CommandId::new(1),
            result,
        },
    );

    assert!(matches!(answer.try_recv(), Ok(Outcome::Returned)));
}

#[test]
fn test_handle_user_effect_connection_closed_records_termination() {
    let (mut dispatcher, _effect_tx, _event_rx) = create_dispatcher();
    let rx = open_connection(&mut dispatcher);

    close_connection(&mut dispatcher);

    assert!(matches!(
        &*rx.closed.borrow(),
        Some(CommandError::ConnectionTerminated { error: Some(error) })
            if error.termination == ConnectionTermination::LocalClose
    ));
    assert!(dispatcher.connections.is_empty());
}

#[test]
fn test_handle_user_effect_connection_established_on_client_keeps_connection() {
    let (mut dispatcher, _effect_tx, _event_rx) = create_dispatcher();
    dispatcher.handle_effect(Effect::SpawnConnection {
        handle: mock_handle(),
    });

    dispatcher.handle_user_effect(
        mock_handle(),
        UserEffect::EmitConnectionEvent {
            event: ConnectionEvent::Established,
        },
    );

    assert!(
        dispatcher
            .connections
            .get(&mock_handle())
            .is_some_and(|connection| connection.rx.is_some())
    );
}

#[test]
fn test_handle_user_effect_connection_established_on_server_queues_connection() {
    let (mut dispatcher, _event_rx, mut incoming_connections) = create_server_dispatcher();
    dispatcher.handle_effect(Effect::SpawnConnection {
        handle: mock_handle(),
    });

    dispatcher.handle_user_effect(
        mock_handle(),
        UserEffect::EmitConnectionEvent {
            event: ConnectionEvent::Established,
        },
    );

    assert!(matches!(
        incoming_connections.try_recv(),
        Ok(rx) if rx.handle == mock_handle()
    ));
}

#[test]
fn test_handle_user_effect_event_for_unknown_entity_ignored() {
    let (mut dispatcher, _effect_tx, event_rx) = create_dispatcher();

    dispatcher.handle_user_effect(
        mock_handle(),
        UserEffect::EmitConnectionEvent {
            event: ConnectionEvent::Established,
        },
    );
    dispatcher.handle_user_effect(
        mock_handle(),
        UserEffect::EmitSessionEvent {
            event: SessionEvent::Draining,
            session_id: SessionId::new(0),
        },
    );
    dispatcher.handle_user_effect(
        mock_handle(),
        UserEffect::EmitStreamEvent {
            event: StreamEvent::AllDataCommitted,
            stream_id: StreamId::new(0),
        },
    );
    dispatcher.handle_effect(Effect::SpawnConnection {
        handle: mock_handle(),
    });
    dispatcher.handle_user_effect(
        mock_handle(),
        UserEffect::EmitSessionEvent {
            event: SessionEvent::Draining,
            session_id: SessionId::new(0),
        },
    );
    dispatcher.handle_user_effect(
        mock_handle(),
        UserEffect::EmitStreamEvent {
            event: StreamEvent::AllDataCommitted,
            stream_id: StreamId::new(0),
        },
    );

    assert!(
        dispatcher
            .connections
            .get(&mock_handle())
            .is_some_and(|connection| {
                connection.sessions.is_empty() && connection.streams.is_empty()
            })
    );
    assert!(event_rx.is_empty());
}

#[test]
fn test_handle_user_effect_fail_command_answers_failed() {
    let (mut dispatcher, _effect_tx, _event_rx) = create_dispatcher();
    let mut answer = execute_command(&mut dispatcher, 1);

    dispatcher.handle_user_effect(
        mock_handle(),
        UserEffect::FailCommand {
            command_id: CommandId::new(1),
            error: CommandError::Cancelled,
            reason: "wt_session validate failed".into(),
        },
    );

    assert!(matches!(
        answer.try_recv(),
        Ok(Outcome::Failed {
            error: CommandError::Cancelled,
            reason,
        }) if reason == "wt_session validate failed"
    ));
}

#[test]
fn test_handle_user_effect_for_unknown_command_ignored() {
    let (mut dispatcher, _effect_tx, mut event_rx) = create_dispatcher();
    let mut answer = execute_command(&mut dispatcher, 1);
    while event_rx.try_recv().is_ok() {}

    dispatcher.handle_user_effect(
        mock_handle(),
        UserEffect::CompleteCommand {
            command_id: CommandId::new(2),
            result: CommandResult::None,
        },
    );
    dispatcher.handle_user_effect(
        mock_handle(),
        UserEffect::FailCommand {
            command_id: CommandId::new(2),
            error: CommandError::Invalid,
            reason: "failed".into(),
        },
    );
    dispatcher.handle_user_effect(
        mock_handle(),
        UserEffect::ReturnCommand {
            command_id: CommandId::new(2),
        },
    );
    dispatcher.handle_effect(Effect::FailCommand {
        command_id: CommandId::new(2),
        error: CommandError::Invalid,
        reason: "failed".into(),
    });

    assert!(matches!(answer.try_recv(), Err(TryRecvError::Empty)));
    assert!(dispatcher.pending_commands.contains_key(&CommandId::new(1)));
    assert!(event_rx.is_empty());
}

#[test]
fn test_handle_user_effect_return_command_answers_returned() {
    let (mut dispatcher, _effect_tx, _event_rx) = create_dispatcher();
    let mut answer = execute_command(&mut dispatcher, 1);

    dispatcher.handle_user_effect(
        mock_handle(),
        UserEffect::ReturnCommand {
            command_id: CommandId::new(1),
        },
    );

    assert!(matches!(answer.try_recv(), Ok(Outcome::Returned)));
}

#[test]
fn test_handle_user_effect_session_closed_by_connection_records_connection_termination() {
    let (mut dispatcher, _effect_tx, _event_rx) = create_dispatcher();
    let _connection = open_connection(&mut dispatcher);
    let rx = open_session(&mut dispatcher, 0);

    dispatcher.handle_user_effect(
        mock_handle(),
        UserEffect::EmitSessionEvent {
            event: SessionEvent::Closed {
                connection_error: Some(mock_connection_error()),
                error: mock_session_error(),
            },
            session_id: SessionId::new(0),
        },
    );

    assert!(matches!(
        &*rx.closed.borrow(),
        Some(CommandError::ConnectionTerminated { error: Some(_) })
    ));
}

#[test]
fn test_handle_user_effect_session_closed_records_termination() {
    let (mut dispatcher, _effect_tx, _event_rx) = create_dispatcher();
    let _connection = open_connection(&mut dispatcher);
    let rx = open_session(&mut dispatcher, 0);

    dispatcher.handle_user_effect(
        mock_handle(),
        UserEffect::EmitSessionEvent {
            event: SessionEvent::Closed {
                connection_error: None,
                error: mock_session_error(),
            },
            session_id: SessionId::new(0),
        },
    );

    assert!(matches!(
        &*rx.closed.borrow(),
        Some(CommandError::SessionTerminated { error: Some(error) })
            if error.error_code == Some(ApplicationErrorCode::new(7))
    ));
    assert!(
        dispatcher
            .connections
            .get(&mock_handle())
            .is_some_and(|connection| connection.sessions.is_empty())
    );
}

#[test]
fn test_handle_user_effect_session_ready_records_response() {
    let (mut dispatcher, _effect_tx, _event_rx) = create_dispatcher();
    let _connection = open_connection(&mut dispatcher);
    let rx = open_session(&mut dispatcher, 0);

    dispatcher.handle_user_effect(
        mock_handle(),
        UserEffect::EmitSessionEvent {
            event: SessionEvent::Ready {
                response_headers: vec![(Bytes::from_static(b"key"), Bytes::from_static(b"value"))],
                status_code: 200,
                wt_protocol: Some("protocol".to_owned()),
            },
            session_id: SessionId::new(0),
        },
    );

    assert!(matches!(
        &*rx.ready.borrow(),
        Some(SessionResponse {
            headers,
            status_code: 200,
            wt_protocol: Some(wt_protocol),
        }) if headers.len() == 1 && wt_protocol == "protocol"
    ));
}

#[test]
fn test_handle_user_effect_session_request_received_queues_session() {
    let (mut dispatcher, _effect_tx, _event_rx) = create_dispatcher();
    let mut connection = open_connection(&mut dispatcher);

    dispatcher.handle_user_effect(
        mock_handle(),
        UserEffect::EmitSessionEvent {
            event: SessionEvent::RequestReceived {
                headers: vec![(Bytes::from_static(b"key"), Bytes::from_static(b"value"))],
                path: "/path".to_owned(),
                wt_available_protocols: Some(vec!["protocol".to_owned()]),
            },
            session_id: SessionId::new(0),
        },
    );

    assert!(matches!(
        connection.incoming_sessions.try_recv(),
        Ok(rx) if rx.session_id == SessionId::new(0)
            && rx.path == "/path"
            && rx.headers.len() == 1
            && rx.wt_available_protocols.as_deref() == Some(&["protocol".to_owned()][..])
    ));
}

#[test]
fn test_handle_user_effect_stream_closed_records_termination() {
    let (mut dispatcher, _effect_tx, _event_rx) = create_dispatcher();
    let _connection = open_connection(&mut dispatcher);
    let mut answer = execute_command(&mut dispatcher, 1);
    open_stream(&mut dispatcher, 0, StreamDirection::Bidirectional, false);
    dispatcher.handle_user_effect(
        mock_handle(),
        UserEffect::CompleteCommand {
            command_id: CommandId::new(1),
            result: CommandResult::StreamId(StreamId::new(0)),
        },
    );
    let Ok(Outcome::Completed(Answer::Stream(rx))) = answer.try_recv() else {
        assert_eq!("stream", "other");
        unreachable!()
    };

    dispatcher.handle_user_effect(
        mock_handle(),
        UserEffect::EmitStreamEvent {
            event: StreamEvent::Closed {
                receive_error: None,
                send_error: Some(CommandError::StreamTerminated { error_code: None }),
            },
            stream_id: StreamId::new(0),
        },
    );

    assert!(matches!(
        &*rx.closed.borrow(),
        Some(StreamClosed {
            receive_error: None,
            send_error: Some(CommandError::StreamTerminated { error_code: None }),
        })
    ));
    assert!(
        dispatcher
            .connections
            .get(&mock_handle())
            .is_some_and(|connection| connection.streams.is_empty())
    );
}

#[test]
fn test_handle_user_effect_stream_opened_by_peer_queues_stream() {
    let (mut dispatcher, _effect_tx, _event_rx) = create_dispatcher();
    let _connection = open_connection(&mut dispatcher);
    let mut session = open_session(&mut dispatcher, 0);

    open_stream(&mut dispatcher, 1, StreamDirection::Bidirectional, true);
    open_stream(&mut dispatcher, 3, StreamDirection::ReceiveOnly, true);

    assert!(matches!(
        session.incoming_bidirectional_streams.try_recv(),
        Ok(rx) if rx.stream_id == StreamId::new(1)
    ));
    assert!(session.incoming_bidirectional_streams.is_empty());
    assert!(matches!(
        session.incoming_unidirectional_streams.try_recv(),
        Ok(rx) if rx.stream_id == StreamId::new(3)
    ));
    assert!(session.incoming_unidirectional_streams.is_empty());
}

#[test]
fn test_handle_user_effect_stream_opened_locally_keeps_stream() {
    let (mut dispatcher, _effect_tx, _event_rx) = create_dispatcher();
    let _connection = open_connection(&mut dispatcher);
    let session = open_session(&mut dispatcher, 0);

    open_stream(&mut dispatcher, 0, StreamDirection::Bidirectional, false);

    assert!(session.incoming_bidirectional_streams.is_empty());
    assert!(
        dispatcher
            .connections
            .get(&mock_handle())
            .and_then(|connection| connection.streams.get(&StreamId::new(0)))
            .is_some_and(|stream| stream.rx.is_some())
    );
}

#[tokio_test]
async fn test_run_after_shutdown_reports_endpoint_closed() {
    let channels = Channels::new();
    let (dispatcher, mut closed) = Dispatcher::new(channels.effect_rx, channels.event_tx, None);
    let tx = dispatcher.tx.clone();
    let mut event_rx = channels.event_rx;
    let (reply, answer) = oneshot::channel();
    let handle = tokio::spawn(dispatcher.run());

    assert!(tx.send(Command::Shutdown { reply: Some(reply) }));
    assert!(matches!(event_rx.recv().await, Some(Event::Shutdown)));
    drop(channels.effect_tx);

    assert!(matches!(answer.await, Ok(())));
    assert!(matches!(handle.await, Ok(())));
    assert!(matches!(
        closed.wait_for(|is_closed| *is_closed).await,
        Ok(is_closed) if *is_closed
    ));
}

#[tokio_test]
async fn test_run_relays_effects_to_pending_commands() {
    let (dispatcher, effect_tx, mut event_rx) = create_dispatcher();
    let tx = dispatcher.tx.clone();
    drop(tokio::spawn(dispatcher.run()));
    let Some(answer) = tx.dispatch(mock_event(1)) else {
        assert_eq!("some", "none");
        unreachable!()
    };
    assert!(matches!(event_rx.recv().await, Some(Event::User { .. })));

    let Ok(()) = effect_tx.send(Effect::User {
        effects: vec![UserEffect::ReturnCommand {
            command_id: CommandId::new(1),
        }],
        handle: mock_handle(),
    }) else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    assert!(matches!(answer.await, Ok(Outcome::Returned)));
}

#[tokio_test]
async fn test_run_without_shutdown_reports_reactor_aborted() {
    let channels = Channels::new();
    let (dispatcher, mut closed) = Dispatcher::new(channels.effect_rx, channels.event_tx, None);
    let tx = dispatcher.tx.clone();
    let handle = tokio::spawn(dispatcher.run());
    let Some(answer) = tx.dispatch(mock_event(1)) else {
        assert_eq!("some", "none");
        unreachable!()
    };

    drop(channels.effect_tx);

    assert!(matches!(handle.await, Ok(())));
    assert!(matches!(answer.await, Err(RecvError { .. })));
    assert!(matches!(
        closed.wait_for(|is_closed| *is_closed).await,
        Err(watch::error::RecvError { .. })
    ));
    assert!(tx.dispatch(mock_event(2)).is_none());
}

#[tokio_test]
async fn test_terminated_waits_for_termination() {
    let (closed_tx, closed) = watch::channel(None);
    let termination = async {
        closed_tx.send_replace(Some(CommandError::ConnectionTerminated { error: None }));
    };

    let (error, ()) = tokio::join!(
        terminated(&closed, "wt_connection validate failed"),
        termination
    );

    assert!(matches!(
        error,
        Error::Command {
            error: CommandError::ConnectionTerminated { error: None },
            reason,
        } if reason == "wt_connection validate failed"
    ));
}

#[tokio_test]
async fn test_terminated_without_termination_reports_reactor_aborted() {
    let (closed_tx, closed) = watch::channel(None);
    drop(closed_tx);

    let error = terminated(&closed, "wt_connection validate failed").await;

    assert!(matches!(
        error,
        Error::Internal { reason } if reason == "runtime_reactor abort"
    ));
}
