//! Unit tests for the `crate::stream` module.

use std::collections::VecDeque;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use bytes::Bytes;
use rstest::{fixture, rstest};

use super::*;
use crate::constants::ERR_WT_SESSION_GONE;
use crate::events::{Effect, QuicEffect, StreamEvent, UserEffect};
use crate::types::{
    ApplicationErrorCode, CommandError, CommandId, CommandResult, H3ErrorCode, SessionId,
    StreamDirection, StreamId, StreamReceiveState, StreamSendState,
};
use crate::utilities;

fn create_stream(direction: StreamDirection) -> Stream {
    Stream::new(StreamId(0), SessionId(0), direction, false, instant(0.0))
}

fn instant(seconds: f64) -> Instant {
    static ORIGIN: LazyLock<Instant> = LazyLock::new(Instant::now);

    *ORIGIN + Duration::from_secs_f64(seconds)
}

#[fixture]
fn fixture_stream() -> Stream {
    create_stream(StreamDirection::Bidirectional)
}

#[rstest]
fn test_abort_bidirectional_success(mut fixture_stream: Stream) {
    let effects = fixture_stream.abort(H3ErrorCode(500));

    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::ResetStream {
                error_code: H3ErrorCode(500),
                ..
            }),
            Effect::Quic(QuicEffect::StopStream {
                error_code: H3ErrorCode(500),
                ..
            })
        ]
    ));
    assert_eq!(fixture_stream.send_state, Some(StreamSendState::ResetSent));
    assert!(matches!(
        fixture_stream.send_error,
        Some(CommandError::StreamTerminated { error_code: None })
    ));
    assert_eq!(
        fixture_stream.receive_state,
        Some(StreamReceiveState::ResetRead)
    );
    assert!(matches!(
        fixture_stream.receive_error,
        Some(CommandError::StreamTerminated { error_code: None })
    ));
    assert!(fixture_stream.is_closed());
}

#[rstest]
fn test_abort_fails_pending_commands_success(mut fixture_stream: Stream) {
    fixture_stream.write(CommandId(1), Bytes::from_static(b"data"), false);
    fixture_stream.read(CommandId(2), 100);

    let effects = fixture_stream.abort(H3ErrorCode(500));

    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::ResetStream { .. }),
            Effect::User(UserEffect::FailCommand {
                command_id: CommandId(1),
                error: CommandError::StreamTerminated { error_code: None },
                ..
            }),
            Effect::Quic(QuicEffect::StopStream { .. }),
            Effect::User(UserEffect::FailCommand {
                command_id: CommandId(2),
                error: CommandError::StreamTerminated { error_code: None },
                ..
            })
        ]
    ));
    assert!(fixture_stream.write_buffer.is_empty());
    assert!(fixture_stream.pending_read_commands.is_empty());
}

#[rstest]
fn test_abort_on_terminated_stream_idempotency_success(mut fixture_stream: Stream) {
    fixture_stream.abort(H3ErrorCode(500));

    let effects = fixture_stream.abort(H3ErrorCode(600));

    assert!(effects.is_empty());
    assert!(matches!(
        fixture_stream.send_error,
        Some(CommandError::StreamTerminated { error_code: None })
    ));
    assert!(matches!(
        fixture_stream.receive_error,
        Some(CommandError::StreamTerminated { error_code: None })
    ));
}

#[rstest]
fn test_abort_receive_only_success() {
    let mut stream = create_stream(StreamDirection::ReceiveOnly);

    let effects = stream.abort(H3ErrorCode(500));

    assert!(matches!(
        effects.as_slice(),
        [Effect::Quic(QuicEffect::StopStream {
            error_code: H3ErrorCode(500),
            ..
        })]
    ));
    assert!(stream.is_closed());
}

#[rstest]
fn test_abort_send_only_success() {
    let mut stream = create_stream(StreamDirection::SendOnly);

    let effects = stream.abort(H3ErrorCode(500));

    assert!(matches!(
        effects.as_slice(),
        [Effect::Quic(QuicEffect::ResetStream {
            error_code: H3ErrorCode(500),
            ..
        })]
    ));
    assert!(stream.is_closed());
}

#[rstest]
fn test_abort_session_gone_holds_pending_commands_success(mut fixture_stream: Stream) {
    fixture_stream.write(CommandId(1), Bytes::from_static(b"data"), false);
    fixture_stream.read(CommandId(2), 100);

    let effects = fixture_stream.abort(ERR_WT_SESSION_GONE);

    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::ResetStream {
                error_code: ERR_WT_SESSION_GONE,
                ..
            }),
            Effect::Quic(QuicEffect::StopStream {
                error_code: ERR_WT_SESSION_GONE,
                ..
            })
        ]
    ));
    assert_eq!(fixture_stream.write_buffer.len(), 1);
    assert_eq!(fixture_stream.pending_read_commands.len(), 1);
}

#[rstest]
fn test_flush_writes_after_session_gone_no_op_success(mut fixture_stream: Stream) {
    fixture_stream.write(CommandId(1), Bytes::from_static(b"data"), false);
    fixture_stream.receive_stop_sending(ERR_WT_SESSION_GONE);

    let (effects, sent) = fixture_stream.flush_writes(100);

    assert_eq!(sent, 0);
    assert!(effects.is_empty());
}

#[rstest]
fn test_flush_writes_empty_buffer_no_op_success(mut fixture_stream: Stream) {
    let (effects, sent) = fixture_stream.flush_writes(100);

    assert_eq!(sent, 0);
    assert!(effects.is_empty());
}

#[rstest]
fn test_flush_writes_empty_end_stream_without_credit_success(mut fixture_stream: Stream) {
    fixture_stream.write(CommandId(1), Bytes::new(), true);

    let (effects, sent) = fixture_stream.flush_writes(0);

    assert_eq!(sent, 0);
    assert!(matches!(
        effects.as_slice(),
        [Effect::Quic(QuicEffect::SendStreamData {
            data,
            end_stream: true,
            ..
        })] if data.is_empty()
    ));
    assert_eq!(fixture_stream.pending_write_length, Some(0));
    assert_eq!(fixture_stream.send_state, Some(StreamSendState::Ready));
}

#[rstest]
fn test_flush_writes_full_credit_sends_data_success(mut fixture_stream: Stream) {
    let data = Bytes::from_static(b"hello");
    fixture_stream.write(CommandId(1), data.clone(), false);

    let (effects, sent) = fixture_stream.flush_writes(100);

    assert_eq!(sent, 5);
    assert!(matches!(
        effects.as_slice(),
        [Effect::Quic(QuicEffect::SendStreamData {
            command_id: Some(CommandId(1)),
            data: sent_data,
            end_stream: false,
            stream_id: StreamId(0),
        })] if sent_data == &data
    ));
    assert_eq!(fixture_stream.pending_write_length, Some(5));
}

#[rstest]
fn test_flush_writes_partial_credit_sends_segment_success(mut fixture_stream: Stream) {
    fixture_stream.write(CommandId(1), Bytes::from_static(b"hello world"), true);

    let (effects, sent) = fixture_stream.flush_writes(5);

    assert_eq!(sent, 5);
    assert!(matches!(
        effects.as_slice(),
        [Effect::Quic(QuicEffect::SendStreamData {
            data,
            end_stream: false,
            ..
        })] if data.as_ref() == b"hello"
    ));
    assert_eq!(fixture_stream.pending_write_length, Some(5));
}

#[rstest]
fn test_flush_writes_while_write_pending_no_op_success(mut fixture_stream: Stream) {
    fixture_stream.write(CommandId(1), Bytes::from_static(b"first"), false);
    fixture_stream.write(CommandId(2), Bytes::from_static(b"second"), false);
    fixture_stream.flush_writes(100);

    let (effects, sent) = fixture_stream.flush_writes(100);

    assert_eq!(sent, 0);
    assert!(effects.is_empty());
    assert_eq!(fixture_stream.pending_write_length, Some(5));
}

#[rstest]
fn test_flush_writes_without_credit_keeps_buffer_success(mut fixture_stream: Stream) {
    fixture_stream.write(CommandId(1), Bytes::from_static(b"data"), false);

    let (effects, sent) = fixture_stream.flush_writes(0);

    assert_eq!(sent, 0);
    assert!(effects.is_empty());
    assert_eq!(fixture_stream.write_buffer.len(), 1);
    assert!(fixture_stream.pending_write_length.is_none());
}

#[rstest]
fn test_get_diagnostics_snapshot_generation_success(mut fixture_stream: Stream) {
    fixture_stream.reset(CommandId(1), ApplicationErrorCode(404));

    let effects = fixture_stream.get_diagnostics(CommandId(2));

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::CompleteCommand {
            command_id: CommandId(2),
            result: CommandResult::StreamDiagnostics(diagnostics),
        })] if diagnostics.stream_id == StreamId(0)
            && diagnostics.session_id == SessionId(0)
            && diagnostics.direction == StreamDirection::Bidirectional
            && !diagnostics.is_peer_initiated
            && diagnostics.receive_error.is_none()
            && diagnostics.receive_state == Some(StreamReceiveState::Receive)
            && matches!(
                diagnostics.send_error,
                Some(CommandError::StreamTerminated {
                    error_code: Some(ApplicationErrorCode(404)),
                })
            )
            && diagnostics.send_state == Some(StreamSendState::ResetSent)
    ));
}

#[rstest]
fn test_handle_closed_reports_errors_success(mut fixture_stream: Stream) {
    fixture_stream.receive_reset(utilities::h3_error_code(ApplicationErrorCode(0x100)));
    fixture_stream.receive_stop_sending(utilities::h3_error_code(ApplicationErrorCode(0x200)));

    let effects = fixture_stream.handle_closed();

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::EmitStreamEvent {
            event: StreamEvent::Closed {
                receive_error: Some(CommandError::StreamTerminated {
                    error_code: Some(ApplicationErrorCode(0x100)),
                }),
                send_error: Some(CommandError::StreamTerminated {
                    error_code: Some(ApplicationErrorCode(0x200)),
                }),
            },
            stream_id: StreamId(0),
        })]
    ));
}

#[rstest]
fn test_handle_data_acknowledged_before_end_stream_no_op_success(mut fixture_stream: Stream) {
    fixture_stream.write(CommandId(1), Bytes::from_static(b"data"), false);
    fixture_stream.flush_writes(100);

    let effects = fixture_stream.handle_data_acknowledged();

    assert!(effects.is_empty());
    assert_eq!(fixture_stream.send_state, Some(StreamSendState::Ready));
}

#[rstest]
fn test_handle_data_acknowledged_completes_sending_part_success(mut fixture_stream: Stream) {
    fixture_stream.write(CommandId(1), Bytes::from_static(b"data"), true);
    fixture_stream.flush_writes(100);
    fixture_stream.handle_data_sent();

    let effects = fixture_stream.handle_data_acknowledged();

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::EmitStreamEvent {
            event: StreamEvent::AllDataCommitted,
            stream_id: StreamId(0),
        })]
    ));
    assert_eq!(
        fixture_stream.send_state,
        Some(StreamSendState::DataReceived)
    );
}

#[rstest]
fn test_handle_data_blocked_keeps_unsent_data_success(mut fixture_stream: Stream) {
    fixture_stream.write(CommandId(1), Bytes::from_static(b"long data"), true);
    fixture_stream.flush_writes(100);

    fixture_stream.handle_data_blocked(5);

    assert!(fixture_stream.pending_write_length.is_none());
    assert_eq!(
        fixture_stream.write_buffer,
        VecDeque::from([(Bytes::from_static(b" data"), CommandId(1), true)])
    );
    assert_eq!(fixture_stream.send_state, Some(StreamSendState::Ready));
}

#[rstest]
fn test_handle_data_blocked_without_pending_write_no_op_success(mut fixture_stream: Stream) {
    fixture_stream.write(CommandId(1), Bytes::from_static(b"data"), false);

    fixture_stream.handle_data_blocked(4);

    assert_eq!(
        fixture_stream.write_buffer,
        VecDeque::from([(Bytes::from_static(b"data"), CommandId(1), false)])
    );
}

#[rstest]
fn test_handle_data_sent_completes_command_success(mut fixture_stream: Stream) {
    fixture_stream.write(CommandId(1), Bytes::from_static(b"data"), true);
    fixture_stream.flush_writes(100);

    let effects = fixture_stream.handle_data_sent();

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::CompleteCommand {
            command_id: CommandId(1),
            result: CommandResult::None,
        })]
    ));
    assert!(fixture_stream.write_buffer.is_empty());
    assert_eq!(fixture_stream.send_state, Some(StreamSendState::DataSent));
}

#[rstest]
fn test_handle_data_sent_keeps_partial_command_success(mut fixture_stream: Stream) {
    fixture_stream.write(CommandId(1), Bytes::from_static(b"long data"), true);
    fixture_stream.flush_writes(4);

    let effects = fixture_stream.handle_data_sent();

    assert!(effects.is_empty());
    assert_eq!(
        fixture_stream.write_buffer,
        VecDeque::from([(Bytes::from_static(b" data"), CommandId(1), true)])
    );
    assert_eq!(fixture_stream.send_state, Some(StreamSendState::Ready));
}

#[rstest]
fn test_handle_data_sent_without_pending_write_no_op_success(mut fixture_stream: Stream) {
    fixture_stream.write(CommandId(1), Bytes::new(), true);

    let effects = fixture_stream.handle_data_sent();

    assert!(effects.is_empty());
    assert_eq!(fixture_stream.write_buffer.len(), 1);
}

#[rstest]
fn test_handle_session_closed_fails_held_commands_success(mut fixture_stream: Stream) {
    fixture_stream.write(CommandId(1), Bytes::from_static(b"first"), false);
    fixture_stream.write(CommandId(2), Bytes::from_static(b"second"), false);
    fixture_stream.flush_writes(100);
    fixture_stream.read(CommandId(3), 100);
    fixture_stream.abort(ERR_WT_SESSION_GONE);

    let effects = fixture_stream.handle_session_closed(
        &CommandError::SessionTerminated { error: None },
        "wt_session close",
    );

    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::FailCommand {
                command_id: CommandId(1),
                error: CommandError::SessionTerminated { .. },
                reason: first_reason,
            }),
            Effect::User(UserEffect::FailCommand {
                command_id: CommandId(2),
                error: CommandError::SessionTerminated { .. },
                reason: second_reason,
            }),
            Effect::User(UserEffect::FailCommand {
                command_id: CommandId(3),
                error: CommandError::SessionTerminated { .. },
                reason: third_reason,
            })
        ] if first_reason == "wt_session close"
            && second_reason == "wt_session close"
            && third_reason == "wt_session close"
    ));
    assert!(fixture_stream.is_closed());
}

#[rstest]
fn test_handle_session_closed_keeps_receive_error_success(mut fixture_stream: Stream) {
    fixture_stream.receive_reset(utilities::h3_error_code(ApplicationErrorCode(0x100)));
    fixture_stream.abort(ERR_WT_SESSION_GONE);

    let effects = fixture_stream.handle_session_closed(
        &CommandError::SessionTerminated { error: None },
        "wt_session close",
    );

    assert!(effects.is_empty());
    assert!(matches!(
        fixture_stream.receive_error,
        Some(CommandError::StreamTerminated {
            error_code: Some(ApplicationErrorCode(0x100)),
        })
    ));
    assert!(matches!(
        fixture_stream.send_error,
        Some(CommandError::SessionTerminated { .. })
    ));
}

#[rstest]
fn test_handle_session_closed_keeps_send_error_success(mut fixture_stream: Stream) {
    fixture_stream.reset(CommandId(1), ApplicationErrorCode(404));
    fixture_stream.abort(ERR_WT_SESSION_GONE);

    let effects = fixture_stream.handle_session_closed(
        &CommandError::SessionTerminated { error: None },
        "wt_session close",
    );

    assert!(effects.is_empty());
    assert!(matches!(
        fixture_stream.send_error,
        Some(CommandError::StreamTerminated {
            error_code: Some(ApplicationErrorCode(404)),
        })
    ));
    assert!(matches!(
        fixture_stream.receive_error,
        Some(CommandError::SessionTerminated { .. })
    ));
}

#[rstest]
fn test_handle_session_closed_skips_completed_receive_success(mut fixture_stream: Stream) {
    fixture_stream.read(CommandId(1), 100);
    fixture_stream.receive_data(Bytes::new(), true);
    fixture_stream.abort(ERR_WT_SESSION_GONE);

    fixture_stream.handle_session_closed(
        &CommandError::SessionTerminated { error: None },
        "wt_session close",
    );

    assert!(fixture_stream.receive_error.is_none());
    assert!(fixture_stream.is_closed());
}

#[rstest]
fn test_handle_session_closed_skips_completed_send_success(mut fixture_stream: Stream) {
    fixture_stream.write(CommandId(1), Bytes::new(), true);
    fixture_stream.flush_writes(0);
    fixture_stream.handle_data_sent();
    fixture_stream.handle_data_acknowledged();
    fixture_stream.abort(ERR_WT_SESSION_GONE);

    fixture_stream.handle_session_closed(
        &CommandError::SessionTerminated { error: None },
        "wt_session close",
    );

    assert!(fixture_stream.send_error.is_none());
    assert!(fixture_stream.is_closed());
}

#[rstest]
fn test_is_blocked_predicate_success(mut fixture_stream: Stream) {
    assert!(!fixture_stream.is_blocked());

    fixture_stream.write(CommandId(1), Bytes::from_static(b"data"), false);
    assert!(fixture_stream.is_blocked());

    fixture_stream.flush_writes(100);
    assert!(!fixture_stream.is_blocked());
}

#[rstest]
#[case(StreamDirection::ReceiveOnly)]
#[case(StreamDirection::SendOnly)]
fn test_is_closed_awaits_session_error_success(#[case] direction: StreamDirection) {
    let mut stream = create_stream(direction);

    stream.abort(ERR_WT_SESSION_GONE);

    assert!(!stream.is_closed());
}

#[rstest]
#[case(None, Some(StreamSendState::DataReceived), true)]
#[case(Some(StreamReceiveState::DataRead), None, true)]
#[case(
    Some(StreamReceiveState::DataRead),
    Some(StreamSendState::DataReceived),
    true
)]
#[case(
    Some(StreamReceiveState::DataReceived),
    Some(StreamSendState::ResetSent),
    false
)]
#[case(
    Some(StreamReceiveState::ResetRead),
    Some(StreamSendState::DataSent),
    false
)]
#[case(
    Some(StreamReceiveState::ResetRead),
    Some(StreamSendState::ResetSent),
    true
)]
fn test_is_closed_predicate_success(
    mut fixture_stream: Stream,
    #[case] receive_state: Option<StreamReceiveState>,
    #[case] send_state: Option<StreamSendState>,
    #[case] expected: bool,
) {
    fixture_stream.receive_error = Some(CommandError::StreamTerminated { error_code: None });
    fixture_stream.receive_state = receive_state;
    fixture_stream.send_error = Some(CommandError::StreamTerminated { error_code: None });
    fixture_stream.send_state = send_state;

    assert_eq!(fixture_stream.is_closed(), expected);
}

#[rstest]
#[case(
    StreamDirection::Bidirectional,
    Some(StreamReceiveState::Receive),
    Some(StreamSendState::Ready)
)]
#[case(StreamDirection::ReceiveOnly, Some(StreamReceiveState::Receive), None)]
#[case(StreamDirection::SendOnly, None, Some(StreamSendState::Ready))]
fn test_new_stream_initialization_success(
    #[case] direction: StreamDirection,
    #[case] receive_state: Option<StreamReceiveState>,
    #[case] send_state: Option<StreamSendState>,
) {
    let stream = create_stream(direction);

    assert_eq!(stream.id, StreamId(0));
    assert_eq!(stream.session_id, SessionId(0));
    assert_eq!(stream.direction, direction);
    assert_eq!(stream.receive_state, receive_state);
    assert_eq!(stream.send_state, send_state);
    assert!(!stream.is_peer_initiated);
    assert!(!stream.is_closed());
}

#[rstest]
fn test_read_after_reset_fails_with_peer_error_code(mut fixture_stream: Stream) {
    fixture_stream.receive_reset(utilities::h3_error_code(ApplicationErrorCode(0x100)));

    let effects = fixture_stream.read(CommandId(1), 100);

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            command_id: CommandId(1),
            error: CommandError::StreamTerminated {
                error_code: Some(ApplicationErrorCode(0x100)),
            },
            ..
        })]
    ));
}

#[rstest]
fn test_read_after_session_gone_queues_command_success(mut fixture_stream: Stream) {
    fixture_stream.receive_reset(ERR_WT_SESSION_GONE);

    let effects = fixture_stream.read(CommandId(1), 100);

    assert!(effects.is_empty());
    assert_eq!(
        fixture_stream.pending_read_commands,
        VecDeque::from([(CommandId(1), 100)])
    );
}

#[rstest]
fn test_read_after_stream_ended_consumed_returns_eof_success(mut fixture_stream: Stream) {
    fixture_stream.receive_state = Some(StreamReceiveState::DataRead);

    let effects = fixture_stream.read(CommandId(1), 100);

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::CompleteCommand {
            command_id: CommandId(1),
            result: CommandResult::StreamData(read_data),
        })] if read_data.is_empty()
    ));
    assert_eq!(
        fixture_stream.receive_state,
        Some(StreamReceiveState::DataRead)
    );
}

#[rstest]
fn test_read_after_stream_ended_received_consumes_eof_success(mut fixture_stream: Stream) {
    fixture_stream.receive_data(Bytes::new(), true);

    let effects = fixture_stream.read(CommandId(1), 100);

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::CompleteCommand {
            command_id: CommandId(1),
            result: CommandResult::StreamData(read_data),
        })] if read_data.is_empty()
    ));
    assert_eq!(
        fixture_stream.receive_state,
        Some(StreamReceiveState::DataRead)
    );
}

#[rstest]
fn test_read_queues_command_while_another_is_pending_success(mut fixture_stream: Stream) {
    fixture_stream.read(CommandId(1), 100);

    let effects = fixture_stream.read(CommandId(2), 50);

    assert!(effects.is_empty());
    assert_eq!(
        fixture_stream.pending_read_commands,
        VecDeque::from([(CommandId(1), 100), (CommandId(2), 50)])
    );
}

#[rstest]
fn test_read_requests_quic_stream_data_success(mut fixture_stream: Stream) {
    let effects = fixture_stream.read(CommandId(1), 100);

    assert!(matches!(
        effects.as_slice(),
        [Effect::Quic(QuicEffect::ReceiveStreamData {
            max_size: 100,
            stream_id: StreamId(0),
        })]
    ));
    assert_eq!(fixture_stream.pending_read_commands.len(), 1);
}

#[rstest]
fn test_read_send_only_fails() {
    let mut stream = create_stream(StreamDirection::SendOnly);

    let effects = stream.read(CommandId(1), 100);

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            command_id: CommandId(1),
            error: CommandError::Invalid,
            ..
        })]
    ));
}

#[rstest]
fn test_read_zero_size_after_stream_ended_received_keeps_eof_success(mut fixture_stream: Stream) {
    fixture_stream.receive_data(Bytes::new(), true);

    let effects = fixture_stream.read(CommandId(1), 0);

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::CompleteCommand {
            result: CommandResult::StreamData(read_data),
            ..
        })] if read_data.is_empty()
    ));
    assert_eq!(
        fixture_stream.receive_state,
        Some(StreamReceiveState::DataReceived)
    );
}

#[rstest]
fn test_read_zero_size_returns_empty_success(mut fixture_stream: Stream) {
    let effects = fixture_stream.read(CommandId(1), 0);

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::CompleteCommand {
            command_id: CommandId(1),
            result: CommandResult::StreamData(read_data),
        })] if read_data.is_empty()
    ));
    assert!(fixture_stream.pending_read_commands.is_empty());
}

#[rstest]
fn test_receive_data_after_stream_ended_ignored(mut fixture_stream: Stream) {
    fixture_stream.receive_data(Bytes::new(), true);

    let effects = fixture_stream.receive_data(Bytes::from_static(b"ignore"), false);

    assert!(effects.is_empty());
}

#[rstest]
fn test_receive_data_delivers_to_pending_read_success(mut fixture_stream: Stream) {
    fixture_stream.read(CommandId(1), 100);

    let effects = fixture_stream.receive_data(Bytes::from_static(b"incoming"), false);

    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::CompleteCommand {
                command_id: CommandId(1),
                result: CommandResult::StreamData(read_data),
            }),
            Effect::Quic(QuicEffect::ReceiveResetStream { stream_id: StreamId(0) })
        ] if read_data.as_ref() == b"incoming"
    ));
    assert!(fixture_stream.pending_read_commands.is_empty());
}

#[rstest]
fn test_receive_data_requests_data_for_next_pending_read_success(mut fixture_stream: Stream) {
    fixture_stream.read(CommandId(1), 100);
    fixture_stream.read(CommandId(2), 50);

    let effects = fixture_stream.receive_data(Bytes::from_static(b"incoming"), false);

    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::CompleteCommand {
                command_id: CommandId(1),
                ..
            }),
            Effect::Quic(QuicEffect::ReceiveStreamData {
                max_size: 50,
                stream_id: StreamId(0),
            })
        ]
    ));
    assert_eq!(
        fixture_stream.pending_read_commands,
        VecDeque::from([(CommandId(2), 50)])
    );
}

#[rstest]
fn test_receive_data_stream_ended_with_data_drains_remaining_pending_reads_success(
    mut fixture_stream: Stream,
) {
    fixture_stream.read(CommandId(1), 100);
    fixture_stream.read(CommandId(2), 100);

    let effects = fixture_stream.receive_data(Bytes::from_static(b"final"), true);

    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::CompleteCommand {
                command_id: CommandId(1),
                result: CommandResult::StreamData(first_read_data),
            }),
            Effect::User(UserEffect::CompleteCommand {
                command_id: CommandId(2),
                result: CommandResult::StreamData(second_read_data),
            })
        ] if first_read_data.as_ref() == b"final" && second_read_data.is_empty()
    ));
    assert_eq!(
        fixture_stream.receive_state,
        Some(StreamReceiveState::DataRead)
    );
    assert!(fixture_stream.pending_read_commands.is_empty());
}

#[rstest]
fn test_receive_data_stream_ended_with_data_keeps_eof_for_next_read_success(
    mut fixture_stream: Stream,
) {
    fixture_stream.read(CommandId(1), 100);

    let effects = fixture_stream.receive_data(Bytes::from_static(b"final"), true);

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::CompleteCommand {
            command_id: CommandId(1),
            result: CommandResult::StreamData(read_data),
        })] if read_data.as_ref() == b"final"
    ));
    assert_eq!(
        fixture_stream.receive_state,
        Some(StreamReceiveState::DataReceived)
    );
}

#[rstest]
fn test_receive_data_stream_ended_without_data_delivers_eof_success(mut fixture_stream: Stream) {
    fixture_stream.read(CommandId(1), 100);

    let effects = fixture_stream.receive_data(Bytes::new(), true);

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::CompleteCommand {
            command_id: CommandId(1),
            result: CommandResult::StreamData(read_data),
        })] if read_data.is_empty()
    ));
    assert_eq!(
        fixture_stream.receive_state,
        Some(StreamReceiveState::DataRead)
    );
}

#[rstest]
fn test_receive_data_stream_ended_without_pending_read_success(mut fixture_stream: Stream) {
    let effects = fixture_stream.receive_data(Bytes::new(), true);

    assert!(effects.is_empty());
    assert_eq!(
        fixture_stream.receive_state,
        Some(StreamReceiveState::DataReceived)
    );
}

#[rstest]
fn test_receive_data_without_pending_read_requests_reset_success(mut fixture_stream: Stream) {
    let effects = fixture_stream.receive_data(Bytes::from_static(b"incoming"), false);

    assert!(matches!(
        effects.as_slice(),
        [Effect::Quic(QuicEffect::ReceiveResetStream {
            stream_id: StreamId(0)
        })]
    ));
    assert_eq!(
        fixture_stream.receive_state,
        Some(StreamReceiveState::Receive)
    );
}

#[rstest]
fn test_receive_reset_after_stream_ended_consumed_ignored(mut fixture_stream: Stream) {
    fixture_stream.receive_state = Some(StreamReceiveState::DataRead);

    let effects = fixture_stream.receive_reset(H3ErrorCode(0x100));

    assert!(effects.is_empty());
    assert_eq!(
        fixture_stream.receive_state,
        Some(StreamReceiveState::DataRead)
    );
}

#[rstest]
fn test_receive_reset_fails_pending_reads_success(mut fixture_stream: Stream) {
    fixture_stream.read(CommandId(1), 100);
    fixture_stream.read(CommandId(2), 100);

    let effects =
        fixture_stream.receive_reset(utilities::h3_error_code(ApplicationErrorCode(0x100)));

    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitStreamEvent {
                event: StreamEvent::ResetReceived {
                    error_code: Some(ApplicationErrorCode(0x100)),
                },
                ..
            }),
            Effect::User(UserEffect::FailCommand {
                command_id: CommandId(1),
                error: CommandError::StreamTerminated {
                    error_code: Some(ApplicationErrorCode(0x100)),
                },
                ..
            }),
            Effect::User(UserEffect::FailCommand {
                command_id: CommandId(2),
                error: CommandError::StreamTerminated {
                    error_code: Some(ApplicationErrorCode(0x100)),
                },
                ..
            })
        ]
    ));
    assert_eq!(
        fixture_stream.receive_state,
        Some(StreamReceiveState::ResetRead)
    );
    assert!(matches!(
        fixture_stream.receive_error,
        Some(CommandError::StreamTerminated {
            error_code: Some(ApplicationErrorCode(0x100)),
        })
    ));
}

#[rstest]
fn test_receive_reset_on_reset_read_idempotency_success(mut fixture_stream: Stream) {
    fixture_stream.receive_reset(utilities::h3_error_code(ApplicationErrorCode(0x100)));

    let effects =
        fixture_stream.receive_reset(utilities::h3_error_code(ApplicationErrorCode(0x200)));

    assert!(effects.is_empty());
    assert!(matches!(
        fixture_stream.receive_error,
        Some(CommandError::StreamTerminated {
            error_code: Some(ApplicationErrorCode(0x100)),
        })
    ));
}

#[rstest]
fn test_receive_reset_send_only_ignored() {
    let mut stream = create_stream(StreamDirection::SendOnly);

    let effects = stream.receive_reset(H3ErrorCode(0x100));

    assert!(effects.is_empty());
}

#[rstest]
fn test_receive_reset_session_gone_holds_pending_reads_success(mut fixture_stream: Stream) {
    fixture_stream.read(CommandId(1), 100);

    let effects = fixture_stream.receive_reset(ERR_WT_SESSION_GONE);

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::EmitStreamEvent {
            event: StreamEvent::ResetReceived { error_code: None },
            ..
        })]
    ));
    assert_eq!(
        fixture_stream.receive_state,
        Some(StreamReceiveState::ResetRead)
    );
    assert_eq!(fixture_stream.pending_read_commands.len(), 1);
}

#[rstest]
fn test_receive_reset_unknown_error_code_success(mut fixture_stream: Stream) {
    let effects = fixture_stream.receive_reset(H3ErrorCode(0x1234_5678));

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::EmitStreamEvent {
            event: StreamEvent::ResetReceived { error_code: None },
            ..
        })]
    ));
    assert_eq!(
        fixture_stream.receive_state,
        Some(StreamReceiveState::ResetRead)
    );
    assert!(matches!(
        fixture_stream.receive_error,
        Some(CommandError::StreamTerminated { error_code: None })
    ));
}

#[rstest]
fn test_receive_stop_sending_after_data_acknowledged_ignored(mut fixture_stream: Stream) {
    fixture_stream.write(CommandId(1), Bytes::new(), true);
    fixture_stream.flush_writes(0);
    fixture_stream.handle_data_sent();
    fixture_stream.handle_data_acknowledged();

    let effects = fixture_stream.receive_stop_sending(H3ErrorCode(0x100));

    assert!(effects.is_empty());
}

#[rstest]
fn test_receive_stop_sending_fails_pending_write_success(mut fixture_stream: Stream) {
    fixture_stream.write(CommandId(1), Bytes::from_static(b"data"), true);
    fixture_stream.flush_writes(100);
    let h3_error_code = utilities::h3_error_code(ApplicationErrorCode(0x100));

    let effects = fixture_stream.receive_stop_sending(h3_error_code);

    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitStreamEvent {
                event: StreamEvent::StopSendingReceived {
                    error_code: Some(ApplicationErrorCode(0x100)),
                },
                ..
            }),
            Effect::Quic(QuicEffect::ResetStream { error_code, .. }),
            Effect::User(UserEffect::FailCommand {
                command_id: CommandId(1),
                error: CommandError::StreamTerminated {
                    error_code: Some(ApplicationErrorCode(0x100)),
                },
                ..
            })
        ] if *error_code == h3_error_code
    ));
    assert!(fixture_stream.pending_write_length.is_none());
}

#[rstest]
fn test_receive_stop_sending_on_reset_sent_idempotency_success(mut fixture_stream: Stream) {
    fixture_stream.reset(CommandId(1), ApplicationErrorCode(404));

    let effects = fixture_stream.receive_stop_sending(H3ErrorCode(0x100));

    assert!(effects.is_empty());
    assert!(matches!(
        fixture_stream.send_error,
        Some(CommandError::StreamTerminated {
            error_code: Some(ApplicationErrorCode(404)),
        })
    ));
}

#[rstest]
fn test_receive_stop_sending_receive_only_ignored() {
    let mut stream = create_stream(StreamDirection::ReceiveOnly);

    let effects = stream.receive_stop_sending(H3ErrorCode(0x100));

    assert!(effects.is_empty());
}

#[rstest]
fn test_receive_stop_sending_session_gone_holds_pending_write_success(mut fixture_stream: Stream) {
    fixture_stream.write(CommandId(1), Bytes::from_static(b"data"), false);
    fixture_stream.flush_writes(100);

    let effects = fixture_stream.receive_stop_sending(ERR_WT_SESSION_GONE);

    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitStreamEvent {
                event: StreamEvent::StopSendingReceived { error_code: None },
                ..
            }),
            Effect::Quic(QuicEffect::ResetStream {
                error_code: ERR_WT_SESSION_GONE,
                ..
            })
        ]
    ));
    assert_eq!(fixture_stream.write_buffer.len(), 1);
}

#[rstest]
fn test_receive_stop_sending_success(mut fixture_stream: Stream) {
    let h3_error_code = utilities::h3_error_code(ApplicationErrorCode(0x100));

    let effects = fixture_stream.receive_stop_sending(h3_error_code);

    assert!(matches!(
        effects.as_slice(),
        [
            Effect::User(UserEffect::EmitStreamEvent {
                event: StreamEvent::StopSendingReceived {
                    error_code: Some(ApplicationErrorCode(0x100)),
                },
                ..
            }),
            Effect::Quic(QuicEffect::ResetStream { error_code, .. })
        ] if *error_code == h3_error_code
    ));
    assert_eq!(fixture_stream.send_state, Some(StreamSendState::ResetSent));
    assert!(matches!(
        fixture_stream.send_error,
        Some(CommandError::StreamTerminated {
            error_code: Some(ApplicationErrorCode(0x100)),
        })
    ));
}

#[rstest]
fn test_reset_fails_buffered_and_pending_writes_success(mut fixture_stream: Stream) {
    fixture_stream.write(CommandId(1), Bytes::from_static(b"first"), false);
    fixture_stream.write(CommandId(2), Bytes::from_static(b"second"), false);
    fixture_stream.flush_writes(100);

    let effects = fixture_stream.reset(CommandId(3), ApplicationErrorCode(404));

    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::ResetStream { .. }),
            Effect::User(UserEffect::FailCommand {
                command_id: CommandId(1),
                error: CommandError::StreamTerminated {
                    error_code: Some(ApplicationErrorCode(404)),
                },
                ..
            }),
            Effect::User(UserEffect::FailCommand {
                command_id: CommandId(2),
                error: CommandError::StreamTerminated {
                    error_code: Some(ApplicationErrorCode(404)),
                },
                ..
            }),
            Effect::User(UserEffect::CompleteCommand {
                command_id: CommandId(3),
                result: CommandResult::None,
            })
        ]
    ));
    assert!(fixture_stream.write_buffer.is_empty());
}

#[rstest]
fn test_reset_local_command_success(mut fixture_stream: Stream) {
    let effects = fixture_stream.reset(CommandId(1), ApplicationErrorCode(404));

    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::ResetStream { error_code, .. }),
            Effect::User(UserEffect::CompleteCommand {
                command_id: CommandId(1),
                result: CommandResult::None,
            })
        ] if *error_code == utilities::h3_error_code(ApplicationErrorCode(404))
    ));
    assert_eq!(fixture_stream.send_state, Some(StreamSendState::ResetSent));
    assert!(matches!(
        fixture_stream.send_error,
        Some(CommandError::StreamTerminated {
            error_code: Some(ApplicationErrorCode(404)),
        })
    ));
}

#[rstest]
fn test_reset_on_reset_sent_idempotency_success(mut fixture_stream: Stream) {
    fixture_stream.reset(CommandId(1), ApplicationErrorCode(404));

    let effects = fixture_stream.reset(CommandId(2), ApplicationErrorCode(500));

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::CompleteCommand {
            command_id: CommandId(2),
            result: CommandResult::None,
        })]
    ));
    assert!(matches!(
        fixture_stream.send_error,
        Some(CommandError::StreamTerminated {
            error_code: Some(ApplicationErrorCode(404)),
        })
    ));
}

#[rstest]
fn test_reset_receive_only_fails() {
    let mut stream = create_stream(StreamDirection::ReceiveOnly);

    let effects = stream.reset(CommandId(1), ApplicationErrorCode(404));

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            command_id: CommandId(1),
            error: CommandError::Invalid,
            ..
        })]
    ));
}

#[rstest]
fn test_stop_after_stream_ended_received_terminates_without_frame_success(
    mut fixture_stream: Stream,
) {
    fixture_stream.receive_data(Bytes::new(), true);

    let effects = fixture_stream.stop(CommandId(1), ApplicationErrorCode(500));

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::CompleteCommand {
            command_id: CommandId(1),
            result: CommandResult::None,
        })]
    ));
    assert_eq!(
        fixture_stream.receive_state,
        Some(StreamReceiveState::ResetRead)
    );
    assert!(matches!(
        fixture_stream.receive_error,
        Some(CommandError::StreamTerminated {
            error_code: Some(ApplicationErrorCode(500)),
        })
    ));
}

#[rstest]
fn test_stop_local_command_success(mut fixture_stream: Stream) {
    fixture_stream.read(CommandId(9), 100);

    let effects = fixture_stream.stop(CommandId(1), ApplicationErrorCode(500));

    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Quic(QuicEffect::StopStream { error_code, .. }),
            Effect::User(UserEffect::FailCommand {
                command_id: CommandId(9),
                error: CommandError::StreamTerminated {
                    error_code: Some(ApplicationErrorCode(500)),
                },
                ..
            }),
            Effect::User(UserEffect::CompleteCommand {
                command_id: CommandId(1),
                result: CommandResult::None,
            })
        ] if *error_code == utilities::h3_error_code(ApplicationErrorCode(500))
    ));
    assert_eq!(
        fixture_stream.receive_state,
        Some(StreamReceiveState::ResetRead)
    );
    assert!(fixture_stream.pending_read_commands.is_empty());
}

#[rstest]
fn test_stop_on_reset_read_idempotency_success(mut fixture_stream: Stream) {
    fixture_stream.stop(CommandId(1), ApplicationErrorCode(500));

    let effects = fixture_stream.stop(CommandId(2), ApplicationErrorCode(600));

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::CompleteCommand {
            command_id: CommandId(2),
            result: CommandResult::None,
        })]
    ));
    assert!(matches!(
        fixture_stream.receive_error,
        Some(CommandError::StreamTerminated {
            error_code: Some(ApplicationErrorCode(500)),
        })
    ));
}

#[rstest]
fn test_stop_send_only_fails() {
    let mut stream = create_stream(StreamDirection::SendOnly);

    let effects = stream.stop(CommandId(1), ApplicationErrorCode(500));

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            command_id: CommandId(1),
            error: CommandError::Invalid,
            ..
        })]
    ));
}

#[rstest]
fn test_write_after_end_stream_buffered_fails(mut fixture_stream: Stream) {
    fixture_stream.write(CommandId(1), Bytes::from_static(b"data"), true);

    let effects = fixture_stream.write(CommandId(2), Bytes::from_static(b"more"), false);

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            command_id: CommandId(2),
            error: CommandError::StreamTerminated { error_code: None },
            ..
        })]
    ));
}

#[rstest]
fn test_write_after_session_gone_queues_command_success(mut fixture_stream: Stream) {
    fixture_stream.receive_stop_sending(ERR_WT_SESSION_GONE);

    let effects = fixture_stream.write(CommandId(1), Bytes::from_static(b"data"), false);

    assert!(effects.is_empty());
    assert_eq!(
        fixture_stream.write_buffer,
        VecDeque::from([(Bytes::new(), CommandId(1), false)])
    );
}

#[rstest]
fn test_write_empty_end_stream_after_end_stream_sent_no_op_success(mut fixture_stream: Stream) {
    fixture_stream.write(CommandId(1), Bytes::new(), true);
    fixture_stream.flush_writes(0);
    fixture_stream.handle_data_sent();

    let effects = fixture_stream.write(CommandId(2), Bytes::new(), true);

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::CompleteCommand {
            command_id: CommandId(2),
            result: CommandResult::None,
        })]
    ));
}

#[rstest]
fn test_write_on_reset_sent_fails(mut fixture_stream: Stream) {
    fixture_stream.reset(CommandId(1), ApplicationErrorCode(404));

    let effects = fixture_stream.write(CommandId(2), Bytes::from_static(b"data"), false);

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            command_id: CommandId(2),
            error: CommandError::StreamTerminated {
                error_code: Some(ApplicationErrorCode(404)),
            },
            ..
        })]
    ));
}

#[rstest]
fn test_write_queues_command_success(mut fixture_stream: Stream) {
    let effects = fixture_stream.write(CommandId(1), Bytes::from_static(b"data"), true);

    assert!(effects.is_empty());
    assert_eq!(
        fixture_stream.write_buffer,
        VecDeque::from([(Bytes::from_static(b"data"), CommandId(1), true)])
    );
}

#[rstest]
fn test_write_receive_only_fails() {
    let mut stream = create_stream(StreamDirection::ReceiveOnly);

    let effects = stream.write(CommandId(1), Bytes::from_static(b"data"), false);

    assert!(matches!(
        effects.as_slice(),
        [Effect::User(UserEffect::FailCommand {
            command_id: CommandId(1),
            error: CommandError::Invalid,
            ..
        })]
    ));
}
