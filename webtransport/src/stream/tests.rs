//! Unit tests for the `crate::stream` module.

use std::future::{self, Future};
use std::io::ErrorKind;
use std::pin::{Pin, pin};
use std::sync::LazyLock;
use std::task::Poll;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::test as tokio_test;
use webtransport_protocol::{
    ApplicationErrorCode, CommandError, Configuration as ProtocolConfiguration,
    EarlyEventConfiguration, StreamDirection, StreamEvent,
};
use webtransport_transport::{
    ClientConfiguration, Configuration as TransportConfiguration, ServerCertificateVerification,
    ServerConfiguration,
};

use super::*;
use crate::client::Client;
use crate::error::Error;
use crate::server::Server;
use crate::session::Session;

static CERTIFICATES: LazyLock<(Vec<u8>, Vec<u8>)> = LazyLock::new(|| {
    let Ok((_, certificate, private_key)) =
        webtransport_transport::generate_certificate("localhost", false, 1)
    else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    (certificate, private_key)
});

async fn create_bidirectional_streams(
    session: &Session,
    peer_session: &Session,
) -> (SendStream, ReceiveStream, SendStream, ReceiveStream) {
    let Ok((mut send_stream, receive_stream)) = session.create_bidirectional_stream().await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(()) = send_stream.write(Bytes::from_static(b"open"), false).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok((peer_send_stream, mut peer_receive_stream)) =
        peer_session.incoming_bidirectional_stream().await
    else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(_data) = peer_receive_stream.read(4).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    (
        send_stream,
        receive_stream,
        peer_send_stream,
        peer_receive_stream,
    )
}

fn create_client() -> Client {
    let mut client_configuration = ClientConfiguration::default();
    let Ok(()) = client_configuration
        .set_server_certificate_verification(ServerCertificateVerification::Disabled)
    else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(client) = Client::new(
        &ProtocolConfiguration::default(),
        &TransportConfiguration::default(),
        &client_configuration,
    ) else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    client
}

async fn create_server(protocol_configuration: &ProtocolConfiguration) -> (Server, String) {
    let (certificate, private_key) = CERTIFICATES.clone();
    let Ok(server_configuration) = ServerConfiguration::new(vec![certificate], private_key) else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(server) = Server::bind(
        protocol_configuration,
        &EarlyEventConfiguration::default(),
        &TransportConfiguration::default(),
        &server_configuration,
        "127.0.0.1:0",
    )
    .await
    else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Some(address) = server.local_addresses().first() else {
        assert_eq!("some", "none");
        unreachable!()
    };
    let url = format!("https://{address}");

    (server, url)
}

async fn create_sessions() -> (Server, Client, Session, Session) {
    let (server, url) = create_server(&ProtocolConfiguration::default()).await;
    let client = create_client();
    let Ok(session) = client.connect(&url, Vec::new(), None).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(connection) = server.incoming_connection().await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(peer_session) = connection.incoming_session().await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(()) = peer_session.accept(Vec::new(), None).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(_response) = session.ready().await else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    (server, client, session, peer_session)
}

async fn create_unidirectional_streams(
    session: &Session,
    peer_session: &Session,
) -> (SendStream, ReceiveStream) {
    let Ok(mut send_stream) = session.create_unidirectional_stream().await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(()) = send_stream.write(Bytes::from_static(b"open"), false).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(mut peer_receive_stream) = peer_session.incoming_unidirectional_stream().await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(_data) = peer_receive_stream.read(4).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    (send_stream, peer_receive_stream)
}

async fn poll_once<F: Future>(mut future: Pin<&mut F>) -> Poll<F::Output> {
    future::poll_fn(|context| Poll::Ready(future.as_mut().poll(context))).await
}

#[tokio_test]
async fn test_receive_stream_async_read_reads_until_end() {
    let (_server, _client, session, peer_session) = create_sessions().await;
    let (mut send_stream, mut peer_receive_stream) =
        create_unidirectional_streams(&session, &peer_session).await;
    let Ok(()) = send_stream.write(Bytes::from_static(b"data"), true).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let mut buffer = Vec::new();

    let result = peer_receive_stream.read_to_end(&mut buffer).await;

    assert!(matches!(result, Ok(4)));
    assert_eq!(buffer, b"data");
}

#[tokio_test]
async fn test_receive_stream_async_read_reports_io_error() {
    let (_server, _client, session, peer_session) = create_sessions().await;
    let (mut send_stream, mut peer_receive_stream) =
        create_unidirectional_streams(&session, &peer_session).await;
    let Ok(()) = send_stream.reset(ApplicationErrorCode::new(7)).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let mut buffer = Vec::new();

    let result = peer_receive_stream.read_to_end(&mut buffer).await;

    assert!(matches!(
        result,
        Err(e) if e.kind() == ErrorKind::Other
            && e.get_ref().is_some_and(|inner| matches!(
                inner.downcast_ref::<Error>(),
                Some(Error::Command {
                    error: CommandError::StreamTerminated { error_code },
                    ..
                }) if *error_code == Some(ApplicationErrorCode::new(7))
            ))
    ));
}

#[tokio_test]
async fn test_receive_stream_closed_after_end_returns_ok() {
    let (_server, _client, session, peer_session) = create_sessions().await;
    let (mut send_stream, mut peer_receive_stream) =
        create_unidirectional_streams(&session, &peer_session).await;
    let Ok(()) = send_stream.write(Bytes::new(), true).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(_data) = peer_receive_stream.read(1).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    let result = peer_receive_stream.closed().await;

    assert!(matches!(result, Ok(())));
}

#[tokio_test]
async fn test_receive_stream_closed_after_reset_reports_termination() {
    let (_server, _client, session, peer_session) = create_sessions().await;
    let (mut send_stream, peer_receive_stream) =
        create_unidirectional_streams(&session, &peer_session).await;
    let Ok(()) = send_stream.reset(ApplicationErrorCode::new(7)).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    let result = peer_receive_stream.closed().await;

    assert!(matches!(
        result,
        Err(Error::Command {
            error: CommandError::StreamTerminated { error_code },
            reason,
        }) if error_code == Some(ApplicationErrorCode::new(7))
            && reason == "wt_receive_stream validate failed"
    ));
}

#[tokio_test]
async fn test_receive_stream_diagnostics_on_closed_stream_reports_termination() {
    let (_server, _client, session, peer_session) = create_sessions().await;
    let (mut send_stream, peer_receive_stream) =
        create_unidirectional_streams(&session, &peer_session).await;
    let Ok(()) = send_stream.reset(ApplicationErrorCode::new(7)).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Err(_) = peer_receive_stream.closed().await else {
        assert_eq!("err", "ok");
        unreachable!()
    };

    let result = peer_receive_stream.diagnostics().await;

    assert!(matches!(
        result,
        Err(Error::Command {
            error: CommandError::StreamTerminated { error_code },
            reason,
        }) if error_code == Some(ApplicationErrorCode::new(7))
            && reason == "wt_stream validate failed"
    ));
}

#[tokio_test]
async fn test_receive_stream_diagnostics_returns_stream_state() {
    let (_server, _client, session, peer_session) = create_sessions().await;
    let (_send_stream, peer_receive_stream) =
        create_unidirectional_streams(&session, &peer_session).await;

    let result = peer_receive_stream.diagnostics().await;

    assert!(matches!(
        result,
        Ok(diagnostics) if diagnostics.direction == StreamDirection::ReceiveOnly
            && diagnostics.is_peer_initiated
    ));
}

#[tokio_test]
async fn test_receive_stream_drop_after_end_sends_nothing() {
    let (_server, _client, session, peer_session) = create_sessions().await;
    let (mut send_stream, mut peer_receive_stream) =
        create_unidirectional_streams(&session, &peer_session).await;
    let Ok(()) = send_stream.write(Bytes::new(), true).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(_data) = peer_receive_stream.read(1).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    drop(peer_receive_stream);

    assert!(matches!(send_stream.closed().await, Ok(())));
}

#[tokio_test]
async fn test_receive_stream_drop_before_end_stops_stream() {
    let (_server, _client, session, peer_session) = create_sessions().await;
    let (send_stream, peer_receive_stream) =
        create_unidirectional_streams(&session, &peer_session).await;

    drop(peer_receive_stream);

    assert!(matches!(
        send_stream.closed().await,
        Err(Error::Command {
            error: CommandError::StreamTerminated { error_code },
            reason,
        }) if error_code == Some(ApplicationErrorCode::new(0))
            && reason == "wt_send_stream validate failed"
    ));
}

#[tokio_test]
async fn test_receive_stream_events_relays_stream_events() {
    let (_server, _client, session, peer_session) = create_sessions().await;
    let (mut send_stream, peer_receive_stream) =
        create_unidirectional_streams(&session, &peer_session).await;
    let mut events = peer_receive_stream.events();
    let Ok(_diagnostics) = peer_receive_stream.diagnostics().await else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    let result = send_stream.reset(ApplicationErrorCode::new(7)).await;

    assert!(matches!(result, Ok(())));
    assert!(matches!(
        events.recv().await,
        Some(StreamEvent::ResetReceived { error_code })
            if error_code == Some(ApplicationErrorCode::new(7))
    ));
    assert!(matches!(
        events.recv().await,
        Some(StreamEvent::Closed { .. })
    ));
    assert!(events.recv().await.is_none());
}

#[tokio_test]
async fn test_receive_stream_read_after_end_returns_no_bytes() {
    let (_server, _client, session, peer_session) = create_sessions().await;
    let (mut send_stream, mut peer_receive_stream) =
        create_unidirectional_streams(&session, &peer_session).await;
    let Ok(()) = send_stream.write(Bytes::new(), true).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(_data) = peer_receive_stream.read(1).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(()) = peer_receive_stream.closed().await else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    let result = peer_receive_stream.read(1).await;

    assert!(matches!(result, Ok(data) if data.is_empty()));
    assert!(peer_receive_stream.stream_ended);
}

#[tokio_test]
async fn test_receive_stream_read_cancelled_keeps_data() {
    let (_server, _client, session, peer_session) = create_sessions().await;
    let (mut send_stream, mut peer_receive_stream) =
        create_unidirectional_streams(&session, &peer_session).await;
    {
        let cancelled_read = pin!(peer_receive_stream.read(4));
        assert!(poll_once(cancelled_read).await.is_pending());
    }
    let Ok(()) = send_stream.write(Bytes::from_static(b"data"), false).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    let result = peer_receive_stream.read(4).await;

    assert!(matches!(result, Ok(data) if data == "data"));
}

#[tokio_test]
async fn test_receive_stream_read_on_terminated_stream_reports_termination() {
    let (_server, _client, session, peer_session) = create_sessions().await;
    let (mut send_stream, mut peer_receive_stream) =
        create_unidirectional_streams(&session, &peer_session).await;
    let Ok(()) = send_stream.reset(ApplicationErrorCode::new(7)).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Err(_) = peer_receive_stream.closed().await else {
        assert_eq!("err", "ok");
        unreachable!()
    };

    let result = peer_receive_stream.read(4).await;

    assert!(matches!(
        result,
        Err(Error::Command {
            error: CommandError::StreamTerminated { error_code },
            reason,
        }) if error_code == Some(ApplicationErrorCode::new(7))
            && reason == "wt_receive_stream validate failed"
    ));
    assert!(peer_receive_stream.pending_read.is_none());
}

#[tokio_test]
async fn test_receive_stream_read_returns_at_most_max_size() {
    let (_server, _client, session, peer_session) = create_sessions().await;
    let (mut send_stream, mut peer_receive_stream) =
        create_unidirectional_streams(&session, &peer_session).await;
    let Ok(()) = send_stream.write(Bytes::from_static(b"data"), true).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    let first_result = peer_receive_stream.read(3).await;
    let empty_result = peer_receive_stream.read(0).await;
    let second_result = peer_receive_stream.read(3).await;
    let last_result = peer_receive_stream.read(3).await;

    assert!(matches!(first_result, Ok(data) if data == "dat"));
    assert!(matches!(empty_result, Ok(data) if data.is_empty()));
    assert!(matches!(second_result, Ok(data) if data == "a"));
    assert!(matches!(last_result, Ok(data) if data.is_empty()));
}

#[tokio_test]
async fn test_receive_stream_read_with_buffered_data_returns_buffered_data() {
    let (_server, _client, session, peer_session) = create_sessions().await;
    let (_send_stream, mut peer_receive_stream) =
        create_unidirectional_streams(&session, &peer_session).await;
    peer_receive_stream.read_buffer = Bytes::from_static(b"data");

    let first_result = peer_receive_stream.read(3).await;
    let second_result = peer_receive_stream.read(3).await;

    assert!(matches!(first_result, Ok(data) if data == "dat"));
    assert!(matches!(second_result, Ok(data) if data == "a"));
    assert!(peer_receive_stream.read_buffer.is_empty());
}

#[tokio_test]
async fn test_receive_stream_stop_on_closed_stream_succeeds() {
    let (_server, _client, session, peer_session) = create_sessions().await;
    let (mut send_stream, mut peer_receive_stream) =
        create_unidirectional_streams(&session, &peer_session).await;
    let Ok(()) = send_stream.reset(ApplicationErrorCode::new(7)).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Err(_) = peer_receive_stream.closed().await else {
        assert_eq!("err", "ok");
        unreachable!()
    };

    let result = peer_receive_stream.stop(ApplicationErrorCode::new(1)).await;

    assert!(matches!(result, Ok(())));
}

#[tokio_test]
async fn test_receive_stream_stop_terminates_peer_writes() {
    let (_server, _client, session, peer_session) = create_sessions().await;
    let (mut send_stream, mut peer_receive_stream) =
        create_unidirectional_streams(&session, &peer_session).await;

    let result = peer_receive_stream.stop(ApplicationErrorCode::new(7)).await;

    assert!(matches!(result, Ok(())));
    assert!(matches!(
        send_stream.closed().await,
        Err(Error::Command {
            error: CommandError::StreamTerminated { error_code },
            ..
        }) if error_code == Some(ApplicationErrorCode::new(7))
    ));
    assert!(matches!(
        send_stream.write(Bytes::from_static(b"data"), false).await,
        Err(Error::Command {
            error: CommandError::StreamTerminated { error_code },
            reason,
        }) if error_code == Some(ApplicationErrorCode::new(7))
            && reason == "wt_send_stream validate failed"
    ));
}

#[tokio_test]
async fn test_send_stream_async_write_reports_io_error() {
    let (_server, _client, session, peer_session) = create_sessions().await;
    let (mut send_stream, mut peer_receive_stream) =
        create_unidirectional_streams(&session, &peer_session).await;
    let Ok(()) = peer_receive_stream.stop(ApplicationErrorCode::new(7)).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Err(_) = send_stream.closed().await else {
        assert_eq!("err", "ok");
        unreachable!()
    };

    let write_result = send_stream.write_all(b"data").await;
    let shutdown_result = send_stream.shutdown().await;

    assert!(matches!(
        write_result,
        Err(e) if e.kind() == ErrorKind::Other
            && e.get_ref().is_some_and(|inner| matches!(
                inner.downcast_ref::<Error>(),
                Some(Error::Command {
                    error: CommandError::StreamTerminated { .. },
                    ..
                })
            ))
    ));
    assert!(matches!(shutdown_result, Ok(())));
}

#[tokio_test]
async fn test_send_stream_async_write_writes_and_ends_stream() {
    let (_server, _client, session, peer_session) = create_sessions().await;
    let (mut send_stream, mut peer_receive_stream) =
        create_unidirectional_streams(&session, &peer_session).await;
    let mut buffer = Vec::new();

    let write_result = send_stream.write_all(b"data").await;
    let empty_write_result = AsyncWriteExt::write(&mut send_stream, &[]).await;
    let flush_result = send_stream.flush().await;
    let shutdown_result = send_stream.shutdown().await;
    let repeated_shutdown_result = send_stream.shutdown().await;

    assert!(matches!(write_result, Ok(())));
    assert!(matches!(empty_write_result, Ok(0)));
    assert!(matches!(flush_result, Ok(())));
    assert!(matches!(shutdown_result, Ok(())));
    assert!(matches!(repeated_shutdown_result, Ok(())));
    assert!(send_stream.end_stream_sent);
    assert!(matches!(
        peer_receive_stream.read_to_end(&mut buffer).await,
        Ok(4)
    ));
    assert_eq!(buffer, b"data");
}

#[tokio_test]
async fn test_send_stream_closed_after_end_returns_ok() {
    let (_server, _client, session, peer_session) = create_sessions().await;
    let (mut send_stream, mut peer_receive_stream) =
        create_unidirectional_streams(&session, &peer_session).await;
    let Ok(()) = send_stream.write(Bytes::new(), true).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(_data) = peer_receive_stream.read(1).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    let result = send_stream.closed().await;

    assert!(matches!(result, Ok(())));
}

#[tokio_test]
async fn test_send_stream_diagnostics_on_closed_stream_reports_termination() {
    let (_server, _client, session, peer_session) = create_sessions().await;
    let (mut send_stream, _peer_receive_stream) =
        create_unidirectional_streams(&session, &peer_session).await;
    let Ok(()) = send_stream.reset(ApplicationErrorCode::new(7)).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Err(_) = send_stream.closed().await else {
        assert_eq!("err", "ok");
        unreachable!()
    };

    let result = send_stream.diagnostics().await;

    assert!(matches!(
        result,
        Err(Error::Command {
            error: CommandError::StreamTerminated { .. },
            reason,
        }) if reason == "wt_stream validate failed"
    ));
}

#[tokio_test]
async fn test_send_stream_diagnostics_returns_stream_state() {
    let (_server, _client, session, peer_session) = create_sessions().await;
    let (send_stream, _peer_receive_stream) =
        create_unidirectional_streams(&session, &peer_session).await;

    let result = send_stream.diagnostics().await;

    assert!(matches!(
        result,
        Ok(diagnostics) if diagnostics.direction == StreamDirection::SendOnly
            && !diagnostics.is_peer_initiated
    ));
}

#[tokio_test]
async fn test_send_stream_drop_after_end_stream_sends_nothing() {
    let (_server, _client, session, peer_session) = create_sessions().await;
    let (mut send_stream, mut peer_receive_stream) =
        create_unidirectional_streams(&session, &peer_session).await;
    let Ok(()) = send_stream.write(Bytes::from_static(b"data"), true).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    drop(send_stream);

    assert!(matches!(peer_receive_stream.read(4).await, Ok(data) if data == "data"));
    assert!(matches!(peer_receive_stream.read(4).await, Ok(data) if data.is_empty()));
    assert!(matches!(peer_receive_stream.closed().await, Ok(())));
}

#[tokio_test]
async fn test_send_stream_drop_before_end_stream_resets_stream() {
    let (_server, _client, session, peer_session) = create_sessions().await;
    let (send_stream, mut peer_receive_stream) =
        create_unidirectional_streams(&session, &peer_session).await;

    drop(send_stream);

    assert!(matches!(
        peer_receive_stream.read(4).await,
        Err(Error::Command {
            error: CommandError::StreamTerminated { error_code },
            ..
        }) if error_code == Some(ApplicationErrorCode::new(0))
    ));
}

#[tokio_test]
async fn test_send_stream_events_relays_stream_events() {
    let (_server, _client, session, peer_session) = create_sessions().await;
    let (send_stream, mut peer_receive_stream) =
        create_unidirectional_streams(&session, &peer_session).await;
    let mut events = send_stream.events();
    let Ok(_diagnostics) = send_stream.diagnostics().await else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    let result = peer_receive_stream.stop(ApplicationErrorCode::new(7)).await;

    assert!(matches!(result, Ok(())));
    loop {
        let Some(event) = events.recv().await else {
            assert_eq!("some", "none");
            unreachable!()
        };
        if matches!(
            event,
            StreamEvent::StopSendingReceived { error_code }
                if error_code == Some(ApplicationErrorCode::new(7))
        ) {
            break;
        }
    }
    loop {
        let Some(event) = events.recv().await else {
            assert_eq!("some", "none");
            unreachable!()
        };
        if matches!(event, StreamEvent::Closed { .. }) {
            break;
        }
    }
    assert!(events.recv().await.is_none());
}

#[tokio_test]
async fn test_send_stream_reset_on_closed_stream_succeeds() {
    let (_server, _client, session, peer_session) = create_sessions().await;
    let (mut send_stream, mut peer_receive_stream) =
        create_unidirectional_streams(&session, &peer_session).await;
    let Ok(()) = peer_receive_stream.stop(ApplicationErrorCode::new(7)).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Err(_) = send_stream.closed().await else {
        assert_eq!("err", "ok");
        unreachable!()
    };

    let result = send_stream.reset(ApplicationErrorCode::new(1)).await;

    assert!(matches!(result, Ok(())));
}

#[tokio_test]
async fn test_send_stream_reset_terminates_peer_reads() {
    let (_server, _client, session, peer_session) = create_sessions().await;
    let (mut send_stream, mut peer_receive_stream) =
        create_unidirectional_streams(&session, &peer_session).await;

    let result = send_stream.reset(ApplicationErrorCode::new(7)).await;

    assert!(matches!(result, Ok(())));
    assert!(matches!(
        peer_receive_stream.read(4).await,
        Err(Error::Command {
            error: CommandError::StreamTerminated { error_code },
            ..
        }) if error_code == Some(ApplicationErrorCode::new(7))
    ));
}

#[tokio_test]
async fn test_send_stream_write_delivers_data_to_peer() {
    let (_server, _client, session, peer_session) = create_sessions().await;
    let (mut send_stream, mut peer_receive_stream) =
        create_unidirectional_streams(&session, &peer_session).await;

    let result = send_stream.write(Bytes::from_static(b"data"), true).await;

    assert!(matches!(result, Ok(())));
    assert!(send_stream.end_stream_sent);
    assert!(matches!(peer_receive_stream.read(8).await, Ok(data) if data == "data"));
    assert!(matches!(peer_receive_stream.read(8).await, Ok(data) if data.is_empty()));
}

#[tokio_test]
async fn test_send_stream_write_empty_end_stream_on_terminated_stream_succeeds() {
    let (_server, _client, session, peer_session) = create_sessions().await;
    let (mut send_stream, mut peer_receive_stream) =
        create_unidirectional_streams(&session, &peer_session).await;
    let Ok(()) = peer_receive_stream.stop(ApplicationErrorCode::new(7)).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Err(_) = send_stream.closed().await else {
        assert_eq!("err", "ok");
        unreachable!()
    };

    let result = send_stream.write(Bytes::new(), true).await;

    assert!(matches!(result, Ok(())));
    assert!(!send_stream.end_stream_sent);
}

#[tokio_test]
async fn test_split_bidirectional_stream_returns_both_directions() {
    let (_server, _client, session, peer_session) = create_sessions().await;

    let (send_stream, receive_stream, mut peer_send_stream, mut peer_receive_stream) =
        create_bidirectional_streams(&session, &peer_session).await;

    assert_eq!(send_stream.stream_id(), receive_stream.stream_id());
    assert_eq!(peer_send_stream.stream_id(), send_stream.stream_id());
    assert_eq!(peer_receive_stream.stream_id(), send_stream.stream_id());
    assert_eq!(send_stream.session().session_id(), session.session_id());
    assert_eq!(receive_stream.session().session_id(), session.session_id());
    assert!(matches!(
        peer_send_stream.diagnostics().await,
        Ok(diagnostics) if diagnostics.direction == StreamDirection::Bidirectional
            && diagnostics.is_peer_initiated
    ));
    drop(send_stream);
    assert!(matches!(
        peer_receive_stream.read(4).await,
        Err(Error::Command {
            error: CommandError::StreamTerminated { .. },
            ..
        })
    ));
    assert!(matches!(
        peer_send_stream
            .write(Bytes::from_static(b"data"), false)
            .await,
        Ok(())
    ));
}

#[tokio_test]
async fn test_stream_operations_after_session_terminated_report_termination() {
    let (_server, _client, session, peer_session) = create_sessions().await;
    let (mut send_stream, mut receive_stream, _peer_send_stream, _peer_receive_stream) =
        create_bidirectional_streams(&session, &peer_session).await;
    let Ok(()) = session.close(ApplicationErrorCode::new(7), None).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    let send_result = send_stream.closed().await;
    let receive_result = receive_stream.closed().await;
    let write_result = send_stream.write(Bytes::from_static(b"data"), false).await;
    let read_result = receive_stream.read(4).await;

    assert!(matches!(send_result, Err(Error::Command { .. })));
    assert!(matches!(receive_result, Err(Error::Command { .. })));
    assert!(matches!(
        write_result,
        Err(Error::Command { reason, .. }) if reason == "wt_send_stream validate failed"
    ));
    assert!(matches!(
        read_result,
        Err(Error::Command { reason, .. }) if reason == "wt_receive_stream validate failed"
    ));
}
