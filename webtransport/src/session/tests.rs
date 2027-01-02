//! Unit tests for the `crate::session` module.

use std::future::{self, Future};
use std::pin::{Pin, pin};
use std::sync::LazyLock;
use std::task::Poll;

use bytes::Bytes;
use tokio::test as tokio_test;
use webtransport_protocol::{
    ApplicationErrorCode, CommandError, Configuration as ProtocolConfiguration,
    EarlyEventConfiguration, SessionEvent, SessionState, StreamDirection,
};
use webtransport_transport::{
    ClientConfiguration, Configuration as TransportConfiguration, ServerCertificateVerification,
    ServerConfiguration,
};

use super::*;
use crate::client::Client;
use crate::error::Error;
use crate::server::Server;

static CERTIFICATES: LazyLock<(Vec<u8>, Vec<u8>)> = LazyLock::new(|| {
    let Ok((_, certificate, private_key)) =
        webtransport_transport::generate_certificate("localhost", false, 1)
    else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    (certificate, private_key)
});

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

async fn create_session_request(
    protocol_configuration: &ProtocolConfiguration,
) -> (Server, Client, Session, Session) {
    let (server, url) = create_server(protocol_configuration).await;
    let client = create_client();
    let headers = vec![(Bytes::from_static(b"key"), Bytes::from_static(b"value"))];
    let wt_available_protocols = Some(vec!["first".to_owned(), "second".to_owned()]);
    let Ok(session) = client
        .connect(
            &format!("{url}/path?query"),
            headers,
            wt_available_protocols,
        )
        .await
    else {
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

    (server, client, session, peer_session)
}

async fn create_sessions() -> (Server, Client, Session, Session) {
    create_sessions_with(&ProtocolConfiguration::default()).await
}

async fn create_sessions_with(
    protocol_configuration: &ProtocolConfiguration,
) -> (Server, Client, Session, Session) {
    let (server, client, session, peer_session) =
        create_session_request(protocol_configuration).await;
    let Ok(()) = peer_session
        .accept(Vec::new(), Some("first".to_owned()))
        .await
    else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(_response) = session.ready().await else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    (server, client, session, peer_session)
}

async fn poll_once<F: Future>(mut future: Pin<&mut F>) -> Poll<F::Output> {
    future::poll_fn(|context| Poll::Ready(future.as_mut().poll(context))).await
}

#[tokio_test]
async fn test_accept_reports_response_to_peer() {
    let (_server, _client, session, peer_session) =
        create_session_request(&ProtocolConfiguration::default()).await;
    let headers = vec![(Bytes::from_static(b"key"), Bytes::from_static(b"value"))];

    let result = peer_session
        .accept(headers, Some("second".to_owned()))
        .await;

    assert!(matches!(result, Ok(())));
    assert!(matches!(
        session.ready().await,
        Ok(SessionResponse {
            headers,
            status_code: 200,
            wt_protocol: Some(wt_protocol),
        }) if wt_protocol == "second"
            && headers.iter().any(|(key, value)| key == "key" && value == "value")
    ));
    assert!(matches!(
        peer_session.ready().await,
        Ok(response) if response.status_code == 200
    ));
}

#[tokio_test]
async fn test_accept_twice_reports_command_failed() {
    let (_server, _client, _session, peer_session) = create_sessions().await;

    let result = peer_session.accept(Vec::new(), None).await;

    assert!(matches!(
        result,
        Err(Error::Command {
            error: CommandError::Invalid,
            ..
        })
    ));
}

#[tokio_test]
async fn test_close_on_terminated_session_succeeds() {
    let (_server, _client, session, _peer_session) = create_sessions().await;
    let Ok(()) = session.close(ApplicationErrorCode::new(1), None).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    session.closed().await;

    let result = session.close(ApplicationErrorCode::new(2), None).await;

    assert!(matches!(result, Ok(())));
}

#[tokio_test]
async fn test_close_terminates_session() {
    let (_server, _client, session, peer_session) = create_sessions().await;

    let result = session
        .close(ApplicationErrorCode::new(7), Some("reason".to_owned()))
        .await;

    assert!(matches!(result, Ok(())));
    assert!(matches!(
        session.closed().await,
        Error::Command {
            error: CommandError::SessionTerminated { error: Some(error) },
            reason,
        } if error.error_code == Some(ApplicationErrorCode::new(7))
            && reason == "wt_session validate failed"
    ));
    assert!(matches!(
        peer_session.closed().await,
        Error::Command {
            error: CommandError::SessionTerminated { error: Some(error) },
            ..
        } if error.error_code == Some(ApplicationErrorCode::new(7))
            && error.reason.as_deref() == Some("reason")
    ));
}

#[tokio_test]
async fn test_closed_after_connection_terminated_reports_connection_termination() {
    let (_server, _client, session, peer_session) = create_sessions().await;
    let Ok(()) = session
        .connection()
        .close(
            webtransport_protocol::constants::ERR_H3_REQUEST_REJECTED,
            None,
        )
        .await
    else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    let error = peer_session.closed().await;

    assert!(matches!(
        error,
        Error::Command {
            error: CommandError::ConnectionTerminated { error: Some(_) },
            reason,
        } if reason == "wt_session validate failed"
    ));
}

#[tokio_test]
async fn test_connection_returns_session_connection() {
    let (_server, _client, session, _peer_session) = create_sessions().await;

    let connection = session.connection();

    assert_eq!(connection.handle(), session.inner.handle);
}

#[tokio_test]
async fn test_create_bidirectional_stream_opens_stream_on_peer() {
    let (_server, _client, session, peer_session) = create_sessions().await;

    let result = session.create_bidirectional_stream().await;

    let Ok((mut send_stream, receive_stream)) = result else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(()) = send_stream.write(Bytes::from_static(b"data"), false).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    assert_eq!(send_stream.stream_id(), receive_stream.stream_id());
    assert!(matches!(
        peer_session.incoming_bidirectional_stream().await,
        Ok((peer_send_stream, peer_receive_stream))
            if peer_send_stream.stream_id() == send_stream.stream_id()
                && peer_receive_stream.stream_id() == send_stream.stream_id()
    ));
    assert!(matches!(
        send_stream.diagnostics().await,
        Ok(diagnostics) if diagnostics.direction == StreamDirection::Bidirectional
    ));
}

#[tokio_test]
async fn test_create_stream_cancelled_while_blocked_leaves_no_stream() {
    let mut protocol_configuration = ProtocolConfiguration::default();
    let Ok(()) = protocol_configuration.set_initial_max_streams_bidi(1) else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let (_server, _client, session, peer_session) =
        create_sessions_with(&protocol_configuration).await;
    let Ok((mut send_stream, mut receive_stream)) = session.create_bidirectional_stream().await
    else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let mut events = session.events();
    {
        let blocked_request = pin!(session.create_bidirectional_stream());
        assert!(poll_once(blocked_request).await.is_pending());
    }
    let Ok(()) = send_stream.write(Bytes::new(), true).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok((mut peer_send_stream, mut peer_receive_stream)) =
        peer_session.incoming_bidirectional_stream().await
    else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    assert!(matches!(peer_receive_stream.read(1).await, Ok(data) if data.is_empty()));
    let Ok(()) = peer_send_stream.write(Bytes::new(), true).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    assert!(matches!(receive_stream.read(1).await, Ok(data) if data.is_empty()));
    loop {
        let Some(event) = events.recv().await else {
            assert_eq!("some", "none");
            unreachable!()
        };
        if matches!(event, SessionEvent::MaxStreamsBidiUpdated { .. }) {
            break;
        }
    }

    let result = session.create_bidirectional_stream().await;

    assert!(matches!(result, Ok((_, _))));
    assert!(matches!(
        session.diagnostics().await,
        Ok(diagnostics) if diagnostics.local_streams_bidi_opened == 2
    ));
}

#[tokio_test]
async fn test_create_stream_on_terminated_session_reports_termination() {
    let (_server, _client, session, _peer_session) = create_sessions().await;
    let Ok(()) = session.close(ApplicationErrorCode::new(1), None).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    session.closed().await;

    let bidirectional_result = session.create_bidirectional_stream().await;
    let unidirectional_result = session.create_unidirectional_stream().await;

    assert!(matches!(
        bidirectional_result,
        Err(Error::Command {
            error: CommandError::SessionTerminated { .. },
            reason,
        }) if reason == "wt_session validate failed"
    ));
    assert!(matches!(
        unidirectional_result,
        Err(Error::Command {
            error: CommandError::SessionTerminated { .. },
            reason,
        }) if reason == "wt_session validate failed"
    ));
}

#[tokio_test]
async fn test_create_unidirectional_stream_opens_stream_on_peer() {
    let (_server, _client, session, peer_session) = create_sessions().await;

    let result = session.create_unidirectional_stream().await;

    let Ok(mut send_stream) = result else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(()) = send_stream.write(Bytes::from_static(b"data"), false).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    assert!(matches!(
        peer_session.incoming_unidirectional_stream().await,
        Ok(peer_receive_stream) if peer_receive_stream.stream_id() == send_stream.stream_id()
    ));
    assert!(matches!(
        send_stream.diagnostics().await,
        Ok(diagnostics) if diagnostics.direction == StreamDirection::SendOnly
    ));
}

#[tokio_test]
async fn test_diagnostics_returns_session_state() {
    let (_server, _client, session, peer_session) = create_sessions().await;

    let result = session.diagnostics().await;
    let peer_result = peer_session.diagnostics().await;

    assert!(matches!(
        result,
        Ok(diagnostics) if diagnostics.is_client
            && diagnostics.path == "/path?query"
            && diagnostics.state == SessionState::Connected
    ));
    assert!(matches!(
        peer_result,
        Ok(diagnostics) if !diagnostics.is_client
            && diagnostics.state == SessionState::Connected
    ));
}

#[tokio_test]
async fn test_drain_notifies_peer() {
    let (_server, _client, session, peer_session) = create_sessions().await;
    let mut events = peer_session.events();

    let result = session.drain().await;

    assert!(matches!(result, Ok(())));
    loop {
        let Some(event) = events.recv().await else {
            assert_eq!("some", "none");
            unreachable!()
        };
        if matches!(event, SessionEvent::Draining) {
            break;
        }
    }
    assert!(matches!(
        peer_session.diagnostics().await,
        Ok(diagnostics) if diagnostics.state == SessionState::Draining
    ));
}

#[tokio_test]
async fn test_drop_last_handle_closes_session() {
    let (_server, _client, session, peer_session) = create_sessions().await;
    let connection = session.connection().clone();

    drop(session);

    assert!(matches!(
        peer_session.closed().await,
        Error::Command {
            error: CommandError::SessionTerminated { error: Some(error) },
            ..
        } if error.error_code == Some(ApplicationErrorCode::new(0))
    ));
    assert!(matches!(
        connection.diagnostics().await,
        Ok(diagnostics) if diagnostics.is_client
    ));
}

#[tokio_test]
async fn test_events_on_terminated_session_closes_subscription() {
    let (_server, _client, session, _peer_session) = create_sessions().await;
    let Ok(()) = session.close(ApplicationErrorCode::new(1), None).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    session.closed().await;

    let mut events = session.events();

    assert!(events.recv().await.is_none());
}

#[tokio_test]
async fn test_events_relays_session_events() {
    let (_server, _client, session, _peer_session) = create_sessions().await;
    let mut events = session.events();
    let Ok(_diagnostics) = session.diagnostics().await else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    let result = session.close(ApplicationErrorCode::new(1), None).await;

    assert!(matches!(result, Ok(())));
    loop {
        let Some(event) = events.recv().await else {
            assert_eq!("some", "none");
            unreachable!()
        };
        if matches!(event, SessionEvent::Closed { .. }) {
            break;
        }
    }
    assert!(events.recv().await.is_none());
}

#[tokio_test]
async fn test_incoming_stream_on_terminated_session_reports_termination() {
    let (_server, _client, session, peer_session) = create_sessions().await;
    let Ok(()) = session.close(ApplicationErrorCode::new(7), None).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    let bidirectional_result = peer_session.incoming_bidirectional_stream().await;
    let unidirectional_result = peer_session.incoming_unidirectional_stream().await;

    assert!(matches!(
        bidirectional_result,
        Err(Error::Command {
            error: CommandError::SessionTerminated { error: Some(error) },
            reason,
        }) if error.error_code == Some(ApplicationErrorCode::new(7))
            && reason == "wt_session validate failed"
    ));
    assert!(matches!(
        unidirectional_result,
        Err(Error::Command {
            error: CommandError::SessionTerminated { .. },
            reason,
        }) if reason == "wt_session validate failed"
    ));
}

#[tokio_test]
async fn test_keying_material_matches_on_both_peers() {
    let (_server, _client, session, peer_session) = create_sessions().await;

    let result = session
        .keying_material("label".to_owned(), Bytes::from_static(b"context"), 32)
        .await;
    let peer_result = peer_session
        .keying_material("label".to_owned(), Bytes::from_static(b"context"), 32)
        .await;
    let other_result = peer_session
        .keying_material("other".to_owned(), Bytes::from_static(b"context"), 32)
        .await;

    let Ok(keying_material) = result else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    assert_eq!(keying_material.len(), 32);
    assert!(matches!(peer_result, Ok(data) if data == keying_material));
    assert!(matches!(other_result, Ok(data) if data != keying_material));
}

#[tokio_test]
async fn test_max_datagram_size_returns_size() {
    let (_server, _client, session, _peer_session) = create_sessions().await;

    let result = session.max_datagram_size().await;

    assert!(matches!(result, Ok(max_datagram_size) if max_datagram_size > 0));
}

#[tokio_test]
async fn test_read_datagram_cancelled_keeps_datagram() {
    let (_server, _client, session, peer_session) = create_sessions().await;
    {
        let cancelled_read = pin!(session.read_datagram());
        assert!(poll_once(cancelled_read).await.is_pending());
    }
    let Ok(true) = peer_session
        .send_datagram(Bytes::from_static(b"data"))
        .await
    else {
        assert_eq!("ok(true)", "other");
        unreachable!()
    };

    let result = session.read_datagram().await;

    assert!(matches!(result, Ok(data) if data == "data"));
}

#[tokio_test]
async fn test_read_datagram_interrupted_by_close_reports_termination() {
    let (_server, _client, session, peer_session) = create_sessions().await;
    let close = async {
        let Ok(()) = peer_session.close(ApplicationErrorCode::new(7), None).await else {
            assert_eq!("ok", "err");
            unreachable!()
        };
    };

    let (result, ()) = tokio::join!(session.read_datagram(), close);

    assert!(matches!(
        result,
        Err(Error::Command {
            error: CommandError::SessionTerminated { error: Some(error) },
            ..
        }) if error.error_code == Some(ApplicationErrorCode::new(7))
    ));
}

#[tokio_test]
async fn test_read_datagram_on_terminated_session_reports_termination() {
    let (_server, _client, session, _peer_session) = create_sessions().await;
    let Ok(()) = session.close(ApplicationErrorCode::new(1), None).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    session.closed().await;

    let result = session.read_datagram().await;

    assert!(matches!(
        result,
        Err(Error::Command {
            error: CommandError::SessionTerminated { .. },
            reason,
        }) if reason == "wt_session validate failed"
    ));
}

#[tokio_test]
async fn test_ready_on_rejected_session_reports_termination() {
    let (_server, _client, session, peer_session) =
        create_session_request(&ProtocolConfiguration::default()).await;
    let headers = vec![(Bytes::from_static(b"key"), Bytes::from_static(b"value"))];

    let result = peer_session.reject(headers, 403).await;

    assert!(matches!(result, Ok(())));
    assert!(matches!(
        session.ready().await,
        Err(Error::Command {
            error: CommandError::SessionTerminated { error: Some(error) },
            reason,
        }) if error.status_code == Some(403)
            && error.response_headers.as_ref().is_some_and(|headers| {
                headers.iter().any(|(key, value)| key == "key" && value == "value")
            })
            && reason == "wt_session validate failed"
    ));
}

#[tokio_test]
async fn test_request_accessors_return_request() {
    let (_server, _client, session, peer_session) =
        create_session_request(&ProtocolConfiguration::default()).await;

    assert_eq!(peer_session.path(), "/path?query");
    assert_eq!(session.path(), "/path?query");
    assert_eq!(peer_session.session_id(), session.session_id());
    assert!(
        peer_session
            .headers()
            .iter()
            .any(|(key, value)| key == "key" && value == "value")
    );
    assert!(matches!(
        peer_session.wt_available_protocols(),
        Some([first, second]) if first == "first" && second == "second"
    ));
    assert!(matches!(
        session.wt_available_protocols(),
        Some([first, second]) if first == "first" && second == "second"
    ));
}

#[tokio_test]
async fn test_send_datagram_delivers_datagram_to_peer() {
    let (_server, _client, session, peer_session) = create_sessions().await;

    let result = session.send_datagram(Bytes::from_static(b"data")).await;

    assert!(matches!(result, Ok(true)));
    assert!(matches!(peer_session.read_datagram().await, Ok(data) if data == "data"));
}
