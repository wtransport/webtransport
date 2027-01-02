//! Unit tests for the `crate::connection` module.

use std::future::{self, Future};
use std::pin::{Pin, pin};
use std::sync::LazyLock;
use std::task::Poll;

use bytes::Bytes;
use tokio::test as tokio_test;
use webtransport_protocol::constants::{ERR_H3_GREASE, ERR_H3_NO_ERROR, ERR_H3_REQUEST_REJECTED};
use webtransport_protocol::{
    CommandError, Configuration as ProtocolConfiguration, ConnectionEvent, ConnectionState,
    ConnectionTermination, EarlyEventConfiguration, SessionEvent,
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

async fn create_connections() -> (Server, Client, Session, Connection) {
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

    (server, client, session, connection)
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

async fn poll_once<F: Future>(mut future: Pin<&mut F>) -> Poll<F::Output> {
    future::poll_fn(|context| Poll::Ready(future.as_mut().poll(context))).await
}

#[tokio_test]
async fn test_close_on_terminated_connection_succeeds() {
    let (_server, _client, session, _peer_connection) = create_connections().await;
    let connection = session.connection();
    let Ok(()) = connection.close(ERR_H3_NO_ERROR, None).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    connection.closed().await;

    let result = connection.close(ERR_H3_REQUEST_REJECTED, None).await;

    assert!(matches!(result, Ok(())));
}

#[tokio_test]
async fn test_close_terminates_connection() {
    let (_server, _client, session, peer_connection) = create_connections().await;
    let connection = session.connection();

    let result = connection
        .close(ERR_H3_REQUEST_REJECTED, Some("reason".to_owned()))
        .await;

    assert!(matches!(result, Ok(())));
    assert!(matches!(
        connection.closed().await,
        Error::Command {
            error: CommandError::ConnectionTerminated { error: Some(error) },
            reason,
        } if error.termination == ConnectionTermination::LocalClose
            && reason == "wt_connection validate failed"
    ));
    assert!(matches!(
        peer_connection.closed().await,
        Error::Command {
            error: CommandError::ConnectionTerminated { error: Some(error) },
            ..
        } if error.termination == ConnectionTermination::PeerClose
            && error.h3_error_code == Some(ERR_H3_REQUEST_REJECTED)
            && error.reason.as_deref() == Some("reason")
    ));
}

#[tokio_test]
async fn test_create_session_adds_default_user_agent() {
    let (_server, _client, _session, peer_connection) = create_connections().await;

    let result = peer_connection.incoming_session().await;

    let Ok(peer_session) = result else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let user_agents: Vec<&Bytes> = peer_session
        .headers()
        .iter()
        .filter(|(key, _)| key.as_ref() == b"user-agent")
        .map(|(_, value)| value)
        .collect();
    assert!(matches!(
        user_agents.as_slice(),
        [value] if value.as_ref() == format!("webtransport/{}", env!("CARGO_PKG_VERSION")).as_bytes()
    ));
}

#[tokio_test]
async fn test_create_session_after_cancelled_request_succeeds() {
    let (_server, _client, session, peer_connection) = create_connections().await;
    let connection = session.connection();
    {
        let request = pin!(connection.create_session("/cancelled", Vec::new(), None));
        assert!(poll_once(request).await.is_pending());
    }

    let result = connection.create_session("/second", Vec::new(), None).await;

    let Ok(second_session) = result else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    loop {
        let Ok(peer_session) = peer_connection.incoming_session().await else {
            assert_eq!("ok", "err");
            unreachable!()
        };
        if peer_session.path() == "/second" {
            let Ok(()) = peer_session.accept(Vec::new(), None).await else {
                assert_eq!("ok", "err");
                unreachable!()
            };
            break;
        }
    }
    assert!(matches!(second_session.ready().await, Ok(response) if response.status_code == 200));
}

#[tokio_test]
async fn test_create_session_keeps_given_user_agent() {
    let (_server, _client, session, peer_connection) = create_connections().await;
    let headers = vec![(
        Bytes::from_static(b"user-agent"),
        Bytes::from_static(b"custom"),
    )];
    let Ok(_first_peer_session) = peer_connection.incoming_session().await else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    let result = session
        .connection()
        .create_session("/second", headers, Some(vec!["protocol".to_owned()]))
        .await;

    let Ok(second_session) = result else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(peer_session) = peer_connection.incoming_session().await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let user_agents: Vec<&Bytes> = peer_session
        .headers()
        .iter()
        .filter(|(key, _)| key.as_ref() == b"user-agent")
        .map(|(_, value)| value)
        .collect();
    assert!(matches!(user_agents.as_slice(), [value] if value.as_ref() == b"custom"));
    assert_eq!(peer_session.path(), "/second");
    assert_eq!(second_session.path(), "/second");
    assert!(matches!(
        peer_session.wt_available_protocols(),
        Some([protocol]) if protocol == "protocol"
    ));
}

#[tokio_test]
async fn test_create_session_on_terminated_connection_reports_termination() {
    let (_server, _client, session, _peer_connection) = create_connections().await;
    let connection = session.connection();
    let Ok(()) = connection.close(ERR_H3_NO_ERROR, None).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    connection.closed().await;

    let result = connection.create_session("/", Vec::new(), None).await;

    assert!(matches!(
        result,
        Err(Error::Command {
            error: CommandError::ConnectionTerminated { .. },
            reason,
        }) if reason == "wt_connection validate failed"
    ));
}

#[tokio_test]
async fn test_diagnostics_returns_connection_state() {
    let (_server, _client, session, peer_connection) = create_connections().await;

    let result = session.connection().diagnostics().await;
    let peer_result = peer_connection.diagnostics().await;

    assert!(matches!(
        result,
        Ok(diagnostics) if diagnostics.is_client && diagnostics.state == ConnectionState::Connected
    ));
    assert!(matches!(
        peer_result,
        Ok(diagnostics) if !diagnostics.is_client
            && diagnostics.state == ConnectionState::Connected
    ));
}

#[tokio_test]
async fn test_drain_notifies_peer() {
    let (_server, _client, session, peer_connection) = create_connections().await;
    let Ok(peer_session) = peer_connection.incoming_session().await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(()) = peer_session.accept(Vec::new(), None).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let mut events = session.events();

    let result = peer_connection.drain().await;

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
        session.connection().diagnostics().await,
        Ok(diagnostics) if diagnostics.peer_goaway_received
    ));
    assert!(matches!(
        peer_connection.diagnostics().await,
        Ok(diagnostics) if diagnostics.local_goaway_sent
    ));
}

#[tokio_test]
async fn test_drop_last_handle_closes_connection() {
    let (_server, _client, session, peer_connection) = create_connections().await;

    drop(session);

    assert!(matches!(
        peer_connection.closed().await,
        Error::Command {
            error: CommandError::ConnectionTerminated { error: Some(error) },
            ..
        } if error.termination == ConnectionTermination::PeerClose
            && matches!(error.h3_error_code, Some(ERR_H3_GREASE | ERR_H3_NO_ERROR))
    ));
}

#[tokio_test]
async fn test_events_on_terminated_connection_closes_subscription() {
    let (_server, _client, session, _peer_connection) = create_connections().await;
    let connection = session.connection();
    let Ok(()) = connection.close(ERR_H3_NO_ERROR, None).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    connection.closed().await;

    let mut events = connection.events();

    assert!(events.recv().await.is_none());
}

#[tokio_test]
async fn test_events_relays_connection_events() {
    let (_server, _client, session, _peer_connection) = create_connections().await;
    let connection = session.connection();
    let mut events = connection.events();
    let Ok(_diagnostics) = connection.diagnostics().await else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    let result = connection.close(ERR_H3_NO_ERROR, None).await;

    assert!(matches!(result, Ok(())));
    loop {
        let Some(event) = events.recv().await else {
            assert_eq!("some", "none");
            unreachable!()
        };
        if matches!(event, ConnectionEvent::Closed { .. }) {
            break;
        }
    }
    assert!(events.recv().await.is_none());
}

#[tokio_test]
async fn test_handle_returns_connection_handle() {
    let (_server, _client, session, _peer_connection) = create_connections().await;
    let connection = session.connection();

    let handle = connection.handle();

    assert_eq!(handle, connection.clone().handle());
    assert_eq!(handle, connection.inner.handle);
}

#[tokio_test]
async fn test_incoming_session_on_terminated_connection_reports_termination() {
    let (_server, _client, session, peer_connection) = create_connections().await;
    let Ok(_peer_session) = peer_connection.incoming_session().await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(()) = session.connection().close(ERR_H3_NO_ERROR, None).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    let result = peer_connection.incoming_session().await;

    assert!(matches!(
        result,
        Err(Error::Command {
            error: CommandError::ConnectionTerminated { error: Some(error) },
            reason,
        }) if error.termination == ConnectionTermination::PeerClose
            && reason == "wt_connection validate failed"
    ));
}

#[tokio_test]
async fn test_incoming_session_returns_requested_session() {
    let (_server, _client, session, peer_connection) = create_connections().await;

    let result = peer_connection.incoming_session().await;

    assert!(matches!(
        result,
        Ok(peer_session) if peer_session.path() == "/"
            && peer_session.session_id() == session.session_id()
            && peer_session.connection().handle() == peer_connection.handle()
            && peer_session.wt_available_protocols().is_none()
    ));
}

#[tokio_test]
async fn test_peer_certificates_returns_server_certificate() {
    let (_server, _client, session, peer_connection) = create_connections().await;

    let result = session.connection().peer_certificates().await;
    let peer_result = peer_connection.peer_certificates().await;

    assert!(matches!(
        result,
        Ok(certificates) if matches!(
            certificates.as_slice(),
            [certificate] if certificate.as_ref() == CERTIFICATES.0.as_slice()
        )
    ));
    assert!(matches!(peer_result, Ok(certificates) if certificates.is_empty()));
}

#[tokio_test]
async fn test_remote_address_returns_peer_address() {
    let (server, _client, session, _peer_connection) = create_connections().await;

    let result = session.connection().remote_address().await;

    assert!(matches!(
        result,
        Ok(remote_address) if server.local_addresses().first() == Some(&remote_address)
    ));
}
