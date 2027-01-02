//! Unit tests for the `crate::server` module.

use std::io::ErrorKind;
use std::net::UdpSocket;
use std::sync::LazyLock;

use tokio::test as tokio_test;
use webtransport_protocol::{
    CommandError, Configuration as ProtocolConfiguration, ConnectionTermination,
    EarlyEventConfiguration,
};
use webtransport_transport::{
    ClientCertificateVerification, ClientConfiguration, Configuration as TransportConfiguration,
    ServerCertificateVerification, ServerConfiguration,
};

use super::*;
use crate::client::Client;
use crate::error::Error;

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

async fn create_server() -> (Server, String) {
    let Ok(server) = Server::bind(
        &ProtocolConfiguration::default(),
        &EarlyEventConfiguration::default(),
        &TransportConfiguration::default(),
        &mock_server_configuration(),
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

fn mock_server_configuration() -> ServerConfiguration {
    let (certificate, private_key) = CERTIFICATES.clone();
    let Ok(configuration) = ServerConfiguration::new(vec![certificate], private_key) else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    configuration
}

#[tokio_test]
async fn test_bind_binds_given_address() {
    let (server, _url) = create_server().await;

    let local_addresses = server.local_addresses();

    assert!(matches!(
        local_addresses,
        [address] if address.ip().is_loopback() && address.port() != 0
    ));
}

#[tokio_test]
async fn test_bind_with_invalid_configuration_returns_error() {
    let mut server_configuration = mock_server_configuration();
    server_configuration.set_client_certificate_verification(
        ClientCertificateVerification::Required(vec![vec![0; 3]]),
    );

    let result = Server::bind(
        &ProtocolConfiguration::default(),
        &EarlyEventConfiguration::default(),
        &TransportConfiguration::default(),
        &server_configuration,
        "127.0.0.1:0",
    )
    .await;

    assert!(matches!(result, Err(Error::Io(e)) if e.kind() == ErrorKind::InvalidData));
}

#[tokio_test]
async fn test_bind_with_occupied_address_returns_error() {
    let Ok(occupied_socket) = UdpSocket::bind("127.0.0.1:0") else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(occupied_address) = occupied_socket.local_addr() else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    let result = Server::bind(
        &ProtocolConfiguration::default(),
        &EarlyEventConfiguration::default(),
        &TransportConfiguration::default(),
        &mock_server_configuration(),
        occupied_address,
    )
    .await;

    assert!(matches!(result, Err(Error::Io(e)) if e.kind() == ErrorKind::AddrInUse));
}

#[tokio_test]
async fn test_bind_with_unparsable_address_returns_error() {
    let result = Server::bind(
        &ProtocolConfiguration::default(),
        &EarlyEventConfiguration::default(),
        &TransportConfiguration::default(),
        &mock_server_configuration(),
        "127.0.0.1",
    )
    .await;

    assert!(matches!(result, Err(Error::Io(e)) if e.kind() == ErrorKind::InvalidInput));
}

#[tokio_test]
async fn test_close_terminates_connections() {
    let (server, url) = create_server().await;
    let client = create_client();
    let Ok(session) = client.connect(&url, Vec::new(), None).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(connection) = server.incoming_connection().await else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    server.close().await;

    assert!(matches!(
        connection.closed().await,
        Error::Command {
            error: CommandError::ConnectionTerminated { error: Some(error) },
            ..
        } if error.termination == ConnectionTermination::LocalClose
    ));
    assert!(matches!(
        session.connection().closed().await,
        Error::Command {
            error: CommandError::ConnectionTerminated { error: Some(error) },
            ..
        } if error.termination == ConnectionTermination::PeerClose
    ));
    assert!(*server.closed.borrow());
}

#[tokio_test]
async fn test_close_twice_returns() {
    let (server, _url) = create_server().await;
    server.close().await;

    server.close().await;

    assert!(*server.closed.borrow());
}

#[tokio_test]
async fn test_drop_terminates_connections() {
    let (server, url) = create_server().await;
    let client = create_client();
    let Ok(session) = client.connect(&url, Vec::new(), None).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(connection) = server.incoming_connection().await else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    drop(server);

    assert!(matches!(
        connection.closed().await,
        Error::Command {
            error: CommandError::ConnectionTerminated { error: Some(error) },
            ..
        } if error.termination == ConnectionTermination::LocalClose
    ));
    assert!(matches!(
        session.connection().closed().await,
        Error::Command {
            error: CommandError::ConnectionTerminated { error: Some(error) },
            ..
        } if error.termination == ConnectionTermination::PeerClose
    ));
}

#[tokio_test]
async fn test_incoming_connection_after_close_reports_command_failed() {
    let (server, _url) = create_server().await;
    server.close().await;

    let result = server.incoming_connection().await;

    assert!(matches!(
        result,
        Err(Error::Command {
            error: CommandError::Invalid,
            reason,
        }) if reason == "wt_server validate failed"
    ));
}

#[tokio_test]
async fn test_incoming_connection_interrupted_by_close_reports_command_failed() {
    let (server, _url) = create_server().await;

    let (result, ()) = tokio::join!(server.incoming_connection(), server.close());

    assert!(matches!(
        result,
        Err(Error::Command {
            error: CommandError::Invalid,
            reason,
        }) if reason == "wt_server validate failed"
    ));
}

#[tokio_test]
async fn test_incoming_connection_returns_established_connections() {
    let (server, url) = create_server().await;
    let client = create_client();
    let Ok(first_session) = client.connect(&url, Vec::new(), None).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(second_session) = client.connect(&url, Vec::new(), None).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    let first_result = server.incoming_connection().await;
    let second_result = server.incoming_connection().await;

    let (Ok(first_connection), Ok(second_connection)) = (first_result, second_result) else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    assert_ne!(first_connection.handle(), second_connection.handle());
    assert_ne!(
        first_session.connection().handle(),
        second_session.connection().handle()
    );
    assert!(matches!(
        first_connection.remote_address().await,
        Ok(address) if address.ip().is_loopback()
    ));
}
