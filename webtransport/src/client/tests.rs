//! Unit tests for the `crate::client` module.

use std::future::{self, Future};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::pin::{Pin, pin};
use std::sync::LazyLock;
use std::task::Poll;
use std::time::Duration;

use rstest::rstest;
use tokio::test as tokio_test;
use webtransport_protocol::{
    CommandError, Configuration as ProtocolConfiguration, ConnectionTermination,
    EarlyEventConfiguration,
};
use webtransport_transport::{
    ClientConfiguration, Configuration as TransportConfiguration, ServerCertificateVerification,
    ServerConfiguration,
};

use super::*;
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

async fn create_server() -> (Server, String) {
    let (certificate, private_key) = CERTIFICATES.clone();
    let Ok(server_configuration) = ServerConfiguration::new(vec![certificate], private_key) else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(server) = Server::bind(
        &ProtocolConfiguration::default(),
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
async fn test_close_terminates_connections() {
    let (server, url) = create_server().await;
    let client = create_client();
    let Ok(session) = client.connect(&url, Vec::new(), None).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(peer_connection) = server.incoming_connection().await else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    client.close().await;
    client.close().await;

    assert!(matches!(
        session.connection().closed().await,
        Error::Command {
            error: CommandError::ConnectionTerminated { error: Some(error) },
            ..
        } if error.termination == ConnectionTermination::LocalClose
    ));
    assert!(matches!(
        peer_connection.closed().await,
        Error::Command {
            error: CommandError::ConnectionTerminated { error: Some(error) },
            ..
        } if error.termination == ConnectionTermination::PeerClose
    ));
    assert!(*client.closed.borrow());
}

#[tokio_test]
async fn test_connect_after_cancelled_connect_succeeds() {
    let (_server, url) = create_server().await;
    let Ok(silent_socket) = UdpSocket::bind("127.0.0.1:0") else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(silent_address) = silent_socket.local_addr() else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let client = create_client();
    {
        let silent_url = format!("https://{silent_address}");
        let cancelled_connect = pin!(client.connect(&silent_url, Vec::new(), None));
        assert!(poll_once(cancelled_connect).await.is_pending());
    }

    let result = client.connect(&url, Vec::new(), None).await;

    assert!(matches!(result, Ok(session) if session.path() == "/"));
}

#[tokio_test]
async fn test_connect_after_close_reports_command_failed() {
    let (_server, url) = create_server().await;
    let client = create_client();
    client.close().await;

    let result = client.connect(&url, Vec::new(), None).await;

    assert!(matches!(
        result,
        Err(Error::Command {
            error: CommandError::Invalid,
            reason,
        }) if reason == "wt_client validate failed"
    ));
}

#[tokio_test]
async fn test_connect_creates_session_on_new_connection() {
    let (server, url) = create_server().await;
    let client = create_client();

    let result = client
        .connect(
            &format!("{url}/a/./b/../c?query"),
            Vec::new(),
            Some(vec!["protocol".to_owned()]),
        )
        .await;

    let Ok(session) = result else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(peer_connection) = server.incoming_connection().await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(peer_session) = peer_connection.incoming_session().await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Some(address) = server.local_addresses().first() else {
        assert_eq!("some", "none");
        unreachable!()
    };
    assert_eq!(session.path(), "/a/c?query");
    assert_eq!(peer_session.path(), "/a/c?query");
    assert!(matches!(
        peer_session.wt_available_protocols(),
        Some([protocol]) if protocol == "protocol"
    ));
    assert!(
        peer_session
            .headers()
            .iter()
            .any(|(key, value)| key == ":authority" && *value == address.to_string())
    );
}

#[tokio_test]
async fn test_connect_interrupted_by_close_reports_connection_terminated() {
    let Ok(silent_socket) = UdpSocket::bind("127.0.0.1:0") else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(silent_address) = silent_socket.local_addr() else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let mut transport_configuration = TransportConfiguration::default();
    let Ok(()) = transport_configuration.set_initial_rtt(Duration::from_millis(1)) else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let mut client_configuration = ClientConfiguration::default();
    let Ok(()) = client_configuration
        .set_server_certificate_verification(ServerCertificateVerification::Disabled)
    else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(client) = Client::new(
        &ProtocolConfiguration::default(),
        &transport_configuration,
        &client_configuration,
    ) else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let silent_url = format!("https://{silent_address}");

    let (result, ()) = tokio::join!(
        client.connect(&silent_url, Vec::new(), None),
        client.close()
    );

    assert!(matches!(
        result,
        Err(Error::Command {
            error: CommandError::ConnectionTerminated { .. },
            reason,
        }) if reason == "wt_connection establish failed"
    ));
}

#[rstest]
#[case::host("https://0.0.0.0", "http_host validate invalid")]
#[case::port("https://localhost:0", "http_port validate invalid")]
#[case::scheme("http://localhost", "http_scheme validate invalid")]
#[case::uri("localhost", "http_uri validate invalid")]
#[tokio::test]
async fn test_connect_with_invalid_url_reports_command_failed(
    #[case] url: &str,
    #[case] expected_reason: &str,
) {
    let client = create_client();

    let result = client.connect(url, Vec::new(), None).await;

    assert!(matches!(
        result,
        Err(Error::Command {
            error: CommandError::Invalid,
            reason,
        }) if reason == expected_reason
    ));
}

#[tokio_test]
async fn test_connect_with_untrusted_certificate_reports_connection_terminated() {
    let (_server, url) = create_server().await;
    let Ok((other_ca_certificate, _, _)) =
        webtransport_transport::generate_certificate("localhost", false, 1)
    else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let mut client_configuration = ClientConfiguration::default();
    let Ok(()) = client_configuration.set_server_certificate_verification(
        ServerCertificateVerification::Roots(vec![other_ca_certificate]),
    ) else {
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

    let result = client.connect(&url, Vec::new(), None).await;

    assert!(matches!(
        result,
        Err(Error::Command {
            error: CommandError::ConnectionTerminated { .. },
            ..
        })
    ));
}

#[tokio_test]
async fn test_drop_terminates_connections() {
    let (server, url) = create_server().await;
    let client = create_client();
    let Ok(session) = client.connect(&url, Vec::new(), None).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(peer_connection) = server.incoming_connection().await else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    drop(client);

    assert!(matches!(
        session.connection().closed().await,
        Error::Command {
            error: CommandError::ConnectionTerminated { error: Some(error) },
            ..
        } if error.termination == ConnectionTermination::LocalClose
    ));
    assert!(matches!(
        peer_connection.closed().await,
        Error::Command {
            error: CommandError::ConnectionTerminated { error: Some(error) },
            ..
        } if error.termination == ConnectionTermination::PeerClose
    ));
}

#[rstest]
#[case::length_32("2001:db8:c000:aa::", Some(("2001:db8::", 4)))]
#[case::length_40("2001:db8:1c0:0:aa::", Some(("2001:db8:100::", 5)))]
#[case::length_48("2001:db8:122:c000:0:aa00::", Some(("2001:db8:122::", 6)))]
#[case::length_56("2001:db8:122:3c0:0:aa::", Some(("2001:db8:122:300::", 7)))]
#[case::length_64("2001:db8:122:344:c0:0:aa00:0", Some(("2001:db8:122:344::", 8)))]
#[case::length_96("64:ff9b::c000:ab", Some(("64:ff9b::", 12)))]
#[case::ambiguous("2001:db8:c000:aa:c0:0:aa00:0", None)]
#[case::reserved_octet("2001:db8:122:3c0:ff00:aa::", None)]
#[case::without_address("2001:db8::1", None)]
fn test_extract_nat64_prefix(#[case] address: &str, #[case] expected: Option<(&str, usize)>) {
    let Ok(address) = address.parse::<Ipv6Addr>() else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let expected = expected.and_then(|(prefix, length)| {
        prefix
            .parse::<Ipv6Addr>()
            .ok()
            .map(|prefix| (prefix, length))
    });

    let prefix = extract_nat64_prefix(address);

    assert_eq!(prefix, expected);
}

#[test]
fn test_has_source_address_with_loopback_address_returns_true() {
    let address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443);

    let has_source_address = has_source_address(address);

    assert!(has_source_address);
}

#[tokio_test]
async fn test_new_binds_wildcard_addresses() {
    let client = create_client();

    let local_addresses = client.local_addresses();

    assert!(!local_addresses.is_empty());
    assert!(
        local_addresses
            .iter()
            .all(|address| address.ip().is_unspecified() && address.port() != 0)
    );
}

#[tokio_test]
async fn test_new_with_invalid_configuration_returns_error() {
    let mut client_configuration = ClientConfiguration::default();
    let Ok(()) = client_configuration.set_server_certificate_verification(
        ServerCertificateVerification::Roots(vec![vec![0; 3]]),
    ) else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    let result = Client::new(
        &ProtocolConfiguration::default(),
        &TransportConfiguration::default(),
        &client_configuration,
    );

    assert!(matches!(result, Err(Error::Io(e)) if e.kind() == ErrorKind::InvalidData));
}

#[rstest]
#[case::default_port("https://a.test", "a.test", "a.test", "/", 443)]
#[case::dot_segments("https://a.test/a/./b/../c", "a.test", "a.test", "/a/c", 443)]
#[case::empty_port("https://a.test:/path", "a.test", "a.test", "/path", 443)]
#[case::explicit_default_port("https://a.test:443", "a.test", "a.test", "/", 443)]
#[case::fragment("https://a.test/path#fragment", "a.test", "a.test", "/path", 443)]
#[case::ipv4_literal("https://127.0.0.1:4433", "127.0.0.1:4433", "127.0.0.1", "/", 4433)]
#[case::ipv6_literal("https://[2001:DB8::1]", "[2001:db8::1]", "2001:db8::1", "/", 443)]
#[case::ipv6_literal_port("https://[::1]:4433/", "[::1]:4433", "::1", "/", 4433)]
#[case::percent_encoded_host("https://%41.test", "a.test", "a.test", "/", 443)]
#[case::port("https://a.test:4433", "a.test:4433", "a.test", "/", 4433)]
#[case::query("https://a.test?key=value", "a.test", "a.test", "/?key=value", 443)]
#[case::query_and_path("https://a.test/p%20q?a/b?c", "a.test", "a.test", "/p%20q?a/b?c", 443)]
#[case::uppercase("HTTPS://A.TEST/Path", "a.test", "a.test", "/Path", 443)]
#[case::user_information("https://user:password@a.test", "a.test", "a.test", "/", 443)]
fn test_parse_url_returns_connection_target(
    #[case] url: &str,
    #[case] authority: &str,
    #[case] host: &str,
    #[case] path: &str,
    #[case] port: u16,
) {
    let result = parse_url(url);

    assert!(matches!(
        result,
        Ok(target) if target.authority == authority
            && target.host == host
            && target.path == path
            && target.port == port
    ));
}

#[rstest]
#[case::host_ipv6_literal("https://[1::2::3]", "http_host validate invalid")]
#[case::host_percent_encoded_delimiter("https://ex%2Fample.com", "http_host validate invalid")]
#[case::host_percent_encoded_octet("https://ex%FFample.com", "http_host validate invalid")]
#[case::port_above_maximum("https://a.test:65536", "http_port validate invalid")]
#[case::port_zero("https://a.test:0", "http_port validate invalid")]
#[case::scheme_http("http://a.test", "http_scheme validate invalid")]
#[case::scheme_wss("wss://a.test", "http_scheme validate invalid")]
#[case::uri_empty("", "http_uri validate invalid")]
#[case::uri_empty_host("https:///path", "http_uri validate invalid")]
#[case::uri_empty_ipv6_literal("https://[]", "http_uri validate invalid")]
#[case::uri_empty_scheme("://a.test", "http_uri validate invalid")]
#[case::uri_fragment("https://a.test/#frag ment", "http_uri validate invalid")]
#[case::uri_ipv6_literal_character("https://[::g]", "http_uri validate invalid")]
#[case::uri_ipv6_literal_suffix("https://[::1]suffix", "http_uri validate invalid")]
#[case::uri_path("https://a.test/pa th", "http_uri validate invalid")]
#[case::uri_percent_encoding("https://a.test/%zz", "http_uri validate invalid")]
#[case::uri_port("https://a.test:12a", "http_uri validate invalid")]
#[case::uri_query("https://a.test/?que ry", "http_uri validate invalid")]
#[case::uri_registered_name("https://exa mple.com", "http_uri validate invalid")]
#[case::uri_truncated_percent_encoding("https://a.test/%4", "http_uri validate invalid")]
#[case::uri_unclosed_ipv6_literal("https://[::1", "http_uri validate invalid")]
#[case::uri_user_information("https://us er@a.test", "http_uri validate invalid")]
#[case::uri_without_scheme("a.test", "http_uri validate invalid")]
fn test_parse_url_with_invalid_url_returns_error(#[case] url: &str, #[case] expected: &str) {
    let result = parse_url(url);

    assert!(matches!(
        result,
        Err(Error::Command {
            error: CommandError::Invalid,
            reason,
        }) if reason == expected
    ));
}

#[rstest]
#[case::double_dot("/a/b/../c", "/a/c")]
#[case::double_dot_above_root("/../../a", "/a")]
#[case::plain("/a/b", "/a/b")]
#[case::root("/", "/")]
#[case::single_dot("/a/./b", "/a/b")]
#[case::trailing_double_dot("/a/b/..", "/a/")]
#[case::trailing_single_dot("/a/.", "/a/")]
#[case::trailing_slash("/a/b/", "/a/b/")]
fn test_remove_dot_segments(#[case] path: &str, #[case] expected: &str) {
    let normalized_path = remove_dot_segments(path);

    assert_eq!(normalized_path, expected);
}

#[tokio_test]
async fn test_resolve_host_with_ip_literal_returns_address() {
    let ipv4_result = resolve_host("127.0.0.1", 4433).await;
    let ipv6_result = resolve_host("::1", 4433).await;

    assert!(matches!(
        ipv4_result,
        Ok(addresses) if addresses == [SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 4433)]
    ));
    assert!(matches!(
        ipv6_result,
        Ok(addresses) if addresses == [SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 4433)]
    ));
}

#[tokio_test]
async fn test_resolve_host_with_name_returns_resolved_addresses() {
    let result = resolve_host("localhost", 4433).await;

    assert!(matches!(
        result,
        Ok(addresses) if !addresses.is_empty()
            && addresses
                .iter()
                .all(|address| address.ip().is_loopback() && address.port() == 4433)
    ));
}

#[rstest]
#[case::ipv4(IpAddr::V4(Ipv4Addr::UNSPECIFIED))]
#[case::ipv6(IpAddr::V6(Ipv6Addr::UNSPECIFIED))]
#[tokio::test]
async fn test_resolve_host_with_unspecified_address_returns_error(#[case] ip_address: IpAddr) {
    let result = resolve_host(&ip_address.to_string(), 443).await;

    assert!(matches!(
        result,
        Err(Error::Command {
            error: CommandError::Invalid,
            reason,
        }) if reason == "http_host validate invalid"
    ));
}

#[rstest]
#[case::length_32("2001:db8::", 4, "2001:db8:c000:221::")]
#[case::length_40("2001:db8:100::", 5, "2001:db8:1c0:2:21::")]
#[case::length_48("2001:db8:122::", 6, "2001:db8:122:c000:2:2100::")]
#[case::length_56("2001:db8:122:300::", 7, "2001:db8:122:3c0:0:221::")]
#[case::length_64("2001:db8:122:344::", 8, "2001:db8:122:344:c0:2:2100:0")]
#[case::length_96("2001:db8:122:344::", 12, "2001:db8:122:344::c000:221")]
fn test_synthesize_nat64_address(
    #[case] prefix: &str,
    #[case] prefix_length: usize,
    #[case] expected: &str,
) {
    let (Ok(prefix), Ok(expected)) = (prefix.parse::<Ipv6Addr>(), expected.parse::<Ipv6Addr>())
    else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    let address = synthesize_nat64_address((prefix, prefix_length), Ipv4Addr::new(192, 0, 2, 33));

    assert_eq!(address, expected);
}
