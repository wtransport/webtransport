//! Unit tests for the `crate::endpoint` module.

use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use quinn_proto::crypto::rustls::QuicClientConfig as QuicCryptoClientConfig;
use quinn_proto::{
    ClientConfig as QuicClientConfig, EcnCodepoint as QuicEcnCodepoint, Endpoint as QuicEndpoint,
    EndpointConfig as QuicEndpointConfig, TokenMemoryCache as QuicTokenMemoryCache,
    TokenStore as QuicTokenStore, Transmit as QuicTransmit,
};
use rstest::rstest;
use rustls::crypto::aws_lc_rs;
use rustls::crypto::aws_lc_rs::kx_group::X25519;
use rustls::version::TLS13;
use rustls::{ClientConfig, RootCertStore};
use webtransport_protocol::constants::{ERR_H3_GREASE, ERR_H3_NO_ERROR, H3_ALPN_PROTOCOL_ID};
use webtransport_protocol::{
    CommandError, CommandId, Configuration as ProtocolConfiguration, ConnectionEvent,
    ConnectionTermination, EarlyEventConfiguration, H3ErrorCode, SessionEvent, UserEffect,
    UserEvent,
};

use super::*;
use crate::certificate;
use crate::configuration::{
    ClientCertificateVerification, ClientConfiguration, Configuration, CongestionControlAlgorithm,
    ServerCertificateVerification, ServerConfiguration,
};
use crate::constants::SHA256_DIGEST_SIZE;

static CERTIFICATES: LazyLock<(Vec<u8>, Vec<u8>, Vec<u8>)> = LazyLock::new(|| {
    let Ok(certificates) = certificate::generate_certificate("localhost", false, 1) else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    certificates
});

fn create_complete_client_hello_datagram() -> BytesMut {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![X25519];
    let Ok(builder) =
        ClientConfig::builder_with_provider(Arc::new(provider)).with_protocol_versions(&[&TLS13])
    else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let mut crypto = builder
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    crypto.alpn_protocols = vec![H3_ALPN_PROTOCOL_ID.to_vec()];
    let Ok(crypto) = QuicCryptoClientConfig::try_from(crypto) else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let mut endpoint =
        QuicEndpoint::new(Arc::new(QuicEndpointConfig::default()), None, false, None);
    let now = Instant::now();
    let Ok((_, mut connection)) = endpoint.connect(
        now,
        QuicClientConfig::new(Arc::new(crypto)),
        SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443),
        "localhost",
    ) else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let mut data = Vec::new();
    let Some(transmit) = connection.poll_transmit(now, 1, &mut data) else {
        assert_eq!("some", "none");
        unreachable!()
    };
    assert!(connection.poll_transmit(now, 1, &mut Vec::new()).is_none());

    BytesMut::from(data.get(..transmit.size).unwrap_or_default())
}

fn create_test_client_endpoint() -> Endpoint {
    let Ok(endpoint) = Endpoint::client(
        &mock_protocol_configuration(),
        &Configuration::default(),
        &mock_client_configuration(),
        mock_local_addresses(),
        false,
    ) else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    endpoint
}

fn create_test_server_endpoint() -> Endpoint {
    let Ok(endpoint) = Endpoint::server(
        &mock_protocol_configuration(),
        &EarlyEventConfiguration::default(),
        &Configuration::default(),
        &mock_server_configuration(),
        mock_local_addresses(),
        false,
    ) else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    endpoint
}

fn create_unsupported_version_datagram() -> BytesMut {
    let mut data = BytesMut::new();
    data.extend_from_slice(&[0xC0, 0x1A, 0x2A, 0x3A, 0x4A, 0x08]);
    data.extend_from_slice(&[0x01; 8]);
    data.extend_from_slice(&[0x08]);
    data.extend_from_slice(&[0x02; 8]);
    data.resize(1200, 0);

    data
}

fn deliver_transmits(
    source: &mut Endpoint,
    destination: &mut Endpoint,
    source_address: SocketAddr,
    now: Instant,
) -> Vec<Option<Transmit>> {
    let mut responses = Vec::new();

    while let Some(transmit) = source.poll_transmit(usize::MAX, now) {
        let payload = source
            .transmit_workspace()
            .get(..transmit.size)
            .unwrap_or_default();
        let segment_size = transmit.segment_size.unwrap_or(transmit.size);

        for datagram in payload.chunks(segment_size) {
            responses.push(destination.handle_datagram(
                source_address,
                None,
                None,
                BytesMut::from(datagram),
                now,
            ));
        }
    }

    responses
}

fn drain_effects(endpoint: &mut Endpoint) -> Vec<Effect> {
    let mut effects = Vec::new();

    while let Some(effect) = endpoint.poll_effect() {
        effects.push(effect);
    }

    effects
}

fn mock_client_configuration() -> ClientConfiguration {
    ClientConfiguration {
        server_certificate_verification: ServerCertificateVerification::Disabled,
        ..ClientConfiguration::default()
    }
}

fn mock_local_addresses() -> Vec<SocketAddr> {
    vec![
        SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0),
        SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0),
    ]
}

fn mock_protocol_configuration() -> ProtocolConfiguration {
    let mut configuration = ProtocolConfiguration::default();
    let Ok(()) = configuration.set_pending_datagram_ttl(Some(Duration::from_secs(30))) else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    configuration
}

fn mock_server_configuration() -> ServerConfiguration {
    let (_, certificate, private_key) = CERTIFICATES.clone();
    let Ok(configuration) = ServerConfiguration::new(vec![certificate], private_key) else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    configuration
}

#[test]
fn test_build_client_configuration_fails_with_invalid_ca_certificate() {
    let mut client_configuration = mock_client_configuration();
    client_configuration.server_certificate_verification =
        ServerCertificateVerification::Roots(vec![vec![0; 3]]);

    let result = build_client_configuration(&Configuration::default(), &client_configuration);

    let Err(e) = result else {
        assert_eq!("err", "ok");
        unreachable!()
    };
    assert_eq!(e.kind(), ErrorKind::InvalidData);
}

#[test]
fn test_build_client_configuration_fails_with_mismatched_client_auth_key() {
    let (ca_certificate, _, private_key) = CERTIFICATES.clone();
    let mut client_configuration = mock_client_configuration();
    let Ok(()) = client_configuration.set_client_certificate(vec![ca_certificate], private_key)
    else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    let result = build_client_configuration(&Configuration::default(), &client_configuration);

    let Err(e) = result else {
        assert_eq!("err", "ok");
        unreachable!()
    };
    assert_eq!(e.kind(), ErrorKind::InvalidData);
}

#[test]
fn test_build_client_configuration_with_client_auth_certificate_succeeds() {
    let (_, certificate, private_key) = CERTIFICATES.clone();
    let mut client_configuration = mock_client_configuration();
    let Ok(()) = client_configuration.set_client_certificate(vec![certificate], private_key) else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    let result = build_client_configuration(&Configuration::default(), &client_configuration);

    let Ok(_) = result else {
        assert_eq!("ok", "err");
        unreachable!()
    };
}

#[rstest]
#[case::disabled(ServerCertificateVerification::Disabled)]
#[case::hashes(ServerCertificateVerification::Hashes(vec![[0; SHA256_DIGEST_SIZE]]))]
#[case::native_roots(ServerCertificateVerification::NativeRoots)]
#[case::roots(ServerCertificateVerification::Roots(vec![CERTIFICATES.0.clone()]))]
fn test_build_client_configuration_with_server_certificate_verification_succeeds(
    #[case] server_certificate_verification: ServerCertificateVerification,
) {
    let mut client_configuration = mock_client_configuration();
    client_configuration.server_certificate_verification = server_certificate_verification;

    let result = build_client_configuration(&Configuration::default(), &client_configuration);

    let Ok(_) = result else {
        assert_eq!("ok", "err");
        unreachable!()
    };
}

#[test]
fn test_build_endpoint_configuration_fails_with_oversized_max_udp_payload_size() {
    let configuration = Configuration {
        max_udp_payload_size: u64::from(u16::MAX) + 1,
        ..Configuration::default()
    };

    let result = build_endpoint_configuration(&configuration);

    let Err(e) = result else {
        assert_eq!("err", "ok");
        unreachable!()
    };
    assert_eq!(e.kind(), ErrorKind::InvalidInput);
}

#[test]
fn test_build_endpoint_configuration_fails_with_undersized_max_udp_payload_size() {
    let configuration = Configuration {
        max_udp_payload_size: 100,
        ..Configuration::default()
    };

    let result = build_endpoint_configuration(&configuration);

    let Err(e) = result else {
        assert_eq!("err", "ok");
        unreachable!()
    };
    assert_eq!(e.kind(), ErrorKind::InvalidInput);
}

#[test]
fn test_build_endpoint_configuration_with_default_succeeds() {
    let configuration = Configuration::default();

    let result = build_endpoint_configuration(&configuration);

    let Ok(_) = result else {
        assert_eq!("ok", "err");
        unreachable!()
    };
}

#[rstest]
#[case::optional(ClientCertificateVerification::Optional(vec![vec![0; 3]]))]
#[case::required(ClientCertificateVerification::Required(vec![vec![0; 3]]))]
fn test_build_server_configuration_fails_with_invalid_ca_certificate(
    #[case] client_certificate_verification: ClientCertificateVerification,
) {
    let mut server_configuration = mock_server_configuration();
    server_configuration.client_certificate_verification = client_certificate_verification;

    let result = build_server_configuration(&Configuration::default(), &server_configuration);

    let Err(e) = result else {
        assert_eq!("err", "ok");
        unreachable!()
    };
    assert_eq!(e.kind(), ErrorKind::InvalidData);
}

#[rstest]
#[case::disabled(ClientCertificateVerification::Disabled)]
#[case::required(ClientCertificateVerification::Required(vec![CERTIFICATES.0.clone()]))]
fn test_build_server_configuration_fails_with_mismatched_key(
    #[case] client_certificate_verification: ClientCertificateVerification,
) {
    let (ca_certificate, _, private_key) = CERTIFICATES.clone();
    let Ok(mut server_configuration) = ServerConfiguration::new(vec![ca_certificate], private_key)
    else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    server_configuration.client_certificate_verification = client_certificate_verification;

    let result = build_server_configuration(&Configuration::default(), &server_configuration);

    let Err(e) = result else {
        assert_eq!("err", "ok");
        unreachable!()
    };
    assert_eq!(e.kind(), ErrorKind::InvalidData);
}

#[rstest]
#[case::optional(ClientCertificateVerification::Optional(vec![CERTIFICATES.0.clone()]))]
#[case::required(ClientCertificateVerification::Required(vec![CERTIFICATES.0.clone()]))]
fn test_build_server_configuration_with_client_auth_succeeds(
    #[case] client_certificate_verification: ClientCertificateVerification,
) {
    let mut server_configuration = mock_server_configuration();
    server_configuration.client_certificate_verification = client_certificate_verification;

    let result = build_server_configuration(&Configuration::default(), &server_configuration);

    let Ok(_) = result else {
        assert_eq!("ok", "err");
        unreachable!()
    };
}

#[rstest]
#[case::optional(ClientCertificateVerification::Optional(Vec::new()))]
#[case::required(ClientCertificateVerification::Required(Vec::new()))]
fn test_build_server_configuration_with_client_auth_without_ca_fails(
    #[case] client_certificate_verification: ClientCertificateVerification,
) {
    let mut server_configuration = mock_server_configuration();
    server_configuration.client_certificate_verification = client_certificate_verification;

    let result = build_server_configuration(&Configuration::default(), &server_configuration);

    let Err(e) = result else {
        assert_eq!("err", "ok");
        unreachable!()
    };
    assert_eq!(e.kind(), ErrorKind::InvalidData);
}

#[test]
fn test_build_server_configuration_with_valid_certificates_succeeds() {
    let server_configuration = mock_server_configuration();

    let result = build_server_configuration(&Configuration::default(), &server_configuration);

    let Ok(_) = result else {
        assert_eq!("ok", "err");
        unreachable!()
    };
}

#[test]
fn test_build_transport_configuration_fails_with_invalid_bidirectional_streams() {
    let configuration = Configuration {
        max_streams_bidi: u64::MAX,
        ..Configuration::default()
    };

    let result = build_transport_configuration(&configuration);

    let Err(e) = result else {
        assert_eq!("err", "ok");
        unreachable!()
    };
    assert_eq!(e.kind(), ErrorKind::InvalidInput);
}

#[test]
fn test_build_transport_configuration_fails_with_invalid_connection_receive_window() {
    let configuration = Configuration {
        connection_receive_window: u64::MAX,
        ..Configuration::default()
    };

    let result = build_transport_configuration(&configuration);

    let Err(e) = result else {
        assert_eq!("err", "ok");
        unreachable!()
    };
    assert_eq!(e.kind(), ErrorKind::InvalidInput);
}

#[test]
fn test_build_transport_configuration_fails_with_invalid_idle_timeout() {
    let configuration = Configuration {
        max_idle_timeout: Duration::MAX,
        ..Configuration::default()
    };

    let result = build_transport_configuration(&configuration);

    let Err(e) = result else {
        assert_eq!("err", "ok");
        unreachable!()
    };
    assert_eq!(e.kind(), ErrorKind::InvalidInput);
}

#[test]
fn test_build_transport_configuration_fails_with_invalid_stream_receive_window() {
    let configuration = Configuration {
        stream_receive_window: u64::MAX,
        ..Configuration::default()
    };

    let result = build_transport_configuration(&configuration);

    let Err(e) = result else {
        assert_eq!("err", "ok");
        unreachable!()
    };
    assert_eq!(e.kind(), ErrorKind::InvalidInput);
}

#[test]
fn test_build_transport_configuration_fails_with_invalid_unidirectional_streams() {
    let configuration = Configuration {
        max_streams_uni: u64::MAX,
        ..Configuration::default()
    };

    let result = build_transport_configuration(&configuration);

    let Err(e) = result else {
        assert_eq!("err", "ok");
        unreachable!()
    };
    assert_eq!(e.kind(), ErrorKind::InvalidInput);
}

#[test]
fn test_build_transport_configuration_fails_with_oversized_max_send_udp_payload_size() {
    let configuration = Configuration {
        max_send_udp_payload_size: u64::from(u16::MAX) + 1,
        ..Configuration::default()
    };

    let result = build_transport_configuration(&configuration);

    let Err(e) = result else {
        assert_eq!("err", "ok");
        unreachable!()
    };
    assert_eq!(e.kind(), ErrorKind::InvalidInput);
}

#[rstest]
#[case(CongestionControlAlgorithm::Bbr)]
#[case(CongestionControlAlgorithm::Cubic)]
#[case(CongestionControlAlgorithm::Reno)]
fn test_build_transport_configuration_with_congestion_control_algorithm_succeeds(
    #[case] congestion_control_algorithm: CongestionControlAlgorithm,
) {
    let configuration = Configuration {
        congestion_control_algorithm,
        ..Configuration::default()
    };

    let result = build_transport_configuration(&configuration);

    let Ok(_) = result else {
        assert_eq!("ok", "err");
        unreachable!()
    };
}

#[test]
fn test_build_transport_configuration_with_default_succeeds() {
    let configuration = Configuration::default();

    let result = build_transport_configuration(&configuration);

    let Ok(_) = result else {
        assert_eq!("ok", "err");
        unreachable!()
    };
}

#[test]
fn test_cancel_create_connection_command_closes_attempts_and_reports_command_failed() {
    let mut endpoint = create_test_client_endpoint();
    let remote_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443);
    let now = Instant::now();
    endpoint.create_connection(
        CommandId::new(1),
        "localhost".to_owned(),
        vec![remote_address],
        "localhost".to_owned(),
        now,
    );
    let Some(Effect::SpawnConnection { handle }) = endpoint.poll_effect() else {
        assert_eq!("some", "none");
        unreachable!()
    };

    endpoint.cancel_create_connection_command(CommandId::new(1), now);

    assert!(matches!(
        drain_effects(&mut endpoint).as_slice(),
        [
            Effect::FailCommand {
                command_id,
                error: CommandError::Cancelled,
                reason,
            },
            Effect::User {
                effects,
                handle: event_handle,
            }
        ] if *command_id == CommandId::new(1)
            && reason == "wt_connection establish failed"
            && *event_handle == handle
            && matches!(
                effects.as_slice(),
                [UserEffect::EmitConnectionEvent {
                        event: ConnectionEvent::Closed { error },
                }] if matches!(error.h3_error_code, Some(ERR_H3_GREASE | ERR_H3_NO_ERROR))
            )
    ));
    assert!(endpoint.create_connection_commands.is_empty());
}

#[test]
fn test_cancel_create_connection_command_with_unknown_command_reports_nothing() {
    let mut endpoint = create_test_client_endpoint();

    endpoint.cancel_create_connection_command(CommandId::new(1), Instant::now());

    assert!(endpoint.poll_effect().is_none());
}

#[test]
fn test_client_with_invalid_ca_certificate_returns_error() {
    let mut client_configuration = mock_client_configuration();
    client_configuration.server_certificate_verification =
        ServerCertificateVerification::Roots(vec![vec![0; 3]]);

    let result = Endpoint::client(
        &mock_protocol_configuration(),
        &Configuration::default(),
        &client_configuration,
        mock_local_addresses(),
        false,
    );

    assert!(matches!(result, Err(e) if e.kind() == ErrorKind::InvalidData));
}

#[test]
fn test_client_with_invalid_max_udp_payload_size_returns_error() {
    let configuration = Configuration {
        max_udp_payload_size: 0,
        ..Configuration::default()
    };

    let result = Endpoint::client(
        &mock_protocol_configuration(),
        &configuration,
        &mock_client_configuration(),
        mock_local_addresses(),
        false,
    );

    assert!(matches!(result, Err(e) if e.kind() == ErrorKind::InvalidInput));
}

#[test]
fn test_connection_handle_formats_as_integer() {
    let handle = ConnectionHandle::new(42);

    assert_eq!(handle.value(), 42);
    assert_eq!(format!("{handle}"), "42");
    assert_eq!(format!("{handle:?}"), "42");
}

#[test]
fn test_create_connection_after_removal_allocates_new_handle() {
    let mut endpoint = create_test_client_endpoint();
    let remote_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443);
    let now = Instant::now();
    let later = now + Duration::from_mins(1);
    endpoint.create_connection(
        CommandId::new(1),
        "localhost".to_owned(),
        vec![remote_address],
        "localhost".to_owned(),
        now,
    );
    let Some((&quic_handle, &removed_handle)) = endpoint.handles.iter().next() else {
        assert_eq!("some", "none");
        unreachable!()
    };
    endpoint.cancel_create_connection_command(CommandId::new(1), now);
    endpoint.handle_timeout(later);

    endpoint.create_connection(
        CommandId::new(2),
        "localhost".to_owned(),
        vec![remote_address],
        "localhost".to_owned(),
        later,
    );

    assert!(
        endpoint
            .handles
            .get(&quic_handle)
            .is_some_and(|handle| *handle != removed_handle)
    );
}

#[test]
fn test_create_connection_after_shutdown_reports_command_failed() {
    let mut endpoint = create_test_client_endpoint();
    let remote_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443);
    let now = Instant::now();
    endpoint.shutdown(now);

    endpoint.create_connection(
        CommandId::new(1),
        "localhost".to_owned(),
        vec![remote_address],
        "localhost".to_owned(),
        now,
    );

    assert!(matches!(
        endpoint.poll_effect(),
        Some(Effect::FailCommand {
            command_id,
            error: CommandError::Invalid,
            ..
        }) if command_id == CommandId::new(1)
    ));
    assert!(!endpoint.has_connections());
}

#[test]
fn test_create_connection_exceeding_max_connections_reports_command_failed() {
    let mut endpoint = create_test_client_endpoint();
    endpoint.configuration.max_connections = 1;
    let remote_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443);
    let now = Instant::now();

    endpoint.create_connection(
        CommandId::new(1),
        "localhost".to_owned(),
        vec![remote_address],
        "localhost".to_owned(),
        now,
    );
    endpoint.create_connection(
        CommandId::new(2),
        "localhost".to_owned(),
        vec![remote_address],
        "localhost".to_owned(),
        now,
    );

    assert!(matches!(
        drain_effects(&mut endpoint).as_slice(),
        [
            Effect::SpawnConnection { .. },
            Effect::FailCommand {
                command_id,
                error: CommandError::ConnectionTerminated { error: None },
                reason,
            }
        ] if *command_id == CommandId::new(2) && reason == "wt_connection validate exceeded"
    ));
    assert_eq!(endpoint.connections.len(), 1);
}

#[test]
fn test_create_connection_on_server_endpoint_reports_command_failed() {
    let mut endpoint = create_test_server_endpoint();
    let remote_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443);
    let now = Instant::now();

    endpoint.create_connection(
        CommandId::new(1),
        "localhost".to_owned(),
        vec![remote_address],
        "localhost".to_owned(),
        now,
    );

    assert!(matches!(
        endpoint.poll_effect(),
        Some(Effect::FailCommand {
            command_id,
            error: CommandError::Invalid,
            ..
        }) if command_id == CommandId::new(1)
    ));
}

#[test]
fn test_create_connection_sets_session_request_authority() {
    let mut client = create_test_client_endpoint();
    let mut server = create_test_server_endpoint();
    let client_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 50000);
    let server_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 4433);
    let now = Instant::now();
    client.create_connection(
        CommandId::new(1),
        "localhost:4433".to_owned(),
        vec![server_address],
        "localhost".to_owned(),
        now,
    );
    let Some(Effect::SpawnConnection { handle }) = client.poll_effect() else {
        assert_eq!("some", "none");
        unreachable!()
    };
    loop {
        let server_responses = deliver_transmits(&mut client, &mut server, client_address, now);
        let client_responses = deliver_transmits(&mut server, &mut client, server_address, now);
        if server_responses.is_empty() && client_responses.is_empty() {
            break;
        }
    }

    client.handle_user_event(
        handle,
        UserEvent::CreateSession {
            command_id: CommandId::new(2),
            headers: vec![],
            path: "/".to_owned(),
            wt_available_protocols: None,
        },
        now,
    );
    deliver_transmits(&mut client, &mut server, client_address, now);

    assert!(drain_effects(&mut server).iter().any(|event| matches!(
        event,
        Effect::User { effects, .. }
            if effects.iter().any(|effect| matches!(
                effect,
                UserEffect::EmitSessionEvent {
                    event: SessionEvent::RequestReceived { headers, .. },
                    ..
                } if headers.iter().any(|(key, value)| {
                    key.as_ref() == b":authority" && value.as_ref() == b"localhost:4433"
                })
            ))
    )));
}

#[rstest]
#[case("127.0.0.1", 8080)]
#[case("localhost", 443)]
fn test_create_connection_spawns_connection_and_routes_correctly(
    #[case] host: &str,
    #[case] port: u16,
) {
    let mut endpoint = create_test_client_endpoint();
    let remote_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port);
    let now = Instant::now();

    endpoint.create_connection(
        CommandId::new(1),
        "localhost".to_owned(),
        vec![remote_address],
        host.to_owned(),
        now,
    );

    assert!(matches!(
        drain_effects(&mut endpoint).as_slice(),
        [Effect::SpawnConnection { .. }]
    ));
    assert!(matches!(
        endpoint.poll_transmit(usize::MAX, now),
        Some(transmit) if transmit.destination == remote_address
    ));
}

#[test]
fn test_create_connection_with_invalid_remote_address_reports_command_failed() {
    let mut endpoint = create_test_client_endpoint();
    let invalid_address = SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 443);
    let now = Instant::now();

    endpoint.create_connection(
        CommandId::new(1),
        "localhost".to_owned(),
        vec![invalid_address],
        "localhost".to_owned(),
        now,
    );

    assert!(matches!(
        drain_effects(&mut endpoint).as_slice(),
        [Effect::FailCommand {
                command_id,
                error: CommandError::ConnectionTerminated { error: None },
                reason,
        }] if *command_id == CommandId::new(1) && reason == "wt_connection create failed"
    ));
}

#[test]
fn test_create_connection_with_invalid_remote_address_starts_next_address() {
    let mut endpoint = create_test_client_endpoint();
    let invalid_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0);
    let remote_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443);
    let now = Instant::now();

    endpoint.create_connection(
        CommandId::new(1),
        "localhost".to_owned(),
        vec![invalid_address, remote_address],
        "localhost".to_owned(),
        now,
    );

    assert!(matches!(
        drain_effects(&mut endpoint).as_slice(),
        [Effect::SpawnConnection { .. }]
    ));
    assert!(matches!(
        endpoint.poll_transmit(usize::MAX, now),
        Some(transmit) if transmit.destination == remote_address
    ));
}

#[test]
fn test_create_connection_with_invalid_server_name_reports_command_failed() {
    let mut endpoint = create_test_client_endpoint();
    let remote_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443);
    let now = Instant::now();

    endpoint.create_connection(
        CommandId::new(1),
        "localhost".to_owned(),
        vec![remote_address],
        String::new(),
        now,
    );

    assert!(matches!(
        drain_effects(&mut endpoint).as_slice(),
        [Effect::FailCommand {
                command_id,
                error: CommandError::Invalid,
                reason,
        }] if *command_id == CommandId::new(1) && reason == "tls_server_name validate invalid"
    ));
}

#[test]
fn test_create_connection_without_local_address_family_reports_command_failed() {
    let local_addresses = vec![SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0)];
    let Ok(mut endpoint) = Endpoint::client(
        &mock_protocol_configuration(),
        &Configuration::default(),
        &mock_client_configuration(),
        local_addresses,
        false,
    ) else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let remote_address = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 443);
    let now = Instant::now();

    endpoint.create_connection(
        CommandId::new(1),
        "localhost".to_owned(),
        vec![remote_address],
        "localhost".to_owned(),
        now,
    );

    assert!(matches!(
        drain_effects(&mut endpoint).as_slice(),
        [Effect::FailCommand {
                command_id,
                error: CommandError::ConnectionTerminated { error: None },
                reason,
        }] if *command_id == CommandId::new(1) && reason == "runtime_socket resolve failed"
    ));
}

#[test]
fn test_handle_datagram_accepts_new_connection() {
    let mut client = create_test_client_endpoint();
    let mut server = create_test_server_endpoint();
    let client_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 50000);
    let server_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443);
    let now = Instant::now();
    client.create_connection(
        CommandId::new(1),
        "localhost".to_owned(),
        vec![server_address],
        "localhost".to_owned(),
        now,
    );

    deliver_transmits(&mut client, &mut server, client_address, now);
    loop {
        if deliver_transmits(&mut server, &mut client, server_address, now).is_empty() {
            break;
        }
        deliver_transmits(&mut client, &mut server, client_address, now);
    }

    assert!(matches!(
        drain_effects(&mut server).first(),
        Some(Effect::SpawnConnection { .. })
    ));
    assert_eq!(server.connections.len(), 1);
    assert!(drain_effects(&mut client).iter().any(|effect| matches!(
        effect,
        Effect::CompleteCommand { command_id, .. } if *command_id == CommandId::new(1)
    )));
}

#[test]
fn test_handle_datagram_after_shutdown_refuses() {
    let mut client = create_test_client_endpoint();
    let mut server = create_test_server_endpoint();
    let client_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 50000);
    let server_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443);
    let now = Instant::now();
    server.shutdown(now);
    client.create_connection(
        CommandId::new(1),
        "localhost".to_owned(),
        vec![server_address],
        "localhost".to_owned(),
        now,
    );

    let responses = deliver_transmits(&mut client, &mut server, client_address, now);

    assert!(!responses.is_empty());
    assert!(responses.iter().all(|response| matches!(
        response,
        Some(transmit) if transmit.destination == client_address
    )));
    assert!(server.connections.is_empty());
}

#[rstest]
#[case(false, vec![SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 444)])]
#[case(true, vec![])]
fn test_handle_datagram_closed_attempt_fails_command_without_remaining_addresses(
    #[case] expected_failed: bool,
    #[case] remaining_addresses: Vec<SocketAddr>,
) {
    let mut client = create_test_client_endpoint();
    let mut server = create_test_server_endpoint();
    server.configuration.max_connections = 0;
    let client_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 50000);
    let server_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443);
    let now = Instant::now();
    let mut remote_addresses = vec![server_address];
    remote_addresses.extend(remaining_addresses);
    client.create_connection(
        CommandId::new(1),
        "localhost".to_owned(),
        remote_addresses,
        "localhost".to_owned(),
        now,
    );
    let responses = deliver_transmits(&mut client, &mut server, client_address, now);
    let [.., Some(transmit)] = responses.as_slice() else {
        assert_eq!("some", "none");
        unreachable!()
    };
    let data = BytesMut::from(
        server
            .transmit_workspace()
            .get(..transmit.size)
            .unwrap_or_default(),
    );

    client.handle_datagram(server_address, None, None, data, now);

    assert_eq!(
        drain_effects(&mut client).iter().any(|event| matches!(
            event,
            Effect::FailCommand {
                command_id,
                error: CommandError::ConnectionTerminated { error: Some(error) },
                reason,
            } if *command_id == CommandId::new(1)
                && error.termination == ConnectionTermination::PeerClose
                && reason == "wt_connection establish failed"
        )),
        expected_failed
    );
    assert_eq!(
        client
            .create_connection_commands
            .contains_key(&CommandId::new(1)),
        !expected_failed
    );
}

#[test]
fn test_handle_datagram_complete_client_hello_processes_endpoint_events() {
    let mut server = create_test_server_endpoint();
    let client_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 50000);
    let now = Instant::now();
    let data = create_complete_client_hello_datagram();

    server.handle_datagram(client_address, None, None, data, now);

    assert!(
        server
            .connections
            .values_mut()
            .all(|connection| connection.poll_endpoint_events().is_none())
    );
    assert!(matches!(
        drain_effects(&mut server).as_slice(),
        [Effect::SpawnConnection { .. }]
    ));
}

#[test]
fn test_handle_datagram_established_attempt_closes_other_attempts() {
    let mut client = create_test_client_endpoint();
    let mut server = create_test_server_endpoint();
    let client_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 50000);
    let server_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443);
    let unreachable_address = SocketAddr::new(Ipv4Addr::new(192, 0, 2, 1).into(), 443);
    let start = Instant::now();
    let now = start + Duration::from_secs_f64(0.25);
    client.create_connection(
        CommandId::new(1),
        "localhost".to_owned(),
        vec![unreachable_address, server_address],
        "localhost".to_owned(),
        start,
    );
    client.handle_timeout(now);
    let events = drain_effects(&mut client);
    let [
        Effect::SpawnConnection {
            handle: closed_handle,
        },
        Effect::SpawnConnection {
            handle: established_handle,
        },
    ] = events.as_slice()
    else {
        assert_eq!("some", "none");
        unreachable!()
    };

    loop {
        let server_responses = deliver_transmits(&mut client, &mut server, client_address, now);
        let client_responses = deliver_transmits(&mut server, &mut client, server_address, now);
        if server_responses.is_empty() && client_responses.is_empty() {
            break;
        }
    }

    let events = drain_effects(&mut client);
    assert!(events.iter().any(|event| matches!(
        event,
        Effect::CompleteCommand { command_id, handle }
            if *command_id == CommandId::new(1) && handle == established_handle
    )));
    assert!(events.iter().any(|event| matches!(
        event,
        Effect::User { effects, handle }
            if handle == closed_handle
                && matches!(
                    effects.as_slice(),
                    [UserEffect::EmitConnectionEvent {
                            event: ConnectionEvent::Closed { error },
                    }] if matches!(error.h3_error_code, Some(ERR_H3_GREASE | ERR_H3_NO_ERROR))
                )
    )));
    assert!(client.create_connection_commands.is_empty());
}

#[test]
fn test_handle_datagram_exceeding_max_connections_refuses() {
    let mut client = create_test_client_endpoint();
    let mut server = create_test_server_endpoint();
    server.configuration.max_connections = 0;
    let client_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 50000);
    let server_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443);
    let now = Instant::now();
    client.create_connection(
        CommandId::new(1),
        "localhost".to_owned(),
        vec![server_address],
        "localhost".to_owned(),
        now,
    );

    let responses = deliver_transmits(&mut client, &mut server, client_address, now);

    assert!(!responses.is_empty());
    assert!(responses.iter().all(|response| matches!(
        response,
        Some(transmit) if transmit.destination == client_address
    )));
    assert!(server.connections.is_empty());
}

#[test]
fn test_handle_datagram_initial_with_close_reports_termination() {
    let mut client = create_test_client_endpoint();
    let mut server = create_test_server_endpoint();
    let client_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 50000);
    let server_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443);
    let now = Instant::now();
    client.create_connection(
        CommandId::new(1),
        "localhost".to_owned(),
        vec![server_address],
        "localhost".to_owned(),
        now,
    );
    client.cancel_create_connection_command(CommandId::new(1), now);

    let responses = deliver_transmits(&mut client, &mut server, client_address, now);

    assert_eq!(responses.len(), 1);
    assert!(matches!(
        drain_effects(&mut server).as_slice(),
        [
            Effect::SpawnConnection { handle },
            Effect::User {
                effects,
                handle: event_handle,
            }
        ] if event_handle == handle
            && matches!(
                effects.as_slice(),
                [UserEffect::EmitConnectionEvent {
                        event: ConnectionEvent::Closed { error },
                }] if error.termination == ConnectionTermination::PeerClose
            )
    ));
}

#[test]
fn test_handle_datagram_repeated_response_resets_workspace() {
    let mut server = create_test_server_endpoint();
    let client_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 50000);
    let now = Instant::now();
    let first_transmit = server.handle_datagram(
        client_address,
        None,
        None,
        create_unsupported_version_datagram(),
        now,
    );

    let second_transmit = server.handle_datagram(
        client_address,
        None,
        None,
        create_unsupported_version_datagram(),
        now,
    );

    assert!(matches!(
        (first_transmit, second_transmit),
        (Some(first_transmit), Some(second_transmit))
            if first_transmit.size == second_transmit.size
                && second_transmit.size == server.transmit_workspace().len()
    ));
}

#[rstest]
#[case(false)]
#[case(true)]
fn test_handle_datagram_stateless_reset_removes_connection(#[case] is_client: bool) {
    let mut client = create_test_client_endpoint();
    let mut server = create_test_server_endpoint();
    let client_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 50000);
    let server_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443);
    let now = Instant::now();
    let later = now + Duration::from_mins(1);
    client.create_connection(
        CommandId::new(1),
        "localhost".to_owned(),
        vec![server_address],
        "localhost".to_owned(),
        now,
    );
    loop {
        let server_responses = deliver_transmits(&mut client, &mut server, client_address, now);
        let client_responses = deliver_transmits(&mut server, &mut client, server_address, now);
        if server_responses.is_empty() && client_responses.is_empty() {
            break;
        }
    }
    let (endpoint, peer, local_address, remote_address) = if is_client {
        (&mut client, &mut server, client_address, server_address)
    } else {
        (&mut server, &mut client, server_address, client_address)
    };
    let Some(Effect::SpawnConnection { handle }) = endpoint.poll_effect() else {
        assert_eq!("some", "none");
        unreachable!()
    };
    drain_effects(endpoint);
    peer.shutdown(now);
    peer.handle_timeout(later);
    endpoint.handle_user_event(
        handle,
        UserEvent::DrainConnection {
            command_id: CommandId::new(2),
        },
        later,
    );
    drain_effects(endpoint);
    let responses = deliver_transmits(endpoint, peer, local_address, later);
    let [Some(transmit)] = responses.as_slice() else {
        assert_eq!("some", "none");
        unreachable!()
    };
    let data = BytesMut::from(
        peer.transmit_workspace()
            .get(..transmit.size)
            .unwrap_or_default(),
    );

    endpoint.handle_datagram(remote_address, None, None, data, later);

    assert!(endpoint.handles.is_empty());
    assert!(endpoint.connections.is_empty());
    assert!(matches!(
        drain_effects(endpoint).as_slice(),
        [Effect::User {
                effects,
                handle: event_handle,
        }] if *event_handle == handle
            && matches!(
                effects.as_slice(),
                [UserEffect::EmitConnectionEvent {
                        event: ConnectionEvent::Closed { error },
                }] if error.termination == ConnectionTermination::StatelessReset
            )
    ));
}

#[test]
fn test_handle_datagram_unauthenticated_initial_returns_none() {
    let mut client = create_test_client_endpoint();
    let mut server = create_test_server_endpoint();
    let client_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 50000);
    let server_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443);
    let now = Instant::now();
    client.create_connection(
        CommandId::new(1),
        "localhost".to_owned(),
        vec![server_address],
        "localhost".to_owned(),
        now,
    );
    let Some(initial) = client.poll_transmit(1, now) else {
        assert_eq!("some", "none");
        unreachable!()
    };
    let mut data = BytesMut::from(
        client
            .transmit_workspace()
            .get(..initial.size)
            .unwrap_or_default(),
    );
    if let Some(byte) = data.last_mut() {
        *byte ^= 0xFF;
    }

    let transmit = server.handle_datagram(client_address, None, None, data, now);

    assert!(transmit.is_none());
    assert!(server.connections.is_empty());
    assert!(server.poll_effect().is_none());
}

#[test]
fn test_handle_datagram_unknown_connection_returns_none() {
    let mut client = create_test_client_endpoint();
    let mut server = create_test_server_endpoint();
    let client_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 50000);
    let server_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443);
    let now = Instant::now();
    client.create_connection(
        CommandId::new(1),
        "localhost".to_owned(),
        vec![server_address],
        "localhost".to_owned(),
        now,
    );
    deliver_transmits(&mut client, &mut server, client_address, now);
    deliver_transmits(&mut server, &mut client, server_address, now);
    drain_effects(&mut server);
    server.connections.clear();

    let responses = deliver_transmits(&mut client, &mut server, client_address, now);

    assert!(!responses.is_empty());
    assert!(responses.iter().all(Option::is_none));
    assert!(server.poll_effect().is_none());
}

#[test]
fn test_handle_datagram_unsupported_version_returns_transmit() {
    let mut server = create_test_server_endpoint();
    let client_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 50000);
    let local_ip = IpAddr::from(Ipv4Addr::LOCALHOST);
    let data = create_unsupported_version_datagram();

    let transmit =
        server.handle_datagram(client_address, Some(local_ip), None, data, Instant::now());

    assert!(matches!(
        transmit,
        Some(transmit)
            if transmit.destination == client_address && transmit.source_ip == Some(local_ip)
    ));
}

#[test]
fn test_handle_datagram_with_roots_verification_completes_command() {
    let (ca_certificate, _, _) = CERTIFICATES.clone();
    let mut client_configuration = ClientConfiguration::default();
    let Ok(()) = client_configuration.set_server_certificate_verification(
        ServerCertificateVerification::Roots(vec![ca_certificate]),
    ) else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(mut client) = Endpoint::client(
        &mock_protocol_configuration(),
        &Configuration::default(),
        &client_configuration,
        mock_local_addresses(),
        false,
    ) else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let mut server = create_test_server_endpoint();
    let client_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 50000);
    let server_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443);
    let now = Instant::now();
    client.handle_event(
        Event::CreateConnection {
            authority: "localhost".to_owned(),
            command_id: CommandId::new(1),
            remote_addresses: vec![server_address],
            server_name: "localhost".to_owned(),
        },
        now,
    );

    loop {
        let server_responses = deliver_transmits(&mut client, &mut server, client_address, now);
        let client_responses = deliver_transmits(&mut server, &mut client, server_address, now);
        if server_responses.is_empty() && client_responses.is_empty() {
            break;
        }
    }

    assert!(drain_effects(&mut client).iter().any(|effect| matches!(
        effect,
        Effect::CompleteCommand { command_id, .. } if *command_id == CommandId::new(1)
    )));
}

#[test]
fn test_handle_datagram_without_connections_returns_none() {
    let mut endpoint = create_test_client_endpoint();
    let data = BytesMut::from(&b"dummy_packet"[..]);
    let remote_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443);
    let now = Instant::now();

    let transmit = endpoint.handle_datagram(remote_address, None, None, data, now);

    assert!(transmit.is_none());
    assert!(endpoint.poll_effect().is_none());
}

#[test]
fn test_handle_event_cancel_create_connection_command_reports_command_failed() {
    let mut endpoint = create_test_client_endpoint();
    let remote_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443);
    let now = Instant::now();
    endpoint.handle_event(
        Event::CreateConnection {
            authority: "localhost".to_owned(),
            command_id: CommandId::new(1),
            remote_addresses: vec![remote_address],
            server_name: "localhost".to_owned(),
        },
        now,
    );
    drain_effects(&mut endpoint);

    endpoint.handle_event(
        Event::CancelCreateConnectionCommand {
            command_id: CommandId::new(1),
        },
        now,
    );

    assert!(matches!(
        drain_effects(&mut endpoint).first(),
        Some(Effect::FailCommand {
            command_id,
            error: CommandError::Cancelled,
            ..
        }) if *command_id == CommandId::new(1)
    ));
}

#[test]
fn test_handle_event_create_connection_spawns_connection() {
    let mut endpoint = create_test_client_endpoint();
    let remote_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443);

    endpoint.handle_event(
        Event::CreateConnection {
            authority: "localhost".to_owned(),
            command_id: CommandId::new(1),
            remote_addresses: vec![remote_address],
            server_name: "localhost".to_owned(),
        },
        Instant::now(),
    );

    assert!(matches!(
        drain_effects(&mut endpoint).as_slice(),
        [Effect::SpawnConnection { handle }] if *handle == ConnectionHandle::new(0)
    ));
    assert!(endpoint.has_connections());
}

#[test]
fn test_handle_event_shutdown_shuts_endpoint_down() {
    let mut endpoint = create_test_client_endpoint();

    endpoint.handle_event(Event::Shutdown, Instant::now());

    assert!(endpoint.is_shutdown());
}

#[test]
fn test_handle_event_user_with_invalid_handle_returns_command() {
    let mut endpoint = create_test_client_endpoint();
    let handle = ConnectionHandle::new(999);
    let event = UserEvent::GetConnectionDiagnostics {
        command_id: CommandId::new(100),
    };

    endpoint.handle_event(Event::User { event, handle }, Instant::now());

    assert!(matches!(
        drain_effects(&mut endpoint).as_slice(),
        [Effect::User {
            effects,
            handle: event_handle,
        }] if *event_handle == handle
            && matches!(
                effects.as_slice(),
                [UserEffect::ReturnCommand { command_id }] if *command_id == CommandId::new(100)
            )
    ));
}

#[test]
fn test_handle_timeout_closed_attempt_reports_command_failed() {
    let mut endpoint = create_test_client_endpoint();
    let remote_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443);
    let now = Instant::now();
    endpoint.create_connection(
        CommandId::new(1),
        "localhost".to_owned(),
        vec![remote_address],
        "localhost".to_owned(),
        now,
    );
    let Some(Effect::SpawnConnection { handle }) = endpoint.poll_effect() else {
        assert_eq!("some", "none");
        unreachable!()
    };
    assert!(endpoint.poll_transmit(usize::MAX, now).is_some());

    endpoint.handle_timeout(now + Duration::from_mins(2));

    assert!(matches!(
        drain_effects(&mut endpoint).as_slice(),
        [
            Effect::User {
                handle: event_handle,
                ..
            },
            Effect::FailCommand {
                command_id,
                error: CommandError::ConnectionTerminated { error: Some(error) },
                reason,
            }
        ] if *command_id == CommandId::new(1)
            && *event_handle == handle
            && error.termination == ConnectionTermination::IdleTimeout
            && reason == "wt_connection establish failed"
    ));
    assert!(endpoint.create_connection_commands.is_empty());
}

#[test]
fn test_handle_timeout_exceeding_max_connections_postpones_connection_attempt() {
    let mut endpoint = create_test_client_endpoint();
    endpoint.configuration.max_connections = 1;
    let remote_address1 = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443);
    let remote_address2 = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 444);
    let connection_attempt_delay = Duration::from_secs_f64(0.25);
    let now = Instant::now();
    endpoint.create_connection(
        CommandId::new(1),
        "localhost".to_owned(),
        vec![remote_address1, remote_address2],
        "localhost".to_owned(),
        now,
    );

    endpoint.handle_timeout(now + connection_attempt_delay);

    assert_eq!(endpoint.connections.len(), 1);
    assert_eq!(
        endpoint.poll_timeout(),
        Some(now + connection_attempt_delay + connection_attempt_delay)
    );
}

#[test]
fn test_handle_timeout_removes_drained_connection() {
    let mut endpoint = create_test_client_endpoint();
    let remote_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443);
    let now = Instant::now();
    endpoint.create_connection(
        CommandId::new(1),
        "localhost".to_owned(),
        vec![remote_address],
        "localhost".to_owned(),
        now,
    );
    let Some(Effect::SpawnConnection { handle }) = endpoint.poll_effect() else {
        assert_eq!("some", "none");
        unreachable!()
    };
    endpoint.handle_user_event(
        handle,
        UserEvent::CloseConnection {
            command_id: CommandId::new(2),
            error_code: H3ErrorCode::new(0),
            reason: None,
        },
        now,
    );

    endpoint.handle_timeout(now + Duration::from_mins(1));

    assert!(endpoint.connections.is_empty());
    assert!(endpoint.handles.is_empty());
}

#[test]
fn test_handle_timeout_reports_connection_effects() {
    let mut client = create_test_client_endpoint();
    let mut server = create_test_server_endpoint();
    let client_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 50000);
    let server_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443);
    let now = Instant::now();
    client.create_connection(
        CommandId::new(1),
        "localhost".to_owned(),
        vec![server_address],
        "localhost".to_owned(),
        now,
    );
    let Some(Effect::SpawnConnection { handle }) = client.poll_effect() else {
        assert_eq!("some", "none");
        unreachable!()
    };
    loop {
        let server_responses = deliver_transmits(&mut client, &mut server, client_address, now);
        let client_responses = deliver_transmits(&mut server, &mut client, server_address, now);
        if server_responses.is_empty() && client_responses.is_empty() {
            break;
        }
    }
    drain_effects(&mut client);

    client.handle_timeout(now + Duration::from_mins(2));

    assert!(matches!(
        drain_effects(&mut client).as_slice(),
        [Effect::User {
                effects,
                handle: event_handle,
        }] if *event_handle == handle
            && effects.iter().any(|effect| matches!(
                effect,
                UserEffect::EmitConnectionEvent {
                    event: ConnectionEvent::Closed { error },
                } if error.termination == ConnectionTermination::IdleTimeout
            ))
    ));
}

#[rstest]
#[case(Duration::from_secs_f64(0.1), 1)]
#[case(Duration::from_secs_f64(0.25), 2)]
fn test_handle_timeout_starts_connection_attempt_after_delay(
    #[case] elapsed: Duration,
    #[case] expected_connections: usize,
) {
    let mut endpoint = create_test_client_endpoint();
    let remote_address1 = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443);
    let remote_address2 = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 444);
    let now = Instant::now();
    endpoint.create_connection(
        CommandId::new(1),
        "localhost".to_owned(),
        vec![remote_address1, remote_address2],
        "localhost".to_owned(),
        now,
    );

    endpoint.handle_timeout(now + elapsed);

    assert_eq!(endpoint.connections.len(), expected_connections);
}

#[test]
fn test_handle_timeout_starts_connection_attempts_in_arrival_order() {
    let mut endpoint = create_test_client_endpoint();
    let remote_addresses = vec![
        SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443),
        SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 444),
    ];
    let now = Instant::now();
    for command_id in [2, 1] {
        endpoint.create_connection(
            CommandId::new(command_id),
            "localhost".to_owned(),
            remote_addresses.clone(),
            "localhost".to_owned(),
            now,
        );
    }
    drain_effects(&mut endpoint);

    endpoint.handle_timeout(now + Duration::from_millis(250));

    let attempt_handles: Vec<Option<ConnectionHandle>> = [2, 1]
        .into_iter()
        .map(|command_id| {
            endpoint
                .create_connection_commands
                .get(&CommandId::new(command_id))
                .and_then(|command| command.attempt_handles.last().copied())
        })
        .collect();
    assert_eq!(
        attempt_handles,
        [
            Some(ConnectionHandle::new(2)),
            Some(ConnectionHandle::new(3))
        ]
    );
}

#[test]
fn test_handle_timeout_with_no_connections_reports_nothing() {
    let mut endpoint = create_test_client_endpoint();
    let now = Instant::now();

    endpoint.handle_timeout(now);

    assert!(endpoint.poll_effect().is_none());
}

#[test]
fn test_handle_user_event_with_invalid_handle_returns_command() {
    let mut endpoint = create_test_client_endpoint();
    let handle = ConnectionHandle(999);
    let event = UserEvent::GetConnectionDiagnostics {
        command_id: CommandId::new(100),
    };
    let now = Instant::now();

    endpoint.handle_user_event(handle, event, now);

    assert!(matches!(
        drain_effects(&mut endpoint).as_slice(),
        [Effect::User {
            effects,
            handle: event_handle,
        }] if *event_handle == handle
            && matches!(
                effects.as_slice(),
                [UserEffect::ReturnCommand { command_id }] if *command_id == CommandId::new(100)
            )
    ));
}

#[test]
fn test_handle_user_event_with_invalid_handle_without_command_reports_nothing() {
    let mut endpoint = create_test_client_endpoint();
    let handle = ConnectionHandle(999);
    let event = UserEvent::CancelCreateSessionCommand {
        command_id: CommandId::new(100),
    };
    let now = Instant::now();

    endpoint.handle_user_event(handle, event, now);

    assert!(endpoint.poll_effect().is_none());
}

#[test]
fn test_handle_user_event_yielding_effects_collects_properly() {
    let mut endpoint = create_test_client_endpoint();
    let remote_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443);
    let now = Instant::now();
    endpoint.create_connection(
        CommandId::new(1),
        "localhost".to_owned(),
        vec![remote_address],
        "localhost".to_owned(),
        now,
    );
    let Some(Effect::SpawnConnection { handle }) = endpoint.poll_effect() else {
        assert_eq!("some", "none");
        unreachable!()
    };
    let event = UserEvent::GetConnectionDiagnostics {
        command_id: CommandId::new(100),
    };

    endpoint.handle_user_event(handle, event, now);

    assert!(matches!(
        endpoint.poll_effect(),
        Some(Effect::User { effects, .. })
            if effects.iter().any(|effect| matches!(
                effect,
                UserEffect::CompleteCommand { command_id, .. } if *command_id == CommandId::new(100)
            ))
    ));
}

#[rstest]
#[case(
    &["127.0.0.1:1", "[::1]:1", "[::1]:2"],
    &["127.0.0.1:1", "[::1]:1", "[::1]:2"]
)]
#[case(
    &["[::1]:1", "127.0.0.1:1", "[::1]:2", "127.0.0.1:2", "127.0.0.1:3"],
    &["[::1]:1", "[::1]:2", "127.0.0.1:1", "127.0.0.1:2", "127.0.0.1:3"]
)]
#[case(
    &["[::1]:1", "127.0.0.1:1", "[::1]:2", "[::1]:3"],
    &["[::1]:1", "[::1]:2", "[::1]:3", "127.0.0.1:1"]
)]
fn test_interleave_addresses_alternates_address_families(
    #[case] expected_addresses: &[&str],
    #[case] remote_addresses: &[&str],
) {
    let expected_addresses: Vec<SocketAddr> = expected_addresses
        .iter()
        .filter_map(|expected_address| expected_address.parse().ok())
        .collect();
    let remote_addresses: Vec<SocketAddr> = remote_addresses
        .iter()
        .filter_map(|remote_address| remote_address.parse().ok())
        .collect();

    let interleaved_addresses = Endpoint::interleave_addresses(remote_addresses);

    assert_eq!(interleaved_addresses, expected_addresses);
}

#[test]
fn test_local_addresses_returns_given_addresses() {
    let endpoint = create_test_client_endpoint();

    let local_addresses = endpoint.local_addresses();

    assert_eq!(local_addresses, mock_local_addresses());
}

#[test]
fn test_poll_timeout_with_multiple_connections_returns_minimum() {
    let mut endpoint = create_test_client_endpoint();
    let remote_address1 = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443);
    let remote_address2 = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 444);
    let now = Instant::now();
    endpoint.create_connection(
        CommandId::new(1),
        "localhost".to_owned(),
        vec![remote_address1],
        "localhost".to_owned(),
        now,
    );
    endpoint.create_connection(
        CommandId::new(2),
        "localhost".to_owned(),
        vec![remote_address2],
        "localhost".to_owned(),
        now,
    );
    assert!(matches!(
        endpoint.poll_transmit(usize::MAX, now),
        Some(transmit) if transmit.destination == remote_address1
    ));
    let Some(first_timeout) = endpoint.poll_timeout() else {
        assert_eq!("some", "none");
        unreachable!()
    };
    assert!(matches!(
        endpoint.poll_transmit(usize::MAX, now + Duration::from_millis(100)),
        Some(transmit) if transmit.destination == remote_address2
    ));

    let timeout = endpoint.poll_timeout();

    assert_eq!(timeout, Some(first_timeout));
    assert_eq!(endpoint.connections.len(), 2);
}

#[test]
fn test_poll_timeout_with_no_connections_returns_none() {
    let mut endpoint = create_test_client_endpoint();

    let timeout = endpoint.poll_timeout();

    assert!(timeout.is_none());
}

#[test]
fn test_poll_timeout_with_pending_address_returns_next_attempt_time() {
    let mut endpoint = create_test_client_endpoint();
    let remote_address1 = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443);
    let remote_address2 = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 444);
    let now = Instant::now();
    endpoint.create_connection(
        CommandId::new(1),
        "localhost".to_owned(),
        vec![remote_address1, remote_address2],
        "localhost".to_owned(),
        now,
    );

    let timeout = endpoint.poll_timeout();

    assert_eq!(timeout, Some(now + Duration::from_secs_f64(0.25)));
}

#[rstest]
#[case(false, false, true)]
#[case(false, true, true)]
#[case(true, false, false)]
#[case(true, true, false)]
fn test_poll_transmit_sends_mtu_probe_unless_may_fragment(
    #[case] expected_probe: bool,
    #[case] is_client: bool,
    #[case] may_fragment: bool,
) {
    let Ok(mut client) = Endpoint::client(
        &mock_protocol_configuration(),
        &Configuration::default(),
        &mock_client_configuration(),
        mock_local_addresses(),
        may_fragment,
    ) else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(mut server) = Endpoint::server(
        &mock_protocol_configuration(),
        &EarlyEventConfiguration::default(),
        &Configuration::default(),
        &mock_server_configuration(),
        mock_local_addresses(),
        may_fragment,
    ) else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let client_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 50000);
    let server_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443);
    let now = Instant::now();
    let mut max_size = 0;
    client.create_connection(
        CommandId::new(1),
        "localhost".to_owned(),
        vec![server_address],
        "localhost".to_owned(),
        now,
    );
    let (source, destination, source_address, destination_address) = if is_client {
        (&mut client, &mut server, client_address, server_address)
    } else {
        (&mut server, &mut client, server_address, client_address)
    };

    loop {
        let mut is_delivered = false;
        while let Some(transmit) = source.poll_transmit(1, now) {
            let payload = source
                .transmit_workspace()
                .get(..transmit.size)
                .unwrap_or_default();
            max_size = max_size.max(transmit.size);
            destination.handle_datagram(source_address, None, None, BytesMut::from(payload), now);
            is_delivered = true;
        }
        if deliver_transmits(destination, source, destination_address, now).is_empty()
            && !is_delivered
        {
            break;
        }
    }

    assert_eq!(max_size > 1200, expected_probe);
}

#[test]
fn test_poll_transmit_terminated_connection_reports_command_failed() {
    let mut endpoint = create_test_client_endpoint();
    let remote_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443);
    let now = Instant::now();
    let token_store = QuicTokenMemoryCache::default();
    token_store.insert("localhost", Bytes::from_static(&[0; 1200]));
    let Some((configuration, _)) = &mut endpoint.client_configuration else {
        assert_eq!("some", "none");
        unreachable!()
    };
    configuration.token_store(Arc::new(token_store));
    endpoint.create_connection(
        CommandId::new(1),
        "localhost".to_owned(),
        vec![remote_address],
        "localhost".to_owned(),
        now,
    );
    let Some(Effect::SpawnConnection { handle }) = endpoint.poll_effect() else {
        assert_eq!("some", "none");
        unreachable!()
    };

    let transmit = endpoint.poll_transmit(usize::MAX, now);

    assert!(transmit.is_none());
    assert!(matches!(
        drain_effects(&mut endpoint).as_slice(),
        [
            Effect::User {
                handle: event_handle,
                ..
            },
            Effect::FailCommand {
                command_id,
                error: CommandError::ConnectionTerminated { error: Some(error) },
                reason,
            }
        ] if *command_id == CommandId::new(1)
            && *event_handle == handle
            && error.termination == ConnectionTermination::LocalClose
            && reason == "wt_connection establish failed"
    ));
    assert!(endpoint.connections.is_empty());
    assert!(endpoint.handles.is_empty());
}

#[test]
fn test_poll_transmit_with_no_connections_returns_none() {
    let mut endpoint = create_test_client_endpoint();
    let now = Instant::now();

    let transmit = endpoint.poll_transmit(usize::MAX, now);

    assert!(transmit.is_none());
}

#[rstest]
#[case(EcnCodepoint::Ce, QuicEcnCodepoint::Ce)]
#[case(EcnCodepoint::Ect0, QuicEcnCodepoint::Ect0)]
#[case(EcnCodepoint::Ect1, QuicEcnCodepoint::Ect1)]
fn test_quic_ecn_codepoint_maps_each_codepoint(
    #[case] ecn: EcnCodepoint,
    #[case] expected_ecn: QuicEcnCodepoint,
) {
    let quic_ecn = quic_ecn_codepoint(ecn);

    assert_eq!(quic_ecn, expected_ecn);
}

#[test]
fn test_routing_with_active_connection() {
    let mut endpoint = create_test_client_endpoint();
    let remote_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443);
    let now = Instant::now();
    endpoint.create_connection(
        CommandId::new(1),
        "localhost".to_owned(),
        vec![remote_address],
        "localhost".to_owned(),
        now,
    );
    let Some(Effect::SpawnConnection { handle }) = endpoint.poll_effect() else {
        assert_eq!("some", "none");
        unreachable!()
    };
    let event = UserEvent::CancelCreateSessionCommand {
        command_id: CommandId::new(100),
    };
    let future_time = now + Duration::from_secs_f64(60.0);

    endpoint.handle_user_event(handle, event, now);
    let earliest_timeout = endpoint.poll_timeout();
    endpoint.handle_timeout(future_time);
    let transmit = endpoint.poll_transmit(usize::MAX, now);
    assert!(endpoint.poll_effect().is_none());
    assert!(earliest_timeout.is_none());
    assert!(transmit.is_some());
    assert_eq!(endpoint.connections.len(), 1);
}

#[test]
fn test_server_enables_early_events() {
    let endpoint = create_test_server_endpoint();

    assert!(endpoint.early_event_configuration.is_some());
}

#[test]
fn test_server_with_invalid_ca_certificate_returns_error() {
    let mut server_configuration = mock_server_configuration();
    server_configuration.client_certificate_verification =
        ClientCertificateVerification::Required(vec![vec![0; 3]]);

    let result = Endpoint::server(
        &mock_protocol_configuration(),
        &EarlyEventConfiguration::default(),
        &Configuration::default(),
        &server_configuration,
        mock_local_addresses(),
        false,
    );

    assert!(matches!(result, Err(e) if e.kind() == ErrorKind::InvalidData));
}

#[test]
fn test_server_with_invalid_max_udp_payload_size_returns_error() {
    let configuration = Configuration {
        max_udp_payload_size: 0,
        ..Configuration::default()
    };

    let result = Endpoint::server(
        &mock_protocol_configuration(),
        &EarlyEventConfiguration::default(),
        &configuration,
        &mock_server_configuration(),
        mock_local_addresses(),
        false,
    );

    assert!(matches!(result, Err(e) if e.kind() == ErrorKind::InvalidInput));
}

#[test]
fn test_shutdown_closes_connections_through_protocol_core() {
    let mut endpoint = create_test_client_endpoint();
    let remote_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443);
    let now = Instant::now();
    endpoint.create_connection(
        CommandId::new(1),
        "localhost".to_owned(),
        vec![remote_address],
        "localhost".to_owned(),
        now,
    );
    let Some(Effect::SpawnConnection { handle }) = endpoint.poll_effect() else {
        assert_eq!("some", "none");
        unreachable!()
    };

    endpoint.shutdown(now);

    assert!(endpoint.is_shutdown());
    assert!(endpoint.has_connections());
    assert!(matches!(
        drain_effects(&mut endpoint).as_slice(),
        [
            Effect::FailCommand {
                command_id,
                error: CommandError::ConnectionTerminated { error: None },
                reason,
            },
            Effect::User {
                effects,
                handle: event_handle,
            }
        ] if *command_id == CommandId::new(1)
            && reason == "wt_connection establish failed"
            && *event_handle == handle
            && matches!(
                effects.as_slice(),
                [UserEffect::EmitConnectionEvent {
                        event: ConnectionEvent::Closed { error },
                }] if matches!(error.h3_error_code, Some(ERR_H3_GREASE | ERR_H3_NO_ERROR))
            )
    ));
}

#[test]
fn test_shutdown_fails_commands_in_arrival_order() {
    let mut endpoint = create_test_client_endpoint();
    let remote_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443);
    let now = Instant::now();
    for command_id in [2, 1] {
        endpoint.create_connection(
            CommandId::new(command_id),
            "localhost".to_owned(),
            vec![remote_address],
            "localhost".to_owned(),
            now,
        );
    }
    drain_effects(&mut endpoint);

    endpoint.shutdown(now);

    let command_ids: Vec<CommandId> = drain_effects(&mut endpoint)
        .iter()
        .filter_map(|effect| match effect {
            Effect::FailCommand { command_id, .. } => Some(*command_id),
            _ => None,
        })
        .collect();
    assert_eq!(command_ids, [CommandId::new(2), CommandId::new(1)]);
}

#[rstest]
#[case(None, None)]
#[case(Some(QuicEcnCodepoint::Ce), Some(EcnCodepoint::Ce))]
#[case(Some(QuicEcnCodepoint::Ect0), Some(EcnCodepoint::Ect0))]
#[case(Some(QuicEcnCodepoint::Ect1), Some(EcnCodepoint::Ect1))]
fn test_transmit_new_copies_fields(
    #[case] quic_ecn: Option<QuicEcnCodepoint>,
    #[case] expected_ecn: Option<EcnCodepoint>,
) {
    let destination = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443);
    let source_ip = IpAddr::from(Ipv4Addr::LOCALHOST);
    let quic_transmit = QuicTransmit {
        destination,
        ecn: quic_ecn,
        segment_size: Some(1200),
        size: 2400,
        src_ip: Some(source_ip),
    };

    let transmit = Transmit::new(&quic_transmit);

    assert_eq!(
        transmit,
        Transmit {
            destination,
            ecn: expected_ecn,
            segment_size: Some(1200),
            size: 2400,
            source_ip: Some(source_ip),
        }
    );
}

#[test]
fn test_transmit_workspace_is_initially_empty() {
    let endpoint = create_test_client_endpoint();

    let workspace = endpoint.transmit_workspace();

    assert!(workspace.is_empty());
}
