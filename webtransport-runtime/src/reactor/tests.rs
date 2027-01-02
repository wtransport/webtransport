//! Unit tests for the `crate::reactor` module.

use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use quinn_udp::{EcnCodepoint as UdpEcnCodepoint, Transmit as UdpTransmit, UdpSocketState};
use rstest::rstest;
use tokio::net::UdpSocket as TokioUdpSocket;
use tokio::task::{self, LocalSet};
use tokio::test as tokio_test;
use tokio::time;
use webtransport_protocol::{
    CommandError, CommandId, Configuration as ProtocolConfiguration, ConnectionEvent,
    ConnectionTermination, EarlyEventConfiguration, UserEffect, UserEvent,
};
use webtransport_transport::{
    ClientCertificateVerification, ClientConfiguration, Configuration, EcnCodepoint, Effect,
    Endpoint, Event, ServerCertificateVerification, ServerConfiguration, Transmit,
};

use super::*;
use crate::channel::{Channels, EffectRx, EventTx};

static CERTIFICATES: LazyLock<(Vec<u8>, Vec<u8>)> = LazyLock::new(|| {
    let Ok((_, certificate, private_key)) =
        webtransport_transport::generate_certificate("localhost", false, 1)
    else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    (certificate, private_key)
});

fn bind_socket() -> (UdpSocket, UdpSocketState) {
    let Ok(socket) = UdpSocket::bind("127.0.0.1:0") else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(()) = socket.set_nonblocking(true) else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(state) = UdpSocketState::new((&socket).into()) else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    (socket, state)
}

fn create_client_reactor() -> (Reactor, EventTx, EffectRx) {
    create_reactor(create_dummy_endpoint(false))
}

fn create_connection_event(command_id: u64) -> Event {
    Event::CreateConnection {
        authority: "localhost".to_owned(),
        command_id: CommandId::new(command_id),
        remote_addresses: vec![create_dummy_socket_address()],
        server_name: "localhost".to_owned(),
    }
}

fn create_dummy_endpoint(is_server: bool) -> Endpoint {
    let result = if is_server {
        Endpoint::server(
            &ProtocolConfiguration::default(),
            &EarlyEventConfiguration::default(),
            &Configuration::default(),
            &mock_server_configuration(),
            vec![create_dummy_socket_address()],
            false,
        )
    } else {
        Endpoint::client(
            &ProtocolConfiguration::default(),
            &Configuration::default(),
            &mock_client_configuration(),
            vec![create_dummy_socket_address()],
            false,
        )
    };
    let Ok(endpoint) = result else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    endpoint
}

fn create_dummy_socket_address() -> SocketAddr {
    SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443)
}

fn create_idle_client_reactor() -> (Reactor, EventTx, EffectRx) {
    let mut configuration = Configuration::default();
    let Ok(()) = configuration.set_initial_rtt(Duration::from_millis(1)) else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(()) = configuration.set_max_idle_timeout(Duration::from_millis(10)) else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(endpoint) = Endpoint::client(
        &ProtocolConfiguration::default(),
        &configuration,
        &mock_client_configuration(),
        vec![create_dummy_socket_address()],
        false,
    ) else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    create_reactor(endpoint)
}

fn create_reactor(endpoint: Endpoint) -> (Reactor, EventTx, EffectRx) {
    let channels = Channels::new();
    let Ok(reactor) = Reactor::new(
        channels.event_rx,
        endpoint,
        channels.effect_tx,
        vec![bind_socket()],
    ) else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    (reactor, channels.event_tx, channels.effect_rx)
}

fn create_test_reactor() -> (Reactor, EventTx, EffectRx) {
    create_reactor(create_dummy_endpoint(true))
}

fn create_unsupported_version_datagram() -> Vec<u8> {
    let mut datagram = vec![0xc0, 0x0a, 0x0a, 0x0a, 0x0a];
    datagram.resize(1200, 0);

    datagram
}

fn mock_client_configuration() -> ClientConfiguration {
    let mut configuration = ClientConfiguration::default();
    let Ok(()) =
        configuration.set_server_certificate_verification(ServerCertificateVerification::Disabled)
    else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    configuration
}

fn mock_server_configuration() -> ServerConfiguration {
    let (certificate, private_key) = CERTIFICATES.clone();
    let Ok(configuration) = ServerConfiguration::new(vec![certificate], private_key) else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    configuration
}

async fn receive_effect(effect_rx: &mut EffectRx) -> Option<Effect> {
    let Ok(effect) = time::timeout(Duration::from_secs(5), effect_rx.recv()).await else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    effect
}

async fn wait_until(mut condition: impl FnMut() -> bool) {
    let result = time::timeout(Duration::from_secs(5), async {
        while !condition() {
            time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await;

    assert!(matches!(result, Ok(())));
}

async fn wait_until_readable(reactor: &Reactor) {
    for bound_socket in &reactor.sockets {
        let Ok(()) = bound_socket.socket.readable().await else {
            assert_eq!("ok", "err");
            unreachable!()
        };
    }
}

#[rstest]
#[case::ipv4(Ipv4Addr::LOCALHOST.into())]
#[case::ipv6(Ipv6Addr::LOCALHOST.into())]
fn test_bind_sockets_duplicate_address_family_binds_first_address(#[case] ip: IpAddr) {
    let addresses = [SocketAddr::new(ip, 0), SocketAddr::new(ip, 0)];

    let result = Reactor::bind_sockets(&addresses, false);

    let Ok(sockets) = result else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    assert!(matches!(
        sockets.as_slice(),
        [(socket, _)] if socket.local_addr().is_ok_and(|address| address.ip() == ip)
    ));
}

#[test]
fn test_bind_sockets_failed_address_falls_back_to_next_address() {
    let (occupied_socket, _) = bind_socket();
    let Ok(occupied_address) = occupied_socket.local_addr() else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let addresses = [
        occupied_address,
        SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0),
    ];

    let result = Reactor::bind_sockets(&addresses, false);

    let Ok(sockets) = result else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    assert!(matches!(
        sockets.as_slice(),
        [(socket, _)] if socket.local_addr().is_ok_and(|address| address != occupied_address)
    ));
}

#[test]
fn test_bind_sockets_with_shared_port_binds_same_port() {
    let addresses = [
        SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0),
        SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 0),
    ];

    let result = Reactor::bind_sockets(&addresses, true);

    let Ok(sockets) = result else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    assert!(matches!(
        sockets.as_slice(),
        [(ipv4_socket, _), (ipv6_socket, _)] if ipv4_socket.local_addr().is_ok_and(|ipv4_address| {
            ipv6_socket
                .local_addr()
                .is_ok_and(|ipv6_address| ipv6_address.port() == ipv4_address.port())
        })
    ));
}

#[test]
fn test_bind_sockets_without_addresses_returns_error() {
    let result = Reactor::bind_sockets(&[], false);

    assert!(matches!(result, Err(e) if e.kind() == ErrorKind::InvalidInput));
}

#[test]
fn test_bind_sockets_without_bindable_address_returns_last_error() {
    let (occupied_socket, _) = bind_socket();
    let Ok(occupied_address) = occupied_socket.local_addr() else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    let result = Reactor::bind_sockets(&[occupied_address], false);

    assert!(matches!(result, Err(e) if e.kind() == ErrorKind::AddrInUse));
}

#[tokio_test]
async fn test_client_binds_wildcard_addresses() {
    let channels = Channels::new();

    let result = Reactor::client(
        channels.event_rx,
        &ProtocolConfiguration::default(),
        &Configuration::default(),
        &mock_client_configuration(),
        channels.effect_tx,
    );

    let Ok(reactor) = result else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    assert!(!reactor.local_addresses().is_empty());
    assert!(
        reactor
            .local_addresses()
            .iter()
            .all(|address| address.ip().is_unspecified())
    );
}

#[tokio_test]
async fn test_client_with_invalid_configuration_returns_error() {
    let channels = Channels::new();
    let mut client_configuration = ClientConfiguration::default();
    let Ok(()) = client_configuration.set_server_certificate_verification(
        ServerCertificateVerification::Roots(vec![vec![0; 3]]),
    ) else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    let result = Reactor::client(
        channels.event_rx,
        &ProtocolConfiguration::default(),
        &Configuration::default(),
        &client_configuration,
        channels.effect_tx,
    );

    assert!(matches!(result, Err(e) if e.kind() == ErrorKind::InvalidData));
}

#[tokio_test]
async fn test_flush_effects_relays_effects() {
    let (mut reactor, _event_tx, mut effect_rx) = create_test_reactor();
    reactor
        .endpoint
        .handle_event(create_connection_event(1), Instant::now());

    reactor.flush_effects();

    assert!(matches!(
        effect_rx.try_recv(),
        Ok(Effect::FailCommand { command_id, .. }) if command_id == CommandId::new(1)
    ));
    assert!(effect_rx.is_empty());
}

#[tokio_test]
async fn test_flush_effects_without_effects_sends_nothing() {
    let (mut reactor, _event_tx, effect_rx) = create_test_reactor();

    reactor.flush_effects();

    assert!(effect_rx.is_empty());
}

#[tokio_test]
async fn test_flush_transmits_after_create_connection_sends_data() {
    let (mut reactor, _event_tx, _effect_rx) = create_client_reactor();
    let now = Instant::now();
    reactor
        .endpoint
        .handle_event(create_connection_event(1), now);

    reactor.flush_transmits().await;

    assert!(reactor.endpoint.poll_transmit(usize::MAX, now).is_none());
}

#[tokio_test]
async fn test_flush_transmits_empty() {
    let (mut reactor, _event_tx, effect_rx) = create_test_reactor();

    reactor.flush_transmits().await;

    assert!(effect_rx.is_empty());
}

#[tokio_test]
async fn test_reactor_run_loop_cancel_create_connection_command_reports_command_failed() {
    let (reactor, event_tx, mut effect_rx) = create_client_reactor();
    let local = LocalSet::new();

    local
        .run_until(async move {
            let handle = task::spawn_local(reactor.run());
            let Ok(()) = event_tx.send(create_connection_event(1)) else {
                assert_eq!("ok", "err");
                unreachable!()
            };
            assert!(matches!(
                receive_effect(&mut effect_rx).await,
                Some(Effect::SpawnConnection { .. })
            ));

            let Ok(()) = event_tx.send(Event::CancelCreateConnectionCommand {
                command_id: CommandId::new(1),
            }) else {
                assert_eq!("ok", "err");
                unreachable!()
            };

            assert!(matches!(
                receive_effect(&mut effect_rx).await,
                Some(Effect::FailCommand {
                    command_id,
                    error: CommandError::Cancelled,
                    ..
                }) if command_id == CommandId::new(1)
            ));
            let Ok(()) = event_tx.send(Event::Shutdown) else {
                assert_eq!("ok", "err");
                unreachable!()
            };
            let Ok(()) = handle.await else {
                assert_eq!("ok", "err");
                unreachable!()
            };
        })
        .await;
}

#[tokio_test]
async fn test_reactor_run_loop_continues_after_effect_receiver_dropped() {
    let (reactor, event_tx, effect_rx) = create_test_reactor();
    let local = LocalSet::new();
    drop(effect_rx);

    local
        .run_until(async move {
            let handle = task::spawn_local(reactor.run());
            let Ok(()) = event_tx.send(create_connection_event(1)) else {
                assert_eq!("ok", "err");
                unreachable!()
            };
            let Ok(()) = event_tx.send(Event::Shutdown) else {
                assert_eq!("ok", "err");
                unreachable!()
            };

            assert!(matches!(handle.await, Ok(())));
        })
        .await;
}

#[tokio_test]
async fn test_reactor_run_loop_emits_final_effects_on_shutdown() {
    let (reactor, event_tx, mut effect_rx) = create_client_reactor();
    let local = LocalSet::new();

    local
        .run_until(async {
            let handle = task::spawn_local(reactor.run());
            let Ok(()) = event_tx.send(create_connection_event(1)) else {
                assert_eq!("ok", "err");
                unreachable!()
            };
            assert!(matches!(
                receive_effect(&mut effect_rx).await,
                Some(Effect::SpawnConnection { .. })
            ));
            let Ok(()) = event_tx.send(Event::Shutdown) else {
                assert_eq!("ok", "err");
                unreachable!()
            };
            let Ok(()) = handle.await else {
                assert_eq!("ok", "err");
                unreachable!()
            };
        })
        .await;

    assert!(matches!(
        effect_rx.try_recv(),
        Ok(Effect::FailCommand { command_id, .. }) if command_id == CommandId::new(1)
    ));
    assert!(matches!(
        effect_rx.try_recv(),
        Ok(Effect::User { effects, .. })
            if effects.iter().any(|effect| matches!(
                effect,
                UserEffect::EmitConnectionEvent {
                    event: ConnectionEvent::Closed { .. },
                }
            ))
    ));
    assert!(receive_effect(&mut effect_rx).await.is_none());
}

#[tokio_test]
async fn test_reactor_run_loop_full_tick() {
    let (reactor, event_tx, mut effect_rx) = create_test_reactor();
    let local = LocalSet::new();

    local
        .run_until(async {
            let handle = task::spawn_local(reactor.run());
            let Ok(()) = event_tx.send(create_connection_event(99)) else {
                assert_eq!("ok", "err");
                unreachable!()
            };

            assert!(matches!(
                receive_effect(&mut effect_rx).await,
                Some(Effect::FailCommand { command_id, .. }) if command_id == CommandId::new(99)
            ));
            let Ok(()) = event_tx.send(Event::Shutdown) else {
                assert_eq!("ok", "err");
                unreachable!()
            };
            let Ok(()) = handle.await else {
                assert_eq!("ok", "err");
                unreachable!()
            };
        })
        .await;
}

#[tokio_test]
async fn test_reactor_run_loop_handles_timeout() {
    let (reactor, event_tx, mut effect_rx) = create_idle_client_reactor();
    let local = LocalSet::new();

    local
        .run_until(async move {
            let handle = task::spawn_local(reactor.run());
            let Ok(()) = event_tx.send(create_connection_event(1)) else {
                assert_eq!("ok", "err");
                unreachable!()
            };

            assert!(matches!(
                receive_effect(&mut effect_rx).await,
                Some(Effect::SpawnConnection { .. })
            ));
            assert!(matches!(
                receive_effect(&mut effect_rx).await,
                Some(Effect::User { effects, .. }) if effects.iter().any(|effect| matches!(
                    effect,
                    UserEffect::EmitConnectionEvent {
                        event: ConnectionEvent::Closed { error },
                    } if error.termination == ConnectionTermination::IdleTimeout
                ))
            ));
            assert!(matches!(
                receive_effect(&mut effect_rx).await,
                Some(Effect::FailCommand { command_id, .. }) if command_id == CommandId::new(1)
            ));

            let Ok(()) = event_tx.send(Event::Shutdown) else {
                assert_eq!("ok", "err");
                unreachable!()
            };
            let Ok(()) = handle.await else {
                assert_eq!("ok", "err");
                unreachable!()
            };
        })
        .await;
}

#[tokio_test]
async fn test_reactor_run_loop_processes_multiple_datagrams() {
    let (reactor, event_tx, mut effect_rx) = create_test_reactor();
    let local = LocalSet::new();
    let Some(bound_socket) = reactor.sockets.first() else {
        assert_eq!("some", "none");
        unreachable!()
    };
    let Ok(address) = bound_socket.socket.local_addr() else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(sender) = TokioUdpSocket::bind("127.0.0.1:0").await else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let datagram = create_unsupported_version_datagram();
    let mut buffer = [0u8; 1200];
    let mut responses = 0;

    local
        .run_until(async move {
            let handle = task::spawn_local(reactor.run());
            for _ in 0..3 {
                let Ok(_) = sender.send_to(&datagram, address).await else {
                    assert_eq!("ok", "err");
                    unreachable!()
                };
            }
            wait_until(|| {
                while sender.try_recv_from(&mut buffer).is_ok() {
                    responses += 1;
                }
                responses == 3
            })
            .await;
            let Ok(()) = event_tx.send(Event::Shutdown) else {
                assert_eq!("ok", "err");
                unreachable!()
            };
            let Ok(()) = handle.await else {
                assert_eq!("ok", "err");
                unreachable!()
            };
        })
        .await;

    assert!(receive_effect(&mut effect_rx).await.is_none());
}

#[tokio_test]
async fn test_reactor_run_loop_terminates_on_shutdown() {
    let (reactor, event_tx, mut effect_rx) = create_test_reactor();
    let local = LocalSet::new();

    local
        .run_until(async move {
            let handle = task::spawn_local(reactor.run());
            let Ok(()) = event_tx.send(Event::Shutdown) else {
                assert_eq!("ok", "err");
                unreachable!()
            };
            let Ok(()) = handle.await else {
                assert_eq!("ok", "err");
                unreachable!()
            };
        })
        .await;

    assert!(receive_effect(&mut effect_rx).await.is_none());
}

#[tokio_test]
async fn test_reactor_run_loop_terminates_when_event_channel_closes() {
    let (reactor, event_tx, mut effect_rx) = create_client_reactor();
    let local = LocalSet::new();

    local
        .run_until(async move {
            let handle = task::spawn_local(reactor.run());
            let Ok(()) = event_tx.send(create_connection_event(1)) else {
                assert_eq!("ok", "err");
                unreachable!()
            };
            assert!(matches!(
                receive_effect(&mut effect_rx).await,
                Some(Effect::SpawnConnection { .. })
            ));

            drop(event_tx);

            assert!(matches!(handle.await, Ok(())));
            assert!(receive_effect(&mut effect_rx).await.is_none());
        })
        .await;
}

#[tokio_test]
async fn test_reactor_run_loop_user_event_reports_command_completed() {
    let (reactor, event_tx, mut effect_rx) = create_client_reactor();
    let local = LocalSet::new();

    local
        .run_until(async move {
            let handle = task::spawn_local(reactor.run());
            let Ok(()) = event_tx.send(create_connection_event(1)) else {
                assert_eq!("ok", "err");
                unreachable!()
            };
            let Some(Effect::SpawnConnection {
                handle: connection_handle,
            }) = receive_effect(&mut effect_rx).await
            else {
                assert_eq!("some", "none");
                unreachable!()
            };

            let Ok(()) = event_tx.send(Event::User {
                event: UserEvent::GetConnectionDiagnostics {
                    command_id: CommandId::new(100),
                },
                handle: connection_handle,
            }) else {
                assert_eq!("ok", "err");
                unreachable!()
            };

            assert!(matches!(
                receive_effect(&mut effect_rx).await,
                Some(Effect::User {
                    effects,
                    handle: effect_handle,
                }) if effect_handle == connection_handle
                    && effects.iter().any(|effect| matches!(
                        effect,
                        UserEffect::CompleteCommand { command_id, .. }
                            if *command_id == CommandId::new(100)
                    ))
            ));
            let Ok(()) = event_tx.send(Event::Shutdown) else {
                assert_eq!("ok", "err");
                unreachable!()
            };
            let Ok(()) = handle.await else {
                assert_eq!("ok", "err");
                unreachable!()
            };
        })
        .await;
}

#[tokio_test]
async fn test_receive_datagrams_empty_datagram_counts_toward_limit() {
    let (mut reactor, _event_tx, _effect_rx) = create_test_reactor();
    let Some(bound_socket) = reactor.sockets.first() else {
        assert_eq!("some", "none");
        unreachable!()
    };
    let Ok(address) = bound_socket.socket.local_addr() else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let (sender, _) = bind_socket();
    let mut buffer = [0u8; 1200];
    for _ in 0..UDP_POLL_DATAGRAMS {
        let Ok(_) = sender.send_to(&[], address) else {
            assert_eq!("ok", "err");
            unreachable!()
        };
    }
    let Ok(_) = sender.send_to(&create_unsupported_version_datagram(), address) else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    wait_until_readable(&reactor).await;

    reactor.receive_datagrams().await;

    assert!(matches!(
        sender.recv_from(&mut buffer),
        Err(e) if e.kind() == ErrorKind::WouldBlock
    ));

    wait_until_readable(&reactor).await;
    reactor.receive_datagrams().await;

    wait_until(|| {
        matches!(
            sender.recv_from(&mut buffer),
            Ok((_, remote_address)) if remote_address == address
        )
    })
    .await;
    assert!(reactor.endpoint.poll_effect().is_none());
}

#[rstest]
#[cfg_attr(not(windows), case(UdpEcnCodepoint::Ce))]
#[case(UdpEcnCodepoint::Ect0)]
#[case(UdpEcnCodepoint::Ect1)]
#[tokio::test]
async fn test_receive_datagrams_with_ecn_codepoint_forwards_datagram(#[case] ecn: UdpEcnCodepoint) {
    let (mut reactor, _event_tx, _effect_rx) = create_test_reactor();
    let Some(bound_socket) = reactor.sockets.first() else {
        assert_eq!("some", "none");
        unreachable!()
    };
    let Ok(address) = bound_socket.socket.local_addr() else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let (sender, state) = bind_socket();
    let datagram = create_unsupported_version_datagram();
    let transmit = UdpTransmit {
        destination: address,
        ecn: Some(ecn),
        contents: &datagram,
        segment_size: None,
        src_ip: None,
    };
    let mut buffer = [0u8; 1200];
    let Ok(()) = state.try_send((&sender).into(), &transmit) else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    wait_until_readable(&reactor).await;

    reactor.receive_datagrams().await;

    wait_until(|| {
        matches!(
            sender.recv_from(&mut buffer),
            Ok((_, remote_address)) if remote_address == address
        )
    })
    .await;
    assert!(reactor.endpoint.poll_effect().is_none());
}

#[tokio_test]
async fn test_send_transmit_beyond_workspace_skipped() {
    let (reactor, _event_tx, _effect_rx) = create_test_reactor();
    let transmit = Transmit {
        destination: create_dummy_socket_address(),
        ecn: None,
        segment_size: None,
        size: 10,
        source_ip: None,
    };

    reactor.send_transmit(&transmit).await;

    assert!(reactor.endpoint.transmit_workspace().is_empty());
}

#[tokio_test]
async fn test_send_transmit_executes_safely() {
    let (reactor, _event_tx, effect_rx) = create_test_reactor();
    let transmit = Transmit {
        destination: create_dummy_socket_address(),
        ecn: None,
        segment_size: None,
        size: 0,
        source_ip: None,
    };

    reactor.send_transmit(&transmit).await;

    assert!(effect_rx.is_empty());
}

#[rstest]
#[cfg_attr(not(windows), case(EcnCodepoint::Ce))]
#[case(EcnCodepoint::Ect0)]
#[case(EcnCodepoint::Ect1)]
#[tokio::test]
async fn test_send_transmit_with_ecn_codepoint_sends_datagram(#[case] ecn: EcnCodepoint) {
    let (mut reactor, _event_tx, _effect_rx) = create_client_reactor();
    let now = Instant::now();
    reactor
        .endpoint
        .handle_event(create_connection_event(1), now);
    let Some(mut transmit) = reactor.endpoint.poll_transmit(1, now) else {
        assert_eq!("some", "none");
        unreachable!()
    };
    let (receiver, _) = bind_socket();
    let Ok(address) = receiver.local_addr() else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let mut buffer = [0u8; 1500];

    transmit.destination = address;
    transmit.ecn = Some(ecn);
    reactor.send_transmit(&transmit).await;

    wait_until(|| {
        matches!(
            receiver.recv_from(&mut buffer),
            Ok((length, _)) if length == transmit.size
        )
    })
    .await;
}

#[tokio_test]
async fn test_send_transmit_with_unsendable_destination_skipped() {
    let (mut reactor, _event_tx, effect_rx) = create_client_reactor();
    let now = Instant::now();
    reactor
        .endpoint
        .handle_event(create_connection_event(1), now);
    let Some(mut transmit) = reactor.endpoint.poll_transmit(usize::MAX, now) else {
        assert_eq!("some", "none");
        unreachable!()
    };

    transmit.destination = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0);
    reactor.send_transmit(&transmit).await;

    assert!(effect_rx.is_empty());
}

#[tokio_test]
async fn test_send_transmit_without_matching_socket_skipped() {
    let (mut reactor, _event_tx, effect_rx) = create_client_reactor();
    let now = Instant::now();
    reactor
        .endpoint
        .handle_event(create_connection_event(1), now);
    let Some(mut transmit) = reactor.endpoint.poll_transmit(usize::MAX, now) else {
        assert_eq!("some", "none");
        unreachable!()
    };

    transmit.destination = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 443);
    reactor.send_transmit(&transmit).await;

    assert!(effect_rx.is_empty());
}

#[tokio_test]
async fn test_server_binds_given_addresses() {
    let channels = Channels::new();
    let addresses = [SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0)];

    let result = Reactor::server(
        channels.event_rx,
        &ProtocolConfiguration::default(),
        &EarlyEventConfiguration::default(),
        &Configuration::default(),
        &mock_server_configuration(),
        &addresses,
        channels.effect_tx,
    );

    let Ok(reactor) = result else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    assert!(matches!(
        reactor.local_addresses(),
        [address] if address.ip() == Ipv4Addr::LOCALHOST && address.port() != 0
    ));
}

#[tokio_test]
async fn test_server_with_invalid_configuration_returns_error() {
    let channels = Channels::new();
    let mut server_configuration = mock_server_configuration();
    server_configuration.set_client_certificate_verification(
        ClientCertificateVerification::Required(vec![vec![0; 3]]),
    );
    let addresses = [SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0)];

    let result = Reactor::server(
        channels.event_rx,
        &ProtocolConfiguration::default(),
        &EarlyEventConfiguration::default(),
        &Configuration::default(),
        &server_configuration,
        &addresses,
        channels.effect_tx,
    );

    assert!(matches!(result, Err(e) if e.kind() == ErrorKind::InvalidData));
}

#[tokio_test]
async fn test_server_without_addresses_returns_error() {
    let channels = Channels::new();

    let result = Reactor::server(
        channels.event_rx,
        &ProtocolConfiguration::default(),
        &EarlyEventConfiguration::default(),
        &Configuration::default(),
        &mock_server_configuration(),
        &[],
        channels.effect_tx,
    );

    assert!(matches!(result, Err(e) if e.kind() == ErrorKind::InvalidInput));
}
