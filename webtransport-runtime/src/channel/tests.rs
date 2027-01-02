//! Unit tests for the `crate::channel` module.

use webtransport_transport::{ConnectionHandle, Effect, Event};

use super::*;

#[test]
fn test_channels_creation_and_messaging() {
    let mut channels = Channels::new();
    let event = Event::Shutdown;
    let effect = Effect::SpawnConnection {
        handle: ConnectionHandle::new(1),
    };

    let Ok(()) = channels.event_tx.send(event) else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(received_event) = channels.event_rx.try_recv() else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(()) = channels.effect_tx.send(effect) else {
        assert_eq!("ok", "err");
        unreachable!()
    };
    let Ok(received_effect) = channels.effect_rx.try_recv() else {
        assert_eq!("ok", "err");
        unreachable!()
    };

    assert!(matches!(received_event, Event::Shutdown));
    assert!(matches!(
        received_effect,
        Effect::SpawnConnection { handle } if handle == ConnectionHandle::new(1)
    ));
}

#[test]
fn test_channels_default_creates_open_channels() {
    let channels = Channels::default();

    assert!(!channels.event_tx.is_closed());
    assert!(!channels.effect_tx.is_closed());
    assert!(channels.event_rx.is_empty());
    assert!(channels.effect_rx.is_empty());
}

#[test]
fn test_channels_dropped_sender_closes_receiver() {
    let Channels {
        mut effect_rx,
        effect_tx,
        mut event_rx,
        event_tx,
    } = Channels::new();

    drop(effect_tx);
    drop(event_tx);

    assert!(effect_rx.blocking_recv().is_none());
    assert!(event_rx.blocking_recv().is_none());
}
