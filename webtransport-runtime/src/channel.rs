//! Runtime channels.

use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};
use webtransport_transport::{Effect, Event};

/// Receiving end of the effect channel.
pub type EffectRx = UnboundedReceiver<Effect>;
/// Sending end of the effect channel.
pub type EffectTx = UnboundedSender<Effect>;
/// Receiving end of the event channel.
pub type EventRx = UnboundedReceiver<Event>;
/// Sending end of the event channel.
pub type EventTx = UnboundedSender<Event>;

/// Channels between a reactor and its owner.
#[derive(Debug)]
pub struct Channels {
    /// End the owner receives effects from.
    pub effect_rx: EffectRx,
    /// End the reactor sends effects to.
    pub effect_tx: EffectTx,
    /// End the reactor receives events from.
    pub event_rx: EventRx,
    /// End the owner sends events to.
    pub event_tx: EventTx,
}

impl Channels {
    /// Creates the channels.
    pub fn new() -> Self {
        let (effect_tx, effect_rx) = mpsc::unbounded_channel();
        let (event_tx, event_rx) = mpsc::unbounded_channel();

        Self {
            effect_rx,
            effect_tx,
            event_rx,
            event_tx,
        }
    }
}

impl Default for Channels {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests;
