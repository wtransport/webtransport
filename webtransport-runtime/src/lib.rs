//! An autonomous WebTransport runtime.

pub use crate::channel::{Channels, EffectRx, EffectTx, EventRx, EventTx};
pub use crate::reactor::Reactor;

mod channel;
mod reactor;
