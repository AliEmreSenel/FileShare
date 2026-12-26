//! One connection, whoever makes it: the `webrtc` crate, or the browser that
//! FileShare runs in.

use crate::signal::Ice;
use async_trait::async_trait;
use bytes::Bytes;
use fileshare_core::Result;

pub const LABEL: &str = "fileshare-v2";
/// The longest message either side sends or takes.
pub const PACKET: usize = 16 * 1024;

/// A connection with one data channel: [`LABEL`], with number 0 agreed on
/// beforehand, reliable and in order.
#[async_trait]
pub trait Peer: Send + Sync {
    /// Our side of it, with the ways to reach us that are found within
    /// [`crate::GATHER`]: an answer to `offer`, or an offer.
    async fn describe(&self, offer: Option<String>) -> Result<String>;
    /// The next way to reach us that's found after that, if there's one yet.
    async fn found(&self) -> Ice;
    async fn answered(&self, answer: String) -> Result<()>;
    /// Another way to reach the other side.
    async fn candidate(&self, ice: Ice) -> Result<()>;
    /// Wait until the channel is open. Whether it goes through a relay.
    async fn opened(&self) -> Result<bool>;
    /// Returns once there's room for more.
    async fn send(&self, packet: Bytes) -> Result<()>;
    /// Wait until all that was sent has arrived.
    async fn flushed(&self) -> Result<()>;
    /// The next message. `None` once the connection is over.
    async fn receive(&self) -> Result<Option<Bytes>>;
    async fn close(&self);
}

#[cfg(target_os = "wasi")]
pub(crate) use outside::make;
#[cfg(target_os = "wasi")]
pub use outside::{make_with, Maker};

/// In a browser, which makes connections itself.
#[cfg(target_os = "wasi")]
mod outside {
    use super::*;
    use crate::{Config, IceServer};
    use std::sync::{Arc, OnceLock};

    pub type Maker = fn(Vec<IceServer>) -> Result<Arc<dyn Peer>>;

    static MAKER: OnceLock<Maker> = OnceLock::new();

    /// What to make connections with, once and for all.
    pub fn make_with(maker: Maker) {
        let _ = MAKER.set(maker);
    }

    pub(crate) async fn make(_: &Config, servers: Vec<IceServer>) -> Result<Arc<dyn Peer>> {
        MAKER.get().expect("set at the start")(servers)
    }
}
