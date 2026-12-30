//! # fileshare-core
//!
//! The protocol core of FileShare v2. It is deliberately agnostic of *how*
//! bytes move, *how* peers are found and *which* cryptographic handshake is
//! used. Those are supplied by implementations of three traits:
//!
//! * [`transport::Transport`]: produces reliable, ordered byte streams
//!   ([`transport::Link`]) to and from [`transport::Address`]es. QUIC, TCP,
//!   WebSocket relays, WebRTC data channels, modules and the in-memory
//!   test transport all implement it.
//! * [`crypto::SecureSuite`]: turns a raw link into an authenticated,
//!   encrypted [`crypto::SecureChannel`] bound to a device
//!   [`id::PeerId`]. Noise XX (optionally PAKE-bound) ships in-tree.
//! * [`discovery::Discovery`]: publishes and looks up signed
//!   [`discovery::PeerRecord`]s (our server, LAN, DHTs, Nostr ...).
//!
//! On top of those, [`engine::Node`] runs the transfer protocol described in
//! `docs/PROTOCOL.md`: a receiver-driven pull of individually-verified
//! pieces, saved progress, and automatic resumption over any path after any
//! failure.
#![cfg_attr(kani, feature(allocator_api))]
#![cfg_attr(kani, recursion_limit = "4096")]

#[cfg(all(test, target_os = "linux"))]
extern crate self as fileshare_core;

/// Nothing is logged in a proof.
#[cfg(kani)]
extern crate self as tracing;
#[cfg(kani)]
macro_rules! nothing {
    ($($what:tt)*) => {
        ()
    };
}
#[cfg(kani)]
pub(crate) use {nothing as debug, nothing as error, nothing as info, nothing as warn};

pub mod cdc;
pub mod crypto;
pub mod discovery;
pub mod drives;
pub mod engine;
pub mod error;
pub mod hidden;
pub mod id;
pub mod interface;
pub mod manifest;
#[cfg(feature = "quic")]
pub mod quic;
pub mod retry;
pub mod store;
pub mod transport;
pub mod wire;

pub use error::{Error, Result};
pub use id::{Identity, PeerId, Purpose};

/// What's spoken on the wire. A change that others don't understand needs a new number.
pub const PROTOCOL_VERSION: u16 = 5;
/// The oldest one that's still understood: with a device that has any since, all works.
pub const PROTOCOL_OLDEST: u16 = 5;
