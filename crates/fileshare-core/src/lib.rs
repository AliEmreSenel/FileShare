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
//! `docs/PROTOCOL.md`: signed manifests, a receiver-driven pull of
//! individually-verified chunks, persisted progress bitmaps, and automatic
//! resumption over any path after any failure.

#[cfg(all(test, target_os = "linux"))]
extern crate self as fileshare_core;

pub mod cdc;
pub mod crypto;
pub mod discovery;
pub mod drives;
pub mod engine;
pub mod error;
pub mod id;
pub mod interface;
pub mod manifest;
#[cfg(feature = "quic")]
pub mod quic;
pub mod retry;
pub mod sealed;
pub mod store;
pub mod transport;
pub mod wire;

pub use error::{Error, Result};
pub use id::{Identity, PeerId};

/// Protocol version spoken on the wire. Bumped on incompatible changes.
pub const PROTOCOL_VERSION: u16 = 2;
/// Version of a manifest whose files are cut where their content says so, for
/// devices with FileShare 0.2 (they say `"cdc"`).
pub const PROTOCOL_VERSION_CDC: u16 = 3;
/// The same, with chunks whose lengths depend on the file's: see [`cdc`].
pub const PROTOCOL_VERSION_CUTS: u16 = 4;
/// What a device says in its Hello if it takes version 3.
pub const FEATURE_CDC: &str = "cdc";
/// And if it knows all that came with FileShare 0.3: version 4, `Several`, `Later`,
/// `Signal` and `Shares`.
pub const FEATURE_0_3: &str = "0.3";
