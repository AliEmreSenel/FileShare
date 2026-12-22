//! # fileshare-core
//!
//! The protocol core of FileShare v2. It is deliberately agnostic of *how*
//! bytes move, *how* peers are found and *which* cryptographic handshake is
//! used. Those are supplied by implementations of three traits:
//!
//! * [`transport::Transport`]: produces reliable, ordered byte streams
//!   ([`transport::Link`]) to and from [`transport::Address`]es. QUIC, TCP,
//!   WebSocket relays, WebRTC data channels, Blip relays and the in-memory
//!   test transport all implement it.
//! * [`crypto::SecureSuite`]: turns a raw link into an authenticated,
//!   encrypted [`crypto::SecureChannel`] bound to a device
//!   [`id::PeerId`]. Noise XX (optionally PAKE-bound) ships in-tree.
//! * [`discovery::Discovery`]: publishes and looks up signed
//!   [`discovery::PeerRecord`]s (our server, LAN, DHTs, Nostr, Blip ...).
//!
//! On top of those, [`engine::Node`] runs the transfer protocol described in
//! `docs/PROTOCOL.md`: signed manifests, a receiver-driven pull of
//! individually-verified chunks, persisted progress bitmaps, and automatic
//! resumption over any path after any failure.

pub mod cdc;
pub mod crypto;
pub mod discovery;
pub mod engine;
pub mod error;
pub mod id;
pub mod interface;
pub mod manifest;
pub mod retry;
pub mod sealed;
pub mod store;
pub mod transport;
pub mod wire;

pub use error::{Error, Result};
pub use id::{Identity, PeerId};

/// Protocol version spoken on the wire. Bumped on incompatible changes.
pub const PROTOCOL_VERSION: u16 = 2;
/// Manifest version for Restic-style content-defined chunking (negotiated via `"cdc"`).
pub const PROTOCOL_VERSION_CDC: u16 = 3;
/// Feature string advertised in `Hello.features` for v3 CDC chunking.
pub const FEATURE_CDC: &str = "cdc";
