//! Shared-socket QUIC and NAT traversal for the FileShare protocol core.

pub mod candidate;
pub mod datagram;
pub mod ice;
pub mod quic;
pub mod stun;
pub mod turn;

#[cfg(feature = "port-mapping")]
pub mod port_mapping;

pub use ice::{IceConfig, IceTransport, Signaling, TurnSource};
pub use quic::QuicTransport;
