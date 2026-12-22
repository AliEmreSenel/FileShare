//! Deterministic simulated packet network and chaos harness for FileShare.
//!
//! Built around:
//! - [`SimRng`]: seeded ChaCha8 RNG for reproducible chaos runs.
//! - [`SimNet`]: packet-level simulator running over Tokio's paused virtual time
//!   with multi-homed IPv4/IPv6 hosts, asymmetric link profiles, IID and
//!   Gilbert-Elliott bursty loss, duplication, reordering, corruption, truncation,
//!   MTU, bandwidth pacing, partitions, IP handovers, and VPN encapsulation.
//! - [`NatRouter`] / [`NatKind`]: full-cone, address-restricted,
//!   port-restricted, symmetric (random/sequential), hairpinning, mapping
//!   timeouts, CGNAT stacking, and UDP-blocking firewalls.
//! - [`SimUdpSocket`] + [`SimQuicTransport`]: real `quinn` (0.11) QUIC running
//!   over [`SimNet`].
//! - [`SimRelayServer`] + [`SimRelayTransport`]: simulated reliable relay over
//!   [`SimTcpStream`] (`PacketProto::Tcp`) with crash/restart support.
//! - [`MitmTransport`] & [`MaliciousServerPeer`]: byte-stream MITM, packet-level
//!   MITM, session replay, and manifest/hash/chunk substitution harness.

pub mod link;
pub mod mitm;
pub mod nat;
pub mod net;
pub mod quic;
pub mod relay;
pub mod rng;
pub mod socket;

pub use link::{LinkProfile, LossModel};
pub use mitm::{
    MaliciousAttack, MaliciousServerPeer, MitmController, MitmStats, MitmStreamPolicy,
    MitmTransport,
};
pub use nat::{FirewallPolicy, NatConfig, NatKind, NatRouter, PacketProto};
pub use net::{
    v4, v6, HostId, NetStats, PacketMitmConfig, SimInterface, SimNet, SocketId, VpnTunnel,
};
pub use quic::{SimQuicConfig, SimQuicTransport, ALPN_FILESHARE_V2};
pub use relay::{SimRelayServer, SimRelayTransport};
pub use rng::SimRng;
pub use socket::{SimQuicRuntime, SimTcpConfig, SimTcpListener, SimTcpStream, SimUdpSocket};
