//! Rendezvous, signalling, relay and mailbox protocol (`docs/RENDEZVOUS.md`).
//!
//! * [`proto`]: JSON control messages, binary relay frame codec, and [`proto::Limits`].
//! * [`server`]: transport-agnostic [`server::Hub`] and `axum` WebSocket handler.
//! * [`pool`]: [`pool::RelayPool`], one relay transport over many relays.
//! * [`pass`]: signed relay passes for relays that only serve some peers.
//! * [`client`]: [`client::RendezvousClient`] implementing `Discovery`, `Transport`,
//!   signalling and mailbox APIs.

pub mod client;
pub mod pass;
pub mod pool;
pub mod proto;
pub mod quic;
pub mod server;
