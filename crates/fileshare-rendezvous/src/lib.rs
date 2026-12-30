//! Rendezvous, signalling and relay protocol (`docs/RENDEZVOUS.md`).
//!
//! * [`proto`]: JSON control messages, binary relay frame codec, and [`proto::Limits`].
//! * [`server`]: transport-agnostic [`server::Hub`] and `axum` WebSocket handler.
//! * [`pool`]: [`pool::RelayPool`], one relay transport over many relays.
//! * [`pass`]: signed relay passes for relays that only serve some peers.
//! * [`open`]: connecting to a server, which a browser does in its own way.
//! * [`client`]: [`client::RendezvousClient`] implementing `Discovery`, `Transport`,
//!   signalling.

mod book;
#[cfg(not(target_os = "wasi"))]
mod channels;
pub mod client;
mod links;
pub mod open;
pub mod pass;
pub mod pool;
pub mod proto;
#[cfg(not(target_os = "wasi"))]
pub mod quic;
#[cfg(not(target_os = "wasi"))]
pub mod server;
