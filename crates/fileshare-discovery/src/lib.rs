//! Decentralised discovery backends for FileShare v2.
//!
//! Each backend implements [`fileshare_core::discovery::Discovery`] and is gated
//! behind its own cargo feature (all enabled by default) as well as a runtime
//! toggle in [`DiscoveryConfig`]:
//!
//! * `lan` — Zero-config LAN discovery via mDNS (`_fileshare._udp.local.`)
//!   with a rate-limited UDP multicast/broadcast beacon fallback (default port
//!   `53317`) and LAN nameplate pairing. On iOS, which reserves multicast
//!   for apps Apple grants an entitlement, it goes through Bonjour instead
//!   ([`dnssd`]; the `dnssd` feature uses the system's DNS-SD elsewhere).
//! * `mainline` — BitTorrent Mainline DHT (BEP-44 mutable items).
//! * `kad` — IPFS / `rust-libp2p` Kademlia DHT.
//! * `nostr` — Nostr relays (NIP-01 parameterized replaceable events).

pub mod common;
pub mod config;
pub use common::{
    RelayAnnouncement, SignedRelayAnnouncement, MAX_RELAY_URLS, RELAY_ANNOUNCE_TTL_SECS,
};

#[cfg(feature = "lan")]
pub mod dnssd;
#[cfg(feature = "kad")]
pub mod ipns;
#[cfg(feature = "kad")]
pub mod kad;
#[cfg(feature = "lan")]
pub mod lan;
#[cfg(feature = "mainline")]
pub mod mainline;
#[cfg(feature = "nostr")]
pub mod nostr;
#[cfg(feature = "mainline")]
pub mod relay_directory;

pub use config::{
    build, default_ipfs_bootstrap, default_mainline_bootstrap, default_nostr_relays,
    DiscoveryConfig, KadConfig, LanConfig, MainlineConfig, NostrConfig, DEFAULT_KAD_PROTOCOL,
    DEFAULT_LAN_BEACON_PORT, DEFAULT_LAN_MULTICAST_ADDR, DEFAULT_NOSTR_KIND,
};

#[cfg(feature = "kad")]
pub use kad::KadDiscovery;
#[cfg(feature = "lan")]
pub use lan::LanDiscovery;
#[cfg(feature = "mainline")]
pub use mainline::MainlineDiscovery;
#[cfg(feature = "nostr")]
pub use nostr::NostrDiscovery;
