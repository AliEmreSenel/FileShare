//! Serde-serializable configuration and builder for all decentralised discovery backends.

use fileshare_core::{discovery::Discovery, Identity};
use serde::{Deserialize, Serialize};
use std::{path::PathBuf, sync::Arc};

/// Default UDP port for the LAN multicast/broadcast beacon fallback.
pub const DEFAULT_LAN_BEACON_PORT: u16 = 53317;
/// Default IPv4 multicast group for the LAN beacon fallback.
pub const DEFAULT_LAN_MULTICAST_ADDR: &str = "239.255.70.83";
/// Default Kademlia protocol name (IPFS Amino DHT).
pub const DEFAULT_KAD_PROTOCOL: &str = "/ipfs/kad/1.0.0";
/// Default Nostr kind in the parameterized replaceable range (30000..=39999).
pub const DEFAULT_NOSTR_KIND: u16 = 34250;

/// Top-level configuration for decentralised discovery backends.
///
/// Every backend can be toggled at runtime via its `enabled` flag and tuned
/// independently. All fields use `#[serde(default)]` so partial configs
/// deserialize cleanly.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DiscoveryConfig {
    pub lan: LanConfig,
    pub mainline: MainlineConfig,
    pub kad: KadConfig,
    pub nostr: NostrConfig,
}

/// Configuration for the zero-config LAN discovery backend (`mDNS` + UDP beacon fallback).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LanConfig {
    pub enabled: bool,
    /// Enable mDNS/DNS-SD (`_fileshare._udp.local.`).
    pub enable_mdns: bool,
    /// Enable the UDP multicast/broadcast beacon fallback.
    pub enable_beacon: bool,
    /// UDP port for the beacon fallback (default `53317`).
    pub beacon_port: u16,
    /// IPv4 multicast group for beacons (default `239.255.70.83`).
    pub multicast_addr: String,
    /// Also send limited IPv4 broadcast (`255.255.255.255`) beacons.
    pub broadcast: bool,
    /// Enable `IP_MULTICAST_LOOP` on the beacon socket (useful for same-host testing).
    pub multicast_loopback: bool,
    /// Periodic beacon announcement interval in seconds.
    pub announce_interval_secs: u64,
    /// Cache expiry for discovered LAN peers (`nearby()` and `lookup()`), in seconds.
    pub peer_ttl_secs: u64,
    /// Cache expiry for LAN nameplates, in seconds.
    pub nameplate_ttl_secs: u64,
    /// How long `lookup` / `lookup_nameplate` waits for an active query reply on cache miss.
    pub lookup_wait_ms: u64,
    /// Minimum interval between replies to incoming active queries (rate limiting).
    pub min_query_reply_interval_ms: u64,
    /// Maximum number of peers retained in the LAN cache.
    pub max_cached_peers: usize,
}

impl Default for LanConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            enable_mdns: true,
            enable_beacon: true,
            beacon_port: DEFAULT_LAN_BEACON_PORT,
            multicast_addr: DEFAULT_LAN_MULTICAST_ADDR.to_string(),
            broadcast: true,
            multicast_loopback: true,
            announce_interval_secs: 15,
            peer_ttl_secs: 60,
            nameplate_ttl_secs: 600,
            lookup_wait_ms: 350,
            min_query_reply_interval_ms: 500,
            max_cached_peers: 1024,
        }
    }
}

/// Configuration for the BitTorrent Mainline DHT (BEP-44) discovery backend.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MainlineConfig {
    pub enabled: bool,
    /// Bootstrap `host:port` list. An empty list disables bootstrapping (useful for isolated tests).
    pub bootstrap: Vec<String>,
    /// Where nodes are remembered, so that the next start doesn't depend on
    /// the few in `bootstrap`.
    #[serde(skip)]
    pub known_nodes: Option<PathBuf>,
    /// Optional local IPv4 address to bind the DHT UDP socket to.
    pub bind_address: Option<String>,
    /// Optional explicit UDP port for the DHT node.
    pub port: Option<u16>,
    /// Per-RPC UDP request timeout in seconds. There are always nodes that are
    /// gone, so every search takes at least this long to find nothing.
    pub request_timeout_secs: u64,
    /// Overall timeout for DHT `lookup` operations in seconds.
    pub lookup_timeout_secs: u64,
    /// Overall timeout for DHT `publish` operations in seconds. A BEP-44 put
    /// first walks to the closest nodes and then stores on each of them,
    /// which on the public DHT takes 10-20 s.
    pub publish_timeout_secs: u64,
    /// Periodic record refresh interval in seconds (`0` disables background refresh).
    pub refresh_interval_secs: u64,
}

impl Default for MainlineConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bootstrap: default_mainline_bootstrap(),
            known_nodes: None,
            bind_address: None,
            port: None,
            request_timeout_secs: 2,
            lookup_timeout_secs: 15,
            publish_timeout_secs: 60,
            refresh_interval_secs: 900,
        }
    }
}

/// Configuration for the IPFS / libp2p Kademlia discovery backend.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct KadConfig {
    pub enabled: bool,
    /// Kademlia stream protocol (defaults to `/ipfs/kad/1.0.0`).
    pub protocol_name: String,
    /// Multiaddr strings with `/p2p/<PeerId>` for bootstrapping.
    pub bootstrap_peers: Vec<String>,
    /// Optional listen multiaddrs (e.g. `"/ip4/127.0.0.1/tcp/0"`).
    pub listen_addrs: Vec<String>,
    /// Run Kademlia in server mode when true (or client mode when false).
    pub server_mode: bool,
    /// Interval in seconds for refreshing our published peer record (`0` disables).
    pub refresh_interval_secs: u64,
    /// Timeout in seconds for Kademlia queries.
    pub query_timeout_secs: u64,
    /// Maximum records held in the local Kademlia `MemoryStore`.
    pub max_records: usize,
    /// Maximum established connections on the swarm.
    pub max_connections: u32,
}

impl Default for KadConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            protocol_name: DEFAULT_KAD_PROTOCOL.to_string(),
            bootstrap_peers: default_ipfs_bootstrap(),
            listen_addrs: Vec::new(),
            server_mode: false,
            refresh_interval_secs: 900,
            query_timeout_secs: 15,
            max_records: 1024,
            max_connections: 64,
        }
    }
}

/// Configuration for the Nostr relay discovery backend (NIP-01 parameterized replaceable events).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NostrConfig {
    pub enabled: bool,
    /// Relay WebSocket URLs (`wss://...` or `ws://...`).
    pub relays: Vec<String>,
    /// Event kind in the `30000..=39999` parameterized replaceable range.
    pub kind: u16,
    /// WebSocket connection timeout in seconds.
    pub connect_timeout_secs: u64,
    /// Timeout for relay `OK` or `EOSE` responses in seconds.
    pub request_timeout_secs: u64,
    /// Minimum number of relays that must acknowledge `OK` for `publish` to succeed.
    pub publish_min_relays: usize,
    /// Maximum events accepted per relay during a single lookup.
    pub max_events_per_lookup: usize,
}

impl Default for NostrConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            relays: default_nostr_relays(),
            kind: DEFAULT_NOSTR_KIND,
            connect_timeout_secs: 5,
            request_timeout_secs: 8,
            publish_min_relays: 1,
            max_events_per_lookup: 16,
        }
    }
}

/// Default public BitTorrent Mainline DHT bootstrap nodes.
pub fn default_mainline_bootstrap() -> Vec<String> {
    vec![
        "router.bittorrent.com:6881".to_string(),
        "dht.transmissionbt.com:6881".to_string(),
        "router.utorrent.com:6881".to_string(),
        "dht.aelitis.com:6881".to_string(),
    ]
}

/// Default public IPFS Amino DHT bootstrap multiaddrs.
pub fn default_ipfs_bootstrap() -> Vec<String> {
    vec![
        "/ip4/104.131.131.82/tcp/4001/p2p/QmaCpDMGvV2BGHeYERUEnRQAwe3N8SzbUtfsmvsqQLuvuJ"
            .to_string(),
        "/ip4/104.131.131.82/udp/4001/quic-v1/p2p/QmaCpDMGvV2BGHeYERUEnRQAwe3N8SzbUtfsmvsqQLuvuJ"
            .to_string(),
        "/dnsaddr/bootstrap.libp2p.io/p2p/QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN"
            .to_string(),
        "/dnsaddr/bootstrap.libp2p.io/p2p/QmQCU2EcMqAqQPR2i9bChDtGNJchTbq5TbXJJ16u19uLTa"
            .to_string(),
        "/dnsaddr/bootstrap.libp2p.io/p2p/QmbLHAnMoJPWSCR5Zhtx6BHJX9KiKNN6tpvbUcqanj75Nb"
            .to_string(),
        "/dnsaddr/bootstrap.libp2p.io/p2p/QmcZf59bWwK5XFi76CZX8cbJ4BhTzzA3gU1ZjYZcYW3dwt"
            .to_string(),
        "/dnsaddr/va1.bootstrap.libp2p.io/p2p/12D3KooWKnDdG3iXw9eTFijk3EWSunZcFi54Zka4wmtqtt6rPxc8"
            .to_string(),
    ]
}

/// Default public Nostr relays.
pub fn default_nostr_relays() -> Vec<String> {
    vec![
        "wss://relay.damus.io".to_string(),
        "wss://nos.lol".to_string(),
        "wss://relay.primal.net".to_string(),
    ]
}

/// Instantiate all enabled discovery backends according to `config`.
///
/// Backends whose cargo feature is disabled or whose initialization fails log a
/// warning and are omitted so remaining backends continue operating.
pub fn build(config: &DiscoveryConfig, identity: &Identity) -> Vec<Arc<dyn Discovery>> {
    let _ = identity;
    #[allow(unused_mut)]
    let mut backends: Vec<Arc<dyn Discovery>> = Vec::new();

    if config.lan.enabled {
        #[cfg(feature = "lan")]
        {
            match crate::lan::LanDiscovery::new(config.lan.clone(), identity) {
                Ok(b) => backends.push(Arc::new(b)),
                Err(e) => tracing::warn!("failed to start lan discovery: {e}"),
            }
        }
        #[cfg(not(feature = "lan"))]
        tracing::warn!("lan discovery enabled in config, but 'lan' feature is disabled");
    }

    if config.mainline.enabled {
        #[cfg(feature = "mainline")]
        {
            match crate::mainline::MainlineDiscovery::new(config.mainline.clone(), identity) {
                Ok(b) => backends.push(Arc::new(b)),
                Err(e) => tracing::warn!("failed to start mainline discovery: {e}"),
            }
        }
        #[cfg(not(feature = "mainline"))]
        tracing::warn!("mainline discovery enabled in config, but 'mainline' feature is disabled");
    }

    if config.kad.enabled {
        #[cfg(feature = "kad")]
        {
            match crate::kad::KadDiscovery::new(config.kad.clone(), identity) {
                Ok(b) => backends.push(Arc::new(b)),
                Err(e) => tracing::warn!("failed to start kad discovery: {e}"),
            }
        }
        #[cfg(not(feature = "kad"))]
        tracing::warn!("kad discovery enabled in config, but 'kad' feature is disabled");
    }

    if config.nostr.enabled {
        #[cfg(feature = "nostr")]
        {
            match crate::nostr::NostrDiscovery::new(config.nostr.clone(), identity) {
                Ok(b) => backends.push(Arc::new(b)),
                Err(e) => tracing::warn!("failed to start nostr discovery: {e}"),
            }
        }
        #[cfg(not(feature = "nostr"))]
        tracing::warn!("nostr discovery enabled in config, but 'nostr' feature is disabled");
    }

    backends
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_serde_roundtrip_and_partial_defaults() {
        let partial = r#"{"lan":{"enabled":false,"beacon_port":54321},"nostr":{"kind":35000}}"#;
        let cfg: DiscoveryConfig = serde_json::from_str(partial).unwrap();
        assert!(!cfg.lan.enabled);
        assert_eq!(cfg.lan.beacon_port, 54321);
        assert_eq!(cfg.lan.multicast_addr, DEFAULT_LAN_MULTICAST_ADDR);
        assert!(cfg.mainline.enabled);
        assert!(cfg.kad.enabled);
        assert!(cfg.nostr.enabled);
        assert_eq!(cfg.nostr.kind, 35000);

        let full_json = serde_json::to_string(&cfg).unwrap();
        let roundtrip: DiscoveryConfig = serde_json::from_str(&full_json).unwrap();
        assert_eq!(cfg, roundtrip);
    }

    #[tokio::test]
    async fn build_respects_runtime_toggles() {
        let id = Identity::generate();
        let mut cfg = DiscoveryConfig::default();
        cfg.lan.enabled = false;
        cfg.mainline.enabled = false;
        cfg.kad.enabled = false;
        cfg.nostr.enabled = false;
        assert!(build(&cfg, &id).is_empty());

        cfg.nostr.enabled = true;
        cfg.nostr.relays = Vec::new();
        cfg.mainline.enabled = true;
        cfg.mainline.bootstrap = Vec::new();
        cfg.mainline.bind_address = Some("127.0.0.1".to_string());
        cfg.kad.enabled = true;
        cfg.kad.bootstrap_peers = Vec::new();

        let built = build(&cfg, &id);
        let names: Vec<&'static str> = built.iter().map(|b| b.name()).collect();
        #[cfg(feature = "mainline")]
        assert!(names.contains(&"mainline"));
        #[cfg(feature = "kad")]
        assert!(names.contains(&"kad"));
        #[cfg(feature = "nostr")]
        assert!(names.contains(&"nostr"));
        assert!(!names.contains(&"lan"));
    }
}
