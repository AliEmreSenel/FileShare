//! Daemon TOML configuration and `config.get` / `config.set` IPC handler.

use fileshare_core::{engine::NodeConfig, store::write_atomic};
use fileshare_ipc::{BlipInteropLevel, ConfigHandler, IpcError, Result};
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::Duration,
};

/// The project's public rendezvous/relay server, used unless configured otherwise.
pub const DEFAULT_RENDEZVOUS_SERVER: &str = "wss://fs.myc.li/v2/ws";
/// STUN service of the default server.
pub const DEFAULT_STUN_SERVER: &str = "fs.myc.li:3478";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
#[derive(Default)]
pub struct DaemonConfig {
    pub node: NodeSection,
    pub ipc: IpcSection,
    pub transports: TransportsSection,
    pub discovery: DiscoverySection,
    pub mailbox: MailboxSection,
    pub relay: RelaySection,
    pub bluetooth: BluetoothSection,
    pub logging: LoggingSection,
}

/// File transfer with any device over Bluetooth (OBEX Object Push).
/// Sending needs no switch; finding FileShare devices over Bluetooth LE is
/// `discovery.bluetooth`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct BluetoothSection {
    /// Take files other devices send over Bluetooth, as offers to accept.
    pub receive: bool,
}

/// Peer relays: using other people's relays, and serving as one.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct RelaySection {
    /// Relay passes (`fsrp1.…`), presented to relays that trust their
    /// issuer. Managed with `fsh relay pass add/remove`.
    pub passes: Vec<String>,
    /// Peer relays to stay reachable through, as
    /// `ws://host:port[/v2/ws]#<relay id>` (the id pins the relay's key).
    pub use_relays: Vec<String>,
    /// Look for relays in the public DHT directory that accept this device
    /// (open ones, or ones trusting an issuer of our passes).
    pub find_relays: bool,
    /// Preferred relay URLs or keys (`relay.star`).
    pub starred_relays: Vec<String>,
    /// Operator relay group names to subscribe to when discovering relays.
    pub relay_groups: Vec<String>,
    /// Most relays to use from the directory.
    pub max_relays: usize,
    /// Serve as a relay for other peers: "off", "auto" (only when the
    /// rendezvous server can reach us at `listen`), or "on".
    pub serve: RelayServe,
    /// WebSocket listener for serving.
    pub listen: std::net::SocketAddr,
    /// Public URL to advertise, e.g. "ws://relay.example.org:7480/v2/ws".
    /// Default: our public IP as seen by the rendezvous server.
    pub public_url: Option<String>,
    /// Announce our relay in the public DHT directory so anyone can find it.
    pub advertise: bool,
    /// Who may use our relay and how much: the `[rendezvous.relay]` table of
    /// the server config. Default: only peers holding a pass we issued.
    pub policy: toml::Table,
    /// Per-peer default relay bandwidth (bytes/s) and channels when serving.
    pub bytes_per_sec: u64,
    pub max_channels: usize,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RelayServe {
    #[default]
    Off,
    Auto,
    On,
}

impl Default for RelaySection {
    fn default() -> Self {
        let mut policy = toml::Table::new();
        policy.insert("access".into(), "pass".into());
        policy.insert(
            "trusted_issuers".into(),
            toml::Value::Array(vec!["self".into()]),
        );
        policy.insert("global_bytes_per_sec".into(), toml::Value::Integer(4 << 20));
        Self {
            passes: Vec::new(),
            use_relays: Vec::new(),
            find_relays: false,
            starred_relays: Vec::new(),
            relay_groups: Vec::new(),
            max_relays: 2,
            serve: RelayServe::Off,
            listen: std::net::SocketAddr::from(([0, 0, 0, 0], 7480)),
            public_url: None,
            advertise: true,
            policy,
            bytes_per_sec: 2 << 20,
            max_channels: 8,
        }
    }
}

/// Offline delivery of tiny transfers through the rendezvous servers'
/// mailboxes. Boxes are sealed end to end to the recipient's device key.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct MailboxSection {
    /// Opt-in: fetch our mailbox and seal small offers to offline peers.
    pub enabled: bool,
    /// Largest sealed box we send or accept (servers may allow less).
    pub max_bytes: usize,
    /// Seal an offer once its peer has been unreachable this long.
    pub offline_after_secs: u64,
    pub poll_secs: u64,
    pub ttl_secs: u64,
}

impl Default for MailboxSection {
    fn default() -> Self {
        Self {
            enabled: false,
            max_bytes: 1024 * 1024,
            offline_after_secs: 30,
            poll_secs: 60,
            ttl_secs: 7 * 24 * 3600,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct NodeSection {
    pub display_name: Option<String>,
    pub state_dir: Option<PathBuf>,
    pub download_dir: Option<PathBuf>,
    pub chunk_size: u32,
    pub max_inflight: usize,
    pub keep_partial_on_cancel: bool,
    pub max_sessions_per_peer: usize,
    pub advertise_addresses: Vec<String>,
    pub compress: bool,
    pub dedup: bool,
    pub chunking: fileshare_core::engine::ChunkingMode,
    /// App-wide speed limits in bytes per second (all devices, all
    /// transfers, all identities); unset means unlimited.
    pub upload_limit: Option<u64>,
    pub download_limit: Option<u64>,
    /// Hold transfers while the network is metered (mobile data, a
    /// phone's hotspot); each transfer can still be allowed to continue.
    pub pause_on_metered: bool,
    /// Whether the network counts as metered: "auto" (ask the system),
    /// "always" or "never".
    pub metered: crate::metered::MeteredMode,
    /// Show incoming offers as notifications with Accept and Decline
    /// (Linux; elsewhere the app shows them).
    pub notify_offers: bool,
    /// Show the progress and results of transfers as notifications (Linux;
    /// elsewhere the app shows the results).
    pub notify_transfers: bool,
}

impl Default for NodeSection {
    fn default() -> Self {
        Self {
            display_name: fileshare_ipc::hostname(),
            state_dir: None,
            download_dir: None,
            chunk_size: 256 * 1024,
            max_inflight: 64,
            keep_partial_on_cancel: false,
            max_sessions_per_peer: 4,
            advertise_addresses: Vec::new(),
            compress: true,
            dedup: true,
            chunking: fileshare_core::engine::ChunkingMode::Fixed,
            upload_limit: None,
            download_limit: None,
            pause_on_metered: true,
            metered: crate::metered::MeteredMode::Auto,
            notify_offers: true,
            notify_transfers: true,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct IpcSection {
    pub socket_path: Option<PathBuf>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct TransportsSection {
    pub tcp: bool,
    pub tcp_bind: String,
    pub quic: bool,
    pub quic_bind: String,
    pub relay: bool,
    /// NAT traversal (STUN + hole punching + optional TURN) over QUIC,
    /// signalled through the configured rendezvous servers. Needs `quic`.
    pub ice: bool,
    /// `host:port` STUN servers used by ICE (UDP).
    pub stun_servers: Vec<String>,
    /// Static TURN credentials used by ICE as a last resort.
    pub turn_servers: Vec<TurnServerEntry>,
    /// Opt-in high-port spraying against symmetric NATs.
    pub allow_port_spray: bool,
    pub webrtc: bool,
    pub blip: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TurnServerEntry {
    /// `host:port` of a UDP TURN server.
    pub server: String,
    pub username: String,
    pub password: String,
}

impl Default for TransportsSection {
    fn default() -> Self {
        Self {
            tcp: true,
            tcp_bind: "0.0.0.0:0".to_string(),
            quic: false,
            quic_bind: "0.0.0.0:0".to_string(),
            relay: true,
            ice: false,
            stun_servers: vec![
                DEFAULT_STUN_SERVER.to_string(),
                "stun.l.google.com:19302".to_string(),
                "stun.cloudflare.com:3478".to_string(),
            ],
            turn_servers: Vec::new(),
            allow_port_spray: false,
            webrtc: false,
            blip: false,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct DiscoverySection {
    pub lan: bool,
    pub rendezvous: bool,
    pub rendezvous_servers: Vec<String>,
    pub mainline: bool,
    pub kad: bool,
    pub nostr: bool,
    pub nostr_relays: Vec<String>,
    pub blip: bool,
    pub blip_level: BlipLevel,
    /// Be visible to, and find, FileShare devices nearby over Bluetooth LE.
    /// Anyone nearby can read the device's name and key, as on the LAN.
    pub bluetooth: bool,
    /// Optional custom Blip API origin (defaults to production Blip origin).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blip_origin: Option<String>,
    /// Optional PEM root certificate path for custom Blip API origins (tests).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blip_ca_cert: Option<PathBuf>,
    /// Per-backend tuning (`[discovery.backends.lan]`, `.mainline`, `.kad`,
    /// `.nostr`), passed through to the discovery crate. The booleans above
    /// decide which backends run.
    #[serde(skip_serializing_if = "toml::Table::is_empty")]
    pub backends: toml::Table,
}

impl Default for DiscoverySection {
    fn default() -> Self {
        Self {
            lan: true,
            rendezvous: true,
            rendezvous_servers: vec![DEFAULT_RENDEZVOUS_SERVER.to_string()],
            mainline: false,
            kad: false,
            nostr: false,
            nostr_relays: Vec::new(),
            blip: false,
            blip_level: BlipLevel::Off,
            bluetooth: true,
            blip_origin: None,
            blip_ca_cert: None,
            backends: toml::Table::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BlipLevel {
    Off,
    Signaling,
    Full,
}

impl From<BlipLevel> for BlipInteropLevel {
    fn from(v: BlipLevel) -> Self {
        match v {
            BlipLevel::Off => Self::Off,
            BlipLevel::Signaling => Self::Signaling,
            BlipLevel::Full => Self::Full,
        }
    }
}

impl From<BlipInteropLevel> for BlipLevel {
    fn from(v: BlipInteropLevel) -> Self {
        match v {
            BlipInteropLevel::Off => Self::Off,
            BlipInteropLevel::Signaling => Self::Signaling,
            BlipInteropLevel::Full => Self::Full,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct LoggingSection {
    pub level: String,
    pub log_dir: Option<PathBuf>,
}

impl Default for LoggingSection {
    fn default() -> Self {
        Self {
            level: "info".to_string(),
            log_dir: None,
        }
    }
}

/// Default OS config file path (`<config_dir>/fileshare/daemon.toml`).
pub fn default_config_path() -> PathBuf {
    let base = if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        let p = PathBuf::from(xdg);
        if !p.as_os_str().is_empty() {
            p
        } else {
            fallback_config_base()
        }
    } else {
        fallback_config_base()
    };
    base.join("fileshare").join("daemon.toml")
}

fn fallback_config_base() -> PathBuf {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    if cfg!(target_os = "macos") {
        home.join("Library/Application Support")
    } else if cfg!(windows) {
        std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .unwrap_or(home)
    } else {
        home.join(".config")
    }
}

impl DaemonConfig {
    pub fn load_or_default(path: &Path) -> Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(raw) => toml::from_str::<DaemonConfig>(&raw)
                .map_err(|e| IpcError::Protocol(format!("invalid config {}: {e}", path.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(IpcError::Io(e)),
        }
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let raw = toml::to_string_pretty(self)
            .map_err(|e| IpcError::Protocol(format!("failed to serialize config: {e}")))?;
        write_atomic(path, raw.as_bytes()).map_err(IpcError::from)
    }

    pub fn resolve_dirs(&self) -> (PathBuf, PathBuf) {
        let (def_state, def_dl) = fileshare_core::engine::default_dirs("fileshare");
        let state = self.node.state_dir.clone().unwrap_or(def_state);
        let download = self.node.download_dir.clone().unwrap_or(def_dl);
        (state, download)
    }

    pub fn to_node_config(&self) -> NodeConfig {
        let (state_dir, download_dir) = self.resolve_dirs();
        let mut nc = NodeConfig::new(state_dir, download_dir);
        nc.display_name = self.node.display_name.clone();
        nc.chunk_size = self.node.chunk_size.clamp(
            fileshare_core::manifest::MIN_CHUNK_SIZE,
            fileshare_core::manifest::MAX_CHUNK_SIZE,
        );
        nc.max_inflight = self.node.max_inflight.max(1);
        nc.keep_partial_on_cancel = self.node.keep_partial_on_cancel;
        nc.max_sessions_per_peer = self.node.max_sessions_per_peer.max(1);
        nc.compress = self.node.compress;
        nc.dedup = self.node.dedup;
        nc.chunking = self.node.chunking;
        nc.request_timeout = Duration::from_secs(20);
        nc.limits = self.rate_limits();
        nc.pause_on_metered = self.pause_on_metered();
        nc.interfaces = crate::metered::interfaces;
        nc
    }

    fn pause_on_metered(&self) -> bool {
        self.node.pause_on_metered && self.node.metered != crate::metered::MeteredMode::Never
    }

    pub fn rate_limits(&self) -> fileshare_core::store::RateLimits {
        fileshare_core::store::RateLimits {
            upload: self.node.upload_limit.filter(|&l| l > 0),
            download: self.node.download_limit.filter(|&l| l > 0),
        }
    }
}

/// IPC `config.get` / `config.set` handler backed by TOML `DaemonConfig`.
pub struct DaemonConfigHandler {
    cfg: Arc<RwLock<DaemonConfig>>,
    path: Option<PathBuf>,
    node: Option<fileshare_core::engine::Node>,
}

impl DaemonConfigHandler {
    pub fn new(cfg: Arc<RwLock<DaemonConfig>>, path: Option<PathBuf>) -> Self {
        Self {
            cfg,
            path,
            node: None,
        }
    }

    /// Apply settings that can change while running to this node (and so
    /// to every node sharing its policy).
    pub fn with_node(mut self, node: fileshare_core::engine::Node) -> Self {
        self.node = Some(node);
        self
    }
}

/// Push the settings a running node can take without a restart.
pub fn apply_live(cfg: &DaemonConfig, node: &fileshare_core::engine::Node) {
    node.set_rate_limits(cfg.rate_limits());
    node.set_pause_on_metered(cfg.pause_on_metered());
    match cfg.node.metered {
        crate::metered::MeteredMode::Always => node.set_metered(true),
        crate::metered::MeteredMode::Never => node.set_metered(false),
        // The watcher (see `spawn_metered_watch`) keeps this one current.
        crate::metered::MeteredMode::Auto => {}
    }
}

/// Follow the system's metered verdict (`node.metered = "auto"`), checking
/// every few seconds, until `shut` fires.
pub fn spawn_metered_watch(
    cfg: Arc<RwLock<DaemonConfig>>,
    node: fileshare_core::engine::Node,
    mut shut: tokio::sync::watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        loop {
            let mode = cfg.read().unwrap().node.metered;
            let metered = tokio::task::spawn_blocking(move || crate::metered::is_metered(mode))
                .await
                .unwrap_or(false);
            if metered != node.is_metered() {
                tracing::info!(metered, "network metered state changed");
            }
            node.set_metered(metered);
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                _ = shut.changed() => return,
            }
        }
    });
}

impl ConfigHandler for DaemonConfigHandler {
    fn get(&self, key: Option<&str>) -> Result<serde_json::Value> {
        let guard = self.cfg.read().unwrap();
        let val = serde_json::to_value(&*guard)?;
        match key {
            None => Ok(val),
            Some(k) => {
                let mut cur = &val;
                for part in k.split('.') {
                    cur = cur
                        .get(part)
                        .ok_or_else(|| IpcError::NotFound(format!("unknown config key {k:?}")))?;
                }
                Ok(serde_json::json!({ k: cur.clone() }))
            }
        }
    }

    fn set(&self, key: &str, value: serde_json::Value) -> Result<serde_json::Value> {
        let mut guard = self.cfg.write().unwrap();
        let mut root = serde_json::to_value(&*guard)?;

        let parts: Vec<&str> = key.split('.').collect();
        if parts.is_empty() || parts.iter().any(|p| p.is_empty()) {
            return Err(IpcError::InvalidParams(format!(
                "invalid config key {key:?}"
            )));
        }

        let mut target = &mut root;
        for part in &parts[..parts.len() - 1] {
            target = target
                .get_mut(*part)
                .ok_or_else(|| IpcError::NotFound(format!("unknown config section {part:?}")))?;
        }
        let last = parts[parts.len() - 1];
        let obj = target
            .as_object_mut()
            .ok_or_else(|| IpcError::InvalidParams(format!("cannot index into {key:?}")))?;
        if !obj.contains_key(last) {
            return Err(IpcError::NotFound(format!("unknown config key {key:?}")));
        }
        obj.insert(last.to_string(), value);

        let updated: DaemonConfig = serde_json::from_value(root)
            .map_err(|e| IpcError::InvalidParams(format!("invalid value for {key:?}: {e}")))?;

        if let Some(ref p) = self.path {
            updated.save(p)?;
        }
        *guard = updated;
        if let Some(node) = &self.node {
            apply_live(&guard, node);
        }
        Ok(serde_json::to_value(&*guard)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toml_roundtrip_and_config_handler() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("daemon.toml");
        let cfg = DaemonConfig::load_or_default(&cfg_path).unwrap();
        assert!(cfg.transports.tcp);
        assert!(!cfg.transports.quic);

        let shared = Arc::new(RwLock::new(cfg));
        let handler = DaemonConfigHandler::new(shared, Some(cfg_path.clone()));

        let all = handler.get(None).unwrap();
        assert_eq!(all["transports"]["tcp"], true);

        let updated = handler
            .set("node.display_name", serde_json::json!("Workstation"))
            .unwrap();
        assert_eq!(updated["node"]["display_name"], "Workstation");

        let reloaded = DaemonConfig::load_or_default(&cfg_path).unwrap();
        assert_eq!(reloaded.node.display_name.as_deref(), Some("Workstation"));

        assert!(handler
            .set("node.nonexistent", serde_json::json!(123))
            .is_err());
    }
}
