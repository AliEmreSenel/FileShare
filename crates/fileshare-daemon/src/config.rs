//! Daemon TOML configuration and `config.get` / `config.set` IPC handler.

use fileshare_core::{
    engine::{
        change::{Zstd, ZSTD},
        NodeConfig,
    },
    store::write_atomic,
};
pub use fileshare_ipc::lock::default_config_path;
use fileshare_ipc::{ConfigHandler, IpcError, Result};
use serde::{Deserialize, Serialize};
use std::{
    net::SocketAddr,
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
    pub relay: RelaySection,
    pub bluetooth: BluetoothSection,
    pub modules: ModulesSection,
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

/// Added modules.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct ModulesSection {
    /// Look for newer versions once a day.
    pub update: bool,
}

impl Default for ModulesSection {
    fn default() -> Self {
        Self { update: true }
    }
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
    /// Use other people's relays that accept this device (open ones, or ones
    /// trusting an issuer of our passes) all the time, not only while none of
    /// the servers and relays in these settings can be reached: whoever runs
    /// one sees which devices use it. They're looked for in the public DHT
    /// directory, on the local network, among those of verified contacts, and
    /// on Nostr.
    pub find_relays: bool,
    /// Most relays to use from the directory.
    pub max_relays: usize,
    /// Serve as a relay for other peers: "off", "auto" (only when a server or
    /// relay can reach us at `listen`, or the router says so if there's none
    /// to ask), or "on".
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
        policy.insert("global_bytes_per_sec".into(), toml::Value::Integer(2 << 20));
        Self {
            passes: Vec::new(),
            use_relays: Vec::new(),
            find_relays: false,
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

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct NodeSection {
    pub display_name: Option<String>,
    pub state_dir: Option<PathBuf>,
    pub download_dir: Option<PathBuf>,
    pub max_inflight: usize,
    /// What comes in goes into a folder of its own, named by its id.
    pub folder_each: bool,
    pub max_sessions_per_peer: usize,
    pub advertise_addresses: Vec<String>,
    pub compress: bool,
    pub dedup: bool,
    /// Send to several people at once, who can pass on to each other what they have.
    pub groups: bool,
    /// App-wide speed limits in bytes per second (all devices, all
    /// transfers); unset means unlimited.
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
            max_inflight: 64,
            folder_each: false,
            max_sessions_per_peer: 4,
            advertise_addresses: Vec::new(),
            compress: true,
            dedup: true,
            groups: true,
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
    /// `0.0.0.0` is all addresses of this device, also those of IPv6.
    pub tcp_bind: String,
    pub quic: bool,
    pub quic_bind: String,
    pub relay: bool,
    /// NAT traversal (STUN + hole punching + optional TURN) over QUIC,
    /// signalled through the rendezvous servers in use. Needs `quic`.
    pub ice: bool,
    /// `host:port` STUN servers used by ICE (UDP).
    pub stun_servers: Vec<String>,
    /// Static TURN credentials used by ICE as a last resort.
    pub turn_servers: Vec<TurnServerEntry>,
    /// Opt-in high-port spraying against symmetric NATs.
    pub allow_port_spray: bool,
    /// Direct connections with web browsers. They're made through the
    /// rendezvous servers in use, and don't put any to use.
    pub webrtc: bool,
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
            quic: true,
            quic_bind: "0.0.0.0:0".to_string(),
            relay: true,
            ice: true,
            stun_servers: vec![
                DEFAULT_STUN_SERVER.to_string(),
                "stun.l.google.com:19302".to_string(),
                "stun.cloudflare.com:3478".to_string(),
            ],
            turn_servers: Vec::new(),
            allow_port_spray: false,
            webrtc: true,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct DiscoverySection {
    /// Strangers nearby see this device and what it's called, and can offer it
    /// files. Contacts always see it.
    pub discoverable: bool,
    pub lan: bool,
    pub rendezvous: bool,
    pub rendezvous_servers: Vec<String>,
    pub mainline: bool,
    pub kad: bool,
    pub nostr: bool,
    pub nostr_relays: Vec<String>,
    /// Find, and be found by, FileShare devices nearby over Bluetooth LE.
    pub bluetooth: bool,
    /// Per-backend tuning (`[discovery.backends.lan]`, `.mainline`, `.kad`,
    /// `.nostr`), passed through to the discovery crate. The booleans above
    /// decide which backends run.
    #[serde(skip_serializing_if = "toml::Table::is_empty")]
    pub backends: toml::Table,
}

impl Default for DiscoverySection {
    fn default() -> Self {
        Self {
            discoverable: false,
            lan: true,
            rendezvous: true,
            rendezvous_servers: vec![DEFAULT_RENDEZVOUS_SERVER.to_string()],
            mainline: true,
            kad: true,
            nostr: true,
            nostr_relays: Vec::new(),
            bluetooth: true,
            backends: toml::Table::new(),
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

/// Make `key` something it never is, so that it counts as changed.
fn unset(table: &mut toml::Table, key: &str) {
    let (key, rest) = key.split_once('.').unwrap_or((key, ""));
    let none = toml::Value::Table(toml::Table::new());
    match table.entry(key).or_insert(none.clone()) {
        toml::Value::Table(section) if !rest.is_empty() => unset(section, rest),
        // Of a whole section, what differs is known.
        toml::Value::Table(_) => {}
        value => *value = none,
    }
}

fn save_changes(path: &Path, before: &toml::Table, after: &toml::Table) -> Result<()> {
    // It may be a link to where someone keeps all of their settings.
    let path = std::fs::canonicalize(path).unwrap_or_else(|_| path.into());
    let old = match std::fs::read_to_string(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        old => old?,
    };
    let mut file: toml_edit::DocumentMut = old
        .parse()
        .map_err(|e| IpcError::Protocol(format!("invalid config {}: {e}", path.display())))?;
    put_changes(file.as_table_mut(), before, after);
    let new = file.to_string();
    if new != old {
        write_atomic(&path, new.as_bytes())?;
    }
    Ok(())
}

fn put_changes(file: &mut dyn toml_edit::TableLike, before: &toml::Table, after: &toml::Table) {
    for key in before.keys().filter(|key| !after.contains_key(*key)) {
        file.remove(key);
    }
    for (key, value) in after {
        let was = before.get(key);
        if was == Some(value) {
            continue;
        }
        if let toml::Value::Table(now) = value {
            let none = toml::Table::new();
            let was = was.and_then(|was| was.as_table()).unwrap_or(&none);
            let section = file.entry(key).or_insert(toml_edit::table());
            if let Some(section) = section.as_table_like_mut() {
                put_changes(section, was, now);
                continue;
            }
        }
        // Of a list, too, only what's changed.
        let texts = |list: &toml::Value| -> Option<Vec<String>> {
            let list = list.as_array()?.iter();
            list.map(|it| it.as_str().map(String::from)).collect()
        };
        let there = file.get_mut(key).and_then(|there| there.as_array_mut());
        if let (Some(now), Some(was), Some(there)) = (texts(value), was.and_then(texts), there) {
            let stays = |it: &String| now.contains(it) || !was.contains(it);
            there.retain(|it| it.as_str().is_none_or(|it| stays(&it.into())));
            for new in now.iter().filter(|it| !was.contains(it)) {
                there.push(new);
            }
            continue;
        }
        let new = value.to_string().parse::<toml_edit::Value>();
        let mut new = new.expect("it's how a value is written");
        // What's said about it behind it stays.
        if let Some(old) = file.get(key).and_then(|old| old.as_value()) {
            *new.decor_mut() = old.decor().clone();
        }
        file.insert(key, new.into());
    }
}

/// Older versions wrote all settings into the file as soon as one was changed, so most of what's there
/// is only what was usual then. What isn't any more goes, once: with `mailbox`, which only they knew.
fn without_old_defaults(path: &Path, raw: String) -> String {
    let Ok(mut file) = raw.parse::<toml_edit::DocumentMut>() else {
        return raw;
    };
    if file.remove("mailbox").is_none() {
        return raw;
    }
    for (section, key, old) in [
        (&["transports"][..], "quic", "false"),
        (&["transports"], "ice", "false"),
        (&["discovery"], "mainline", "false"),
        (&["discovery"], "kad", "false"),
        (&["discovery"], "nostr", "false"),
        (&["relay", "policy"], "global_bytes_per_sec", "4194304"),
    ] {
        let its = section.iter().try_fold(file.as_item_mut(), |at, part| {
            at.as_table_like_mut()?.get_mut(part)
        });
        let Some(its) = its.and_then(|its| its.as_table_like_mut()) else {
            continue;
        };
        let is = its.get(key).and_then(|it| it.as_value());
        if is.is_some_and(|it| it.to_string().trim() == old) {
            its.remove(key);
        }
    }
    let new = file.to_string();
    let path = std::fs::canonicalize(path).unwrap_or_else(|_| path.into());
    if let Err(e) = write_atomic(&path, new.as_bytes()) {
        tracing::warn!(
            "{} is still as an older version wrote it: {e}",
            path.display()
        );
    }
    new
}

impl DaemonConfig {
    pub fn load_or_default(path: &Path) -> Result<Self> {
        match std::fs::read_to_string(path).map(|raw| without_old_defaults(path, raw)) {
            Ok(raw) => toml::from_str::<DaemonConfig>(&raw)
                .map_err(|e| IpcError::Protocol(format!("invalid config {}: {e}", path.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(IpcError::Io(e)),
        }
    }

    /// Whether this one is on, as `node.compress`.
    pub fn is_on(&self, key: &str) -> bool {
        let all = serde_json::to_value(self).unwrap_or_default();
        value_of(&all, key).is_some_and(|v| *v == true)
    }

    /// Change the settings, and the file they're from. Only what's changed is
    /// written, and `key` in any case: the rest stays as it is there, edits
    /// made meanwhile and what other versions know included. What FileShare
    /// was started with (`--name`, say) and defaults never get in there.
    pub fn change<R>(
        shared: &RwLock<Self>,
        path: Option<&Path>,
        key: Option<&str>,
        change: impl FnOnce(&mut Self) -> Result<R>,
    ) -> Result<R> {
        let mut now = shared.write().unwrap();
        let mut new = now.clone();
        let done = change(&mut new)?;
        if let Some(path) = path {
            let table = |c: &Self| {
                toml::Table::try_from(c)
                    .map_err(|e| IpcError::Protocol(format!("failed to serialize config: {e}")))
            };
            let mut before = table(&now)?;
            if let Some(key) = key {
                unset(&mut before, key);
            }
            save_changes(path, &before, &table(&new)?)?;
        }
        *now = new;
        Ok(done)
    }

    pub fn resolve_dirs(&self) -> (PathBuf, PathBuf) {
        let (def_state, def_dl) = fileshare_core::engine::default_dirs("fileshare");
        let state = self.node.state_dir.clone().unwrap_or(def_state);
        let download = self.node.download_dir.clone().unwrap_or(def_dl);
        (state, download)
    }

    /// Where the app puts what its user picks, if it's not to be sent from where
    /// it is.
    pub fn picked_dir(&self) -> PathBuf {
        match cfg!(target_os = "wasi") {
            // Until the page is closed (`files.worker.ts`).
            true => "/picked".into(),
            false => self.resolve_dirs().0.join("picked"),
        }
    }

    pub fn to_node_config(&self) -> NodeConfig {
        let (state_dir, download_dir) = self.resolve_dirs();
        let mut nc = NodeConfig::new(state_dir, download_dir);
        nc.picked = Some(self.picked_dir());
        nc.display_name = self.node.display_name.clone();
        nc.max_inflight = self.node.max_inflight.max(1);
        nc.folder_each = self.node.folder_each;
        nc.max_sessions_per_peer = self.node.max_sessions_per_peer.max(1);
        nc.dedup = self.node.dedup;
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
    /// What FileShare was started with.
    began: serde_json::Value,
    path: Option<PathBuf>,
    node: Option<fileshare_core::engine::Node>,
}

impl DaemonConfigHandler {
    pub fn new(cfg: Arc<RwLock<DaemonConfig>>, path: Option<PathBuf>) -> Self {
        let began = from_the_start(&cfg.read().unwrap());
        Self {
            cfg,
            began,
            path,
            node: None,
        }
    }

    /// Apply settings that can change while running to this node.
    pub fn with_node(mut self, node: fileshare_core::engine::Node) -> Self {
        self.node = Some(node);
        self
    }
}

fn value_of<'a>(all: &'a serde_json::Value, key: &str) -> Option<&'a serde_json::Value> {
    key.split('.').try_fold(all, |at, part| at.get(part))
}

/// The settings that only count from the start: all but those someone looks at
/// again.
fn from_the_start(cfg: &DaemonConfig) -> serde_json::Value {
    let mut all = serde_json::to_value(cfg).unwrap_or_default();
    for (section, live) in [
        (
            "node",
            &[
                "display_name",
                "download_dir",
                "compress",
                "upload_limit",
                "download_limit",
                "pause_on_metered",
                "metered",
                "notify_offers",
                "notify_transfers",
            ][..],
        ),
        ("bluetooth", &["receive"]),
        ("discovery", &["bluetooth", "discoverable"]),
        ("modules", &["update"]),
        ("relay", &["use_relays", "passes"]),
    ] {
        let section = all.get_mut(section).and_then(|s| s.as_object_mut());
        let section = section.expect("a section of the settings");
        section.retain(|key, _| !live.contains(&key.as_str()));
    }
    all
}

/// Push the settings a running node can take without a restart.
pub fn apply_live(cfg: &DaemonConfig, node: &fileshare_core::engine::Node) {
    let changers = node.changers();
    match (cfg.node.compress, changers.get(ZSTD).is_some()) {
        (true, false) => changers.add(Arc::new(Zstd)),
        (false, true) => changers.remove(ZSTD),
        _ => {}
    }
    let (_, downloads) = cfg.resolve_dirs();
    if node.download_dir() != downloads {
        node.set_download_dir(downloads);
    }
    let name = cfg.node.display_name.clone();
    if node.display_name() != name {
        node.set_display_name(name);
    }
    node.set_discoverable(cfg.discovery.discoverable);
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
                let is = value_of(&val, k)
                    .ok_or_else(|| IpcError::NotFound(format!("unknown config key {k:?}")))?;
                Ok(serde_json::json!({ k: is }))
            }
        }
    }

    fn set(&self, key: &str, value: serde_json::Value) -> Result<serde_json::Value> {
        let updated = DaemonConfig::change(&self.cfg, self.path.as_deref(), Some(key), |cfg| {
            let mut root = serde_json::to_value(&*cfg)?;
            let unknown = || IpcError::NotFound(format!("unknown config key {key:?}"));
            let mut at = &mut root;
            for part in key.split('.') {
                at = at.get_mut(part).ok_or_else(unknown)?;
            }
            if key == "node.state_dir" {
                return Err(IpcError::InvalidParams(
                    "Everything FileShare knows is in this folder: end FileShare, move it, and \
                     then change `state_dir` in the settings file."
                        .into(),
                ));
            }
            *at = value;
            let invalid = |e: &dyn std::fmt::Display| {
                IpcError::InvalidParams(format!("invalid value for {key:?}: {e}"))
            };
            let new: DaemonConfig = serde_json::from_value(root).map_err(|e| invalid(&e))?;
            let (now, was) = (&new.transports, &cfg.transports);
            for (now, was) in [
                (&now.tcp_bind, &was.tcp_bind),
                (&now.quic_bind, &was.quic_bind),
            ] {
                if now != was {
                    now.parse::<SocketAddr>().map_err(|e| invalid(&e))?;
                }
            }
            *cfg = new;
            Ok(cfg.clone())
        })?;
        if let Some(node) = &self.node {
            apply_live(&updated, node);
        }
        Ok(serde_json::to_value(updated)?)
    }

    fn outstanding(&self) -> bool {
        from_the_start(&self.cfg.read().unwrap()) != self.began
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
        assert!(cfg.transports.quic);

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

    /// What isn't right is said, with the place, and the file stays as it is.
    #[test]
    fn broken_settings_change_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("daemon.toml");
        let mine = "# mine\n[node]\ndisplay_name = 'Ann' # me\n";
        std::fs::write(&path, mine).unwrap();
        let cfg = Arc::new(RwLock::new(DaemonConfig::load_or_default(&path).unwrap()));
        let handler = DaemonConfigHandler::new(cfg.clone(), Some(path.clone()));
        for (key, value) in [
            ("node.nonexistent", serde_json::json!(1)),
            ("nothing.at.all", serde_json::json!(1)),
            ("node.display_name.first", serde_json::json!("Ann")),
            ("", serde_json::json!({})),
            ("node", serde_json::json!("Ann")),
            ("node.display_name", serde_json::json!(7)),
            ("node.upload_limit", serde_json::json!(-1)),
            ("node.state_dir", serde_json::json!("/elsewhere")),
            ("node.metered", serde_json::json!("sometimes")),
            ("transports.tcp", serde_json::json!("yes")),
            ("transports.tcp_bind", serde_json::json!("everywhere")),
        ] {
            let why = handler.set(key, value).unwrap_err().to_string();
            let name = key.rsplit('.').next().unwrap();
            assert!(why.contains(name), "{key}: {why}");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), mine, "{key}");
        }
        assert_eq!(
            cfg.read().unwrap().node.display_name.as_deref(),
            Some("Ann")
        );

        for broken in ["[node]\ndisplay_name = Ann\n", "[node]\ndisplay_name = 7\n"] {
            std::fs::write(&path, broken).unwrap();
            let why = DaemonConfig::load_or_default(&path)
                .unwrap_err()
                .to_string();
            assert!(
                why.contains("daemon.toml") && why.contains("line 2"),
                "{why}"
            );
        }
        // Edited by hand while it runs, and not finished yet.
        let half = "[node]\ndisplay_name = 'An";
        std::fs::write(&path, half).unwrap();
        let set = handler.set("node.display_name", serde_json::json!("Bob"));
        assert!(set.unwrap_err().to_string().contains("daemon.toml"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), half);
        assert_eq!(
            cfg.read().unwrap().node.display_name.as_deref(),
            Some("Ann")
        );
    }

    /// Someone adds to a list by hand while FileShare adds something, too.
    #[test]
    fn a_list_keeps_what_was_added_by_hand() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("daemon.toml");
        std::fs::write(&path, "[relay]\nuse_relays = [\"ws://a\", \"ws://b\"]").unwrap();
        let cfg = RwLock::new(DaemonConfig::load_or_default(&path).unwrap());
        let by_hand = "[relay]\nuse_relays = [\"ws://a\", # mine\n 'ws://b', \"ws://c\"]";
        std::fs::write(&path, by_hand).unwrap();
        DaemonConfig::change(&cfg, Some(&path), None, |c| {
            c.relay.use_relays = vec!["ws://b".into(), "ws://d".into()];
            Ok(())
        })
        .unwrap();
        let now = DaemonConfig::load_or_default(&path).unwrap();
        assert_eq!(now.relay.use_relays, ["ws://b", "ws://c", "ws://d"]);
    }

    /// What the apps change without a word of a restart is so at once.
    #[tokio::test]
    async fn settings_that_apply_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let at = |name: &str| dir.path().join(name);
        let config = fileshare_core::engine::NodeConfig::new(at("state"), at("before"));
        let identity = fileshare_core::Identity::from_seed([3; 32]);
        let node = fileshare_core::engine::NodeBuilder::new(identity, config);
        let node = node.start().await.unwrap();
        let mut cfg = DaemonConfig::default();
        cfg.node.state_dir = Some(at("state"));
        let handler = DaemonConfigHandler::new(Arc::new(RwLock::new(cfg)), Some(at("d.toml")));
        let handler = handler.with_node(node.clone());
        // It wouldn't start with that.
        for key in ["transports.tcp_bind", "transports.quic_bind"] {
            assert!(handler.set(key, "0.0.0.0".into()).is_err());
            handler.set(key, "127.0.0.1:0".into()).unwrap();
        }
        // They count from the next start, unless they're put back.
        assert!(handler.outstanding());
        let was = DaemonConfig::default().transports;
        handler
            .set("transports.tcp_bind", was.tcp_bind.into())
            .unwrap();
        assert!(handler.outstanding());
        handler
            .set("transports.quic_bind", was.quic_bind.into())
            .unwrap();
        assert!(!handler.outstanding());
        let set = |key: &str, value| handler.set(key, value).unwrap();
        set("node.display_name", "Ann's phone".into());
        assert_eq!(node.display_name().as_deref(), Some("Ann's phone"));
        set("node.download_dir", at("now").to_str().unwrap().into());
        assert_eq!(node.download_dir(), at("now"));
        for on in [false, true] {
            set("node.compress", on.into());
            assert_eq!(node.changers().get(ZSTD).is_some(), on);
            set("node.pause_on_metered", on.into());
            assert_eq!(node.pause_on_metered(), on);
        }
        set("node.metered", "always".into());
        assert!(node.is_metered());
        set("node.upload_limit", 5000.into());
        set("node.download_limit", 6000.into());
        let limits = node.rate_limits();
        assert_eq!((limits.upload, limits.download), (Some(5000), Some(6000)));
        set("discovery.bluetooth", false.into());
        assert!(!handler.outstanding());
    }

    /// Of a file that has all settings, as older versions wrote it.
    #[test]
    fn what_was_usual_before_is_no_choice() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("daemon.toml");
        let old =
            "[node]\nmax_inflight = 5\n\n[transports]\nquic = false\nice = false\ntcp = false\n\n\
                   [discovery]\nkad = true\nnostr = false\n\n[mailbox]\nenabled = false\n\n\
                   [relay.policy]\nglobal_bytes_per_sec = 4194304\naccess = \"open\"\n";
        std::fs::write(&path, old).unwrap();
        let cfg = DaemonConfig::load_or_default(&path).unwrap();
        assert!(cfg.transports.quic && cfg.transports.ice && !cfg.transports.tcp);
        assert!(cfg.discovery.nostr && cfg.discovery.kad && cfg.node.max_inflight == 5);
        assert_eq!(cfg.relay.policy.len(), 1);
        // From then on it's what someone chose.
        let cfg = RwLock::new(cfg);
        DaemonConfig::change(&cfg, Some(&path), Some("transports.ice"), |c| {
            c.transports.ice = false;
            Ok(())
        })
        .unwrap();
        let cfg = DaemonConfig::load_or_default(&path).unwrap();
        assert!(cfg.transports.quic && !cfg.transports.ice && !cfg.transports.tcp);
    }

    /// Changing one setting changes that one.
    #[test]
    fn the_rest_of_the_file_stays() {
        let dir = tempfile::tempdir().unwrap();
        let (kept, path) = (dir.path().join("kept"), dir.path().join("daemon.toml"));
        let before = "# mine
[node]
max_inflight = 16 # small
upload_limit = 7 # for now
of_a_newer_version = [1, 2]

[relay]
serve = \"off\"
";
        std::fs::write(&kept, before).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&kept, &path).unwrap();
        #[cfg(not(unix))]
        std::fs::rename(&kept, &path).unwrap();
        let mut cfg = DaemonConfig::load_or_default(&path).unwrap();
        // As started with `--state-dir`.
        cfg.node.state_dir = Some("/tmp/other".into());
        let shared = Arc::new(RwLock::new(cfg));
        let handler = DaemonConfigHandler::new(shared.clone(), Some(path.clone()));
        let set = |key, value| handler.set(key, value).unwrap();
        let file = || std::fs::read_to_string(&path).unwrap();

        // Edited after that.
        let edited = before.replace("16 #", "32 #");
        std::fs::write(&path, &edited).unwrap();
        set("node.upload_limit", 5.into());
        let changed = edited.replace("7 #", "5 #");
        assert_eq!(file(), changed);
        assert!(!path.is_symlink() || !cfg!(unix) || kept.exists());
        #[cfg(unix)]
        assert!(path.is_symlink());

        // As it is already here, but not there.
        set("node.max_inflight", 16.into());
        assert_eq!(file(), changed.replace("32 #", "16 #"));
        set("node.upload_limit", serde_json::Value::Null);
        set("discovery.lan", false.into());
        set(
            "discovery.rendezvous_servers",
            serde_json::json!(["wss://a", "wss://b"]),
        );
        let end = "\n[discovery]\nlan = false\nrendezvous_servers = [\"wss://a\", \"wss://b\"]\n";
        assert_eq!(
            file(),
            before.replace("upload_limit = 7 # for now\n", "") + end
        );
        let mut read = DaemonConfig::load_or_default(&path).unwrap();
        read.node.state_dir = Some("/tmp/other".into());
        let all = |c: &DaemonConfig| toml::Table::try_from(c).unwrap();
        assert_eq!(all(&read), all(&shared.read().unwrap()));

        // A file nobody can read isn't replaced.
        std::fs::write(&path, "[node").unwrap();
        assert!(handler.set("discovery.lan", true.into()).is_err());
        assert!(!shared.read().unwrap().discovery.lan);
        assert_eq!(file(), "[node");
    }
}
