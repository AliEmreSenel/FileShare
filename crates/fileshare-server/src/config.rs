use fileshare_rendezvous::proto::Limits;
use serde::{Deserialize, Serialize};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub http_bind: SocketAddr,
    pub public_host: Option<String>,
    pub data_dir: PathBuf,
    pub legacy: LegacyConfig,
    pub rendezvous: RendezvousConfig,
    pub stun: StunConfig,
    pub turn: TurnConfig,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            http_bind: SocketAddr::from(([0, 0, 0, 0], 8080)),
            public_host: None,
            data_dir: PathBuf::from("data"),
            legacy: LegacyConfig::default(),
            rendezvous: RendezvousConfig::default(),
            stun: StunConfig::default(),
            turn: TurnConfig::default(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct LegacyConfig {
    pub enabled: bool,
    pub upload_dir: Option<PathBuf>,
    pub db_url: Option<String>,
    pub max_upload_size: usize,
    pub cleanup_interval_secs: u64,
}

impl Default for LegacyConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            upload_dir: None,
            db_url: None,
            max_upload_size: 100 * 1024 * 1024,
            cleanup_interval_secs: 300,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct RendezvousConfig {
    pub enabled: bool,
    pub relay_enabled: bool,
    pub mailbox_enabled: bool,
    pub identity_path: Option<PathBuf>,
    pub max_connections_per_peer: usize,
    pub max_total_records: usize,
    pub max_total_mailbox_bytes: usize,
    pub limits: LimitsConfig,
}

impl Default for RendezvousConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            relay_enabled: true,
            mailbox_enabled: true,
            identity_path: None,
            max_connections_per_peer: 16,
            max_total_records: 100_000,
            max_total_mailbox_bytes: 256 * 1024 * 1024,
            limits: LimitsConfig::default(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct LimitsConfig {
    pub max_signal_bytes: usize,
    pub relay_bytes_per_sec: u64,
    pub relay_max_channels: usize,
    pub mailbox_max_bytes: usize,
    pub mailbox_max_items: usize,
    pub nameplate_ttl_secs: u64,
    pub record_ttl_secs: u64,
    pub stun: Vec<String>,
    pub turn: Vec<String>,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        let d = Limits::default();
        Self {
            max_signal_bytes: d.max_signal_bytes,
            relay_bytes_per_sec: d.relay_bytes_per_sec,
            relay_max_channels: d.relay_max_channels,
            mailbox_max_bytes: d.mailbox_max_bytes,
            mailbox_max_items: d.mailbox_max_items,
            nameplate_ttl_secs: d.nameplate_ttl_secs,
            record_ttl_secs: d.record_ttl_secs,
            stun: d.stun,
            turn: d.turn,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct StunConfig {
    pub enabled: bool,
    pub bind: SocketAddr,
}

impl Default for StunConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bind: SocketAddr::from(([0, 0, 0, 0], 3478)),
        }
    }
}

/// Built-in UDP TURN relay (`fileshare-nat`). The control socket also
/// answers STUN Binding requests.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct TurnConfig {
    pub enabled: bool,
    /// Control socket, default `0.0.0.0:3479`.
    pub bind: Option<SocketAddr>,
    /// URLs advertised to clients in rendezvous limits.
    pub urls: Vec<String>,
    pub realm: Option<String>,
    /// TURN REST shared secret (at least 16 bytes).
    pub shared_secret: Option<String>,
    /// Static long-term `username -> password` credentials.
    pub users: std::collections::BTreeMap<String, String>,
    /// Local IP for relayed sockets (required when enabled).
    pub relay_ip: Option<std::net::IpAddr>,
    /// Public IP of `relay_ip` behind 1:1 NAT (defaults to `relay_ip`).
    pub advertise_ip: Option<std::net::IpAddr>,
    /// Allow relaying to loopback/private peers (trusted deployments only).
    pub allow_private_peers: bool,
}

impl Default for TurnConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind: None,
            urls: Vec::new(),
            realm: None,
            shared_secret: None,
            users: Default::default(),
            relay_ip: None,
            advertise_ip: None,
            allow_private_peers: false,
        }
    }
}

impl ServerConfig {
    pub fn upload_dir(&self) -> PathBuf {
        self.legacy
            .upload_dir
            .clone()
            .unwrap_or_else(|| self.data_dir.join("files"))
    }

    pub fn db_url(&self) -> String {
        self.legacy.db_url.clone().unwrap_or_else(|| {
            let db_path = self.data_dir.join("db.sqlite");
            format!("sqlite://{}?mode=rwc", db_path.display())
        })
    }

    pub fn identity_path(&self) -> PathBuf {
        self.rendezvous
            .identity_path
            .clone()
            .unwrap_or_else(|| self.data_dir.join("server_identity.key"))
    }

    pub fn effective_limits(&self) -> Limits {
        let l = &self.rendezvous.limits;
        let mut stun = l.stun.clone();
        if stun.is_empty() && self.stun.enabled {
            if let Some(host) = &self.public_host {
                stun.push(format!("stun:{}:{}", host, self.stun.bind.port()));
            }
        }
        let mut turn = l.turn.clone();
        if turn.is_empty() && self.turn.enabled && !self.turn.urls.is_empty() {
            turn = self.turn.urls.clone();
        }
        Limits {
            max_signal_bytes: l.max_signal_bytes,
            relay_bytes_per_sec: l.relay_bytes_per_sec,
            relay_max_channels: l.relay_max_channels,
            mailbox_max_bytes: l.mailbox_max_bytes,
            mailbox_max_items: l.mailbox_max_items,
            nameplate_ttl_secs: l.nameplate_ttl_secs,
            record_ttl_secs: l.record_ttl_secs,
            stun,
            turn,
        }
    }

    pub fn load(explicit_path: Option<&Path>) -> Result<Self, String> {
        let mut cfg = if let Some(path) = explicit_path {
            let raw = std::fs::read_to_string(path)
                .map_err(|e| format!("failed to read config '{}': {e}", path.display()))?;
            toml::from_str::<ServerConfig>(&raw)
                .map_err(|e| format!("failed to parse config '{}': {e}", path.display()))?
        } else if let Ok(env_path) = std::env::var("FILESHARE_CONFIG") {
            let path = PathBuf::from(env_path);
            let raw = std::fs::read_to_string(&path)
                .map_err(|e| format!("failed to read FILESHARE_CONFIG '{}': {e}", path.display()))?;
            toml::from_str::<ServerConfig>(&raw)
                .map_err(|e| format!("failed to parse FILESHARE_CONFIG '{}': {e}", path.display()))?
        } else if Path::new("config.toml").exists() {
            let raw = std::fs::read_to_string("config.toml")
                .map_err(|e| format!("failed to read config.toml: {e}"))?;
            toml::from_str::<ServerConfig>(&raw)
                .map_err(|e| format!("failed to parse config.toml: {e}"))?
        } else {
            ServerConfig::default()
        };

        cfg.apply_env_overrides()?;
        Ok(cfg)
    }

    pub fn apply_env_overrides(&mut self) -> Result<(), String> {
        self.apply_env_with(|k| std::env::var(k).ok())
    }

    pub fn apply_env_with(&mut self, get: impl Fn(&str) -> Option<String>) -> Result<(), String> {
        if let Some(v) = get("FILESHARE_HTTP_BIND") {
            self.http_bind = parse_val("FILESHARE_HTTP_BIND", &v)?;
        }
        if let Some(v) = get("FILESHARE_PUBLIC_HOST") {
            self.public_host = if v.is_empty() { None } else { Some(v) };
        }
        if let Some(v) = get("FILESHARE_DATA_DIR") {
            self.data_dir = PathBuf::from(v);
        }
        if let Some(v) = get("FILESHARE_LEGACY_ENABLED") {
            self.legacy.enabled = parse_bool("FILESHARE_LEGACY_ENABLED", &v)?;
        }
        if let Some(v) = get("FILESHARE_UPLOAD_DIR") {
            self.legacy.upload_dir = Some(PathBuf::from(v));
        }
        if let Some(v) = get("FILESHARE_DB_URL") {
            self.legacy.db_url = Some(v);
        }
        if let Some(v) = get("FILESHARE_MAX_UPLOAD_SIZE") {
            self.legacy.max_upload_size = parse_val("FILESHARE_MAX_UPLOAD_SIZE", &v)?;
        }
        if let Some(v) = get("FILESHARE_CLEANUP_INTERVAL_SECS") {
            self.legacy.cleanup_interval_secs = parse_val("FILESHARE_CLEANUP_INTERVAL_SECS", &v)?;
        }
        if let Some(v) = get("FILESHARE_RENDEZVOUS_ENABLED") {
            self.rendezvous.enabled = parse_bool("FILESHARE_RENDEZVOUS_ENABLED", &v)?;
        }
        if let Some(v) = get("FILESHARE_RELAY_ENABLED") {
            self.rendezvous.relay_enabled = parse_bool("FILESHARE_RELAY_ENABLED", &v)?;
        }
        if let Some(v) = get("FILESHARE_MAILBOX_ENABLED") {
            self.rendezvous.mailbox_enabled = parse_bool("FILESHARE_MAILBOX_ENABLED", &v)?;
        }
        if let Some(v) = get("FILESHARE_IDENTITY_PATH") {
            self.rendezvous.identity_path = Some(PathBuf::from(v));
        }
        if let Some(v) = get("FILESHARE_STUN_ENABLED") {
            self.stun.enabled = parse_bool("FILESHARE_STUN_ENABLED", &v)?;
        }
        if let Some(v) = get("FILESHARE_STUN_BIND") {
            self.stun.bind = parse_val("FILESHARE_STUN_BIND", &v)?;
        }
        if let Some(v) = get("FILESHARE_TURN_ENABLED") {
            self.turn.enabled = parse_bool("FILESHARE_TURN_ENABLED", &v)?;
        }
        if let Some(v) = get("FILESHARE_TURN_URLS") {
            self.turn.urls = split_csv(&v);
        }
        if let Some(v) = get("FILESHARE_LIMITS_MAX_SIGNAL_BYTES") {
            self.rendezvous.limits.max_signal_bytes =
                parse_val("FILESHARE_LIMITS_MAX_SIGNAL_BYTES", &v)?;
        }
        if let Some(v) = get("FILESHARE_LIMITS_RELAY_BYTES_PER_SEC") {
            self.rendezvous.limits.relay_bytes_per_sec =
                parse_val("FILESHARE_LIMITS_RELAY_BYTES_PER_SEC", &v)?;
        }
        if let Some(v) = get("FILESHARE_LIMITS_RELAY_MAX_CHANNELS") {
            self.rendezvous.limits.relay_max_channels =
                parse_val("FILESHARE_LIMITS_RELAY_MAX_CHANNELS", &v)?;
        }
        if let Some(v) = get("FILESHARE_LIMITS_MAILBOX_MAX_BYTES") {
            self.rendezvous.limits.mailbox_max_bytes =
                parse_val("FILESHARE_LIMITS_MAILBOX_MAX_BYTES", &v)?;
        }
        if let Some(v) = get("FILESHARE_LIMITS_MAILBOX_MAX_ITEMS") {
            self.rendezvous.limits.mailbox_max_items =
                parse_val("FILESHARE_LIMITS_MAILBOX_MAX_ITEMS", &v)?;
        }
        if let Some(v) = get("FILESHARE_LIMITS_NAMEPLATE_TTL_SECS") {
            self.rendezvous.limits.nameplate_ttl_secs =
                parse_val("FILESHARE_LIMITS_NAMEPLATE_TTL_SECS", &v)?;
        }
        if let Some(v) = get("FILESHARE_LIMITS_RECORD_TTL_SECS") {
            self.rendezvous.limits.record_ttl_secs =
                parse_val("FILESHARE_LIMITS_RECORD_TTL_SECS", &v)?;
        }
        if let Some(v) = get("FILESHARE_LIMITS_STUN") {
            self.rendezvous.limits.stun = split_csv(&v);
        }
        if let Some(v) = get("FILESHARE_LIMITS_TURN") {
            self.rendezvous.limits.turn = split_csv(&v);
        }
        Ok(())
    }
}

fn parse_val<T: std::str::FromStr>(name: &str, v: &str) -> Result<T, String>
where
    T::Err: std::fmt::Display,
{
    v.trim()
        .parse::<T>()
        .map_err(|e| format!("invalid {name}='{v}': {e}"))
}

fn parse_bool(name: &str, v: &str) -> Result<bool, String> {
    match v.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(format!("invalid boolean {name}='{v}'")),
    }
}

fn split_csv(v: &str) -> Vec<String> {
    v.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}
