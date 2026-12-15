use fileshare_rendezvous::{proto::Limits, server::RelayPolicyConfig};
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
    pub quic_enabled: bool,
    pub quic_bind: SocketAddr,
    pub identity_path: Option<PathBuf>,
    pub max_connections_per_peer: usize,
    pub max_total_records: usize,
    pub max_total_mailbox_bytes: usize,
    /// Open sessions across all clients (counted before auth). 0 = unlimited.
    pub max_total_connections: usize,
    /// Open sessions per client IP (IPv6 per /64). 0 = unlimited.
    pub max_connections_per_ip: usize,
    /// Lookups of codes that don't exist, per client IP and 10 minutes.
    /// Stops anyone sweeping every code. 0 = unlimited.
    pub nameplate_misses_per_ip: u32,
    /// Use X-Forwarded-For / X-Real-IP as the client address. Only behind
    /// a reverse proxy that sets them.
    pub trust_proxy_headers: bool,
    pub limits: LimitsConfig,
    pub relay: RelayPolicyConfig,
}

impl Default for RendezvousConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            relay_enabled: true,
            mailbox_enabled: true,
            quic_enabled: false,
            quic_bind: SocketAddr::from(([0, 0, 0, 0], 4433)),
            identity_path: None,
            max_connections_per_peer: 16,
            max_total_records: 100_000,
            max_total_mailbox_bytes: 256 * 1024 * 1024,
            max_total_connections: 10_000,
            max_connections_per_ip: 64,
            nameplate_misses_per_ip: 20,
            trust_proxy_headers: false,
            limits: LimitsConfig::default(),
            relay: RelayPolicyConfig::default(),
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
    /// Inclusive UDP port range for relayed sockets, e.g. `[49160, 49200]`.
    /// Publish the same range when running in a container.
    pub relay_ports: Option<[u16; 2]>,
    /// Lifetime of the TURN logins handed to clients after authentication
    /// (needs `shared_secret`). Clients renew them before expiry.
    pub credential_ttl_secs: u64,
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
            relay_ports: None,
            credential_ttl_secs: 86_400,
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

    /// `turn:` URLs clients should use: the configured ones, else
    /// `turn:<public_host>:<bind port>`.
    pub fn turn_urls(&self) -> Vec<String> {
        if !self.turn.urls.is_empty() {
            return self.turn.urls.clone();
        }
        match &self.public_host {
            Some(host) => {
                let port = self.turn.bind.map(|b| b.port()).unwrap_or(3479);
                vec![format!("turn:{host}:{port}")]
            }
            None => Vec::new(),
        }
    }

    /// Issues per-peer TURN logins when TURN runs with a shared secret.
    pub fn turn_issuer(&self) -> Option<fileshare_rendezvous::server::TurnIssuer> {
        let secret = self.turn.shared_secret.as_ref()?;
        if !self.turn.enabled || secret.len() < 16 {
            return None;
        }
        let urls = self.turn_urls();
        (!urls.is_empty()).then(|| fileshare_rendezvous::server::TurnIssuer {
            secret: secret.as_bytes().to_vec(),
            urls,
            ttl: std::time::Duration::from_secs(
                self.turn.credential_ttl_secs.clamp(300, 7 * 86_400),
            ),
        })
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
        // With a shared secret, clients get URLs with their login instead.
        if turn.is_empty() && self.turn.enabled && self.turn_issuer().is_none() {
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
            ..Limits::default()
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
            let raw = std::fs::read_to_string(&path).map_err(|e| {
                format!("failed to read FILESHARE_CONFIG '{}': {e}", path.display())
            })?;
            toml::from_str::<ServerConfig>(&raw).map_err(|e| {
                format!("failed to parse FILESHARE_CONFIG '{}': {e}", path.display())
            })?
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
        if let Some(v) = get("FILESHARE_QUIC_RELAY_ENABLED") {
            self.rendezvous.quic_enabled = parse_bool("FILESHARE_QUIC_RELAY_ENABLED", &v)?;
        }
        if let Some(v) = get("FILESHARE_QUIC_RELAY_BIND") {
            self.rendezvous.quic_bind = parse_val("FILESHARE_QUIC_RELAY_BIND", &v)?;
        }
        if let Some(v) = get("FILESHARE_MAX_TOTAL_CONNECTIONS") {
            self.rendezvous.max_total_connections =
                parse_val("FILESHARE_MAX_TOTAL_CONNECTIONS", &v)?;
        }
        if let Some(v) = get("FILESHARE_MAX_CONNECTIONS_PER_IP") {
            self.rendezvous.max_connections_per_ip =
                parse_val("FILESHARE_MAX_CONNECTIONS_PER_IP", &v)?;
        }
        if let Some(v) = get("FILESHARE_NAMEPLATE_MISSES_PER_IP") {
            self.rendezvous.nameplate_misses_per_ip =
                parse_val("FILESHARE_NAMEPLATE_MISSES_PER_IP", &v)?;
        }
        if let Some(v) = get("FILESHARE_TRUST_PROXY_HEADERS") {
            self.rendezvous.trust_proxy_headers = parse_bool("FILESHARE_TRUST_PROXY_HEADERS", &v)?;
        }
        if let Some(v) = get("FILESHARE_RELAY_ACCESS") {
            self.rendezvous.relay.access = match v.as_str() {
                "open" => fileshare_rendezvous::proto::RelayAccess::Open,
                "allowlist" => fileshare_rendezvous::proto::RelayAccess::Allowlist,
                "pass" => fileshare_rendezvous::proto::RelayAccess::Pass,
                _ => {
                    return Err(format!(
                        "FILESHARE_RELAY_ACCESS must be open, allowlist or pass, not {v:?}"
                    ))
                }
            };
        }
        if let Some(v) = get("FILESHARE_RELAY_TRUSTED_ISSUERS") {
            self.rendezvous.relay.trusted_issuers = split_csv(&v);
        }
        if let Some(v) = get("FILESHARE_RELAY_GROUPS") {
            self.rendezvous.relay.groups = split_csv(&v);
        }
        if let Some(v) = get("FILESHARE_RELAY_GLOBAL_BYTES_PER_SEC") {
            self.rendezvous.relay.global_bytes_per_sec =
                parse_val("FILESHARE_RELAY_GLOBAL_BYTES_PER_SEC", &v)?;
        }
        if let Some(v) = get("FILESHARE_RELAY_MAX_TOTAL_CHANNELS") {
            self.rendezvous.relay.max_total_channels =
                parse_val("FILESHARE_RELAY_MAX_TOTAL_CHANNELS", &v)?;
        }
        if let Some(v) = get("FILESHARE_RELAY_DAILY_BYTES_PER_PEER") {
            self.rendezvous.relay.daily_bytes_per_peer =
                parse_val("FILESHARE_RELAY_DAILY_BYTES_PER_PEER", &v)?;
        }
        if let Some(v) = get("FILESHARE_RELAY_MONTHLY_BYTES_PER_PEER") {
            self.rendezvous.relay.monthly_bytes_per_peer =
                parse_val("FILESHARE_RELAY_MONTHLY_BYTES_PER_PEER", &v)?;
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
        if let Some(v) = get("FILESHARE_TURN_BIND") {
            self.turn.bind = Some(parse_val("FILESHARE_TURN_BIND", &v)?);
        }
        if let Some(v) = get("FILESHARE_TURN_REALM") {
            self.turn.realm = Some(v);
        }
        if let Some(v) = get("FILESHARE_TURN_SHARED_SECRET") {
            self.turn.shared_secret = if v.is_empty() { None } else { Some(v) };
        }
        if let Some(v) = get("FILESHARE_TURN_RELAY_IP") {
            self.turn.relay_ip = Some(parse_val("FILESHARE_TURN_RELAY_IP", &v)?);
        }
        if let Some(v) = get("FILESHARE_TURN_ADVERTISE_IP") {
            self.turn.advertise_ip = Some(parse_val("FILESHARE_TURN_ADVERTISE_IP", &v)?);
        }
        if let Some(v) = get("FILESHARE_TURN_RELAY_PORTS") {
            let (lo, hi) = v.split_once('-').ok_or_else(|| {
                "FILESHARE_TURN_RELAY_PORTS must look like 49160-49200".to_string()
            })?;
            self.turn.relay_ports = Some([
                parse_val("FILESHARE_TURN_RELAY_PORTS", lo.trim())?,
                parse_val("FILESHARE_TURN_RELAY_PORTS", hi.trim())?,
            ]);
        }
        if let Some(v) = get("FILESHARE_TURN_CREDENTIAL_TTL_SECS") {
            self.turn.credential_ttl_secs = parse_val("FILESHARE_TURN_CREDENTIAL_TTL_SECS", &v)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use fileshare_core::Identity;
    use fileshare_rendezvous::proto::RelayAccess;

    #[test]
    fn example_config_parses_and_relay_policy_resolves() {
        let raw = include_str!("../config.example.toml");
        let cfg: ServerConfig = toml::from_str(raw).expect("config.example.toml parses");
        let me = Identity::generate().peer_id();
        let policy = cfg.rendezvous.relay.to_policy(me).unwrap();
        assert_eq!(policy.access, RelayAccess::Open);
        assert_eq!(cfg.rendezvous.max_connections_per_ip, 64);
    }

    #[test]
    fn relay_policy_from_toml() {
        let friend = Identity::generate().peer_id();
        let raw = format!(
            r#"
[rendezvous.relay]
access = "pass"
trusted_issuers = ["self", "{friend}"]
daily_bytes_per_peer = 1000

[rendezvous.relay.peers."{friend}"]
allow = true
bytes_per_sec = 5
"#
        );
        let cfg: ServerConfig = toml::from_str(&raw).unwrap();
        let me = Identity::generate().peer_id();
        let p = cfg.rendezvous.relay.to_policy(me).unwrap();
        assert_eq!(p.access, RelayAccess::Pass);
        assert_eq!(p.trusted_issuers, vec![me, friend]);
        assert_eq!(p.peers[&friend].bytes_per_sec, Some(5));

        let bad: ServerConfig = toml::from_str("[rendezvous.relay]\naccess = \"pass\"\n").unwrap();
        assert!(
            bad.rendezvous.relay.to_policy(me).is_err(),
            "pass mode without issuers"
        );
        assert!(toml::from_str::<ServerConfig>("[rendezvous.relay]\nacess = \"open\"\n").is_err());

        let mut env = ServerConfig::default();
        env.apply_env_with(|k| match k {
            "FILESHARE_RELAY_ACCESS" => Some("allowlist".into()),
            "FILESHARE_MAX_CONNECTIONS_PER_IP" => Some("3".into()),
            _ => None,
        })
        .unwrap();
        assert_eq!(env.rendezvous.relay.access, RelayAccess::Allowlist);
        assert_eq!(env.rendezvous.max_connections_per_ip, 3);
    }
}
