//! `relay.*` IPC methods: relay passes, discovery, health/starring, and per-server usage.
//!
//! * `relay.status`: passes held, and our standing on each rendezvous server.
//! * `relay.list`: merged configured, discovered, and live relays with health/RTT/groups.
//! * `relay.discover`: run multi-channel discovery (DHT, Nostr, LAN, verified contacts).
//! * `relay.star`: star/unstar a preferred relay.
//! * `relay.groups.set`: configure subscribed operator relay groups.
//! * `relay.add` / `relay.remove`: manage `relay.use_relays`.
//! * `relay.pass.issue`: sign a v1/v2 pass with this device's key.
//! * `relay.pass.add` / `relay.pass.remove`: manage passes we present.

mod find;
#[cfg(not(target_os = "wasi"))]
mod serve;

use super::discovery::LanHandle;
use crate::{
    config::{DaemonConfig, RelaySection, RelayServe},
    module::{Module, NodeSlot, OthersSlot, Setup},
};
use async_trait::async_trait;
use fileshare_core::{engine::Node, id::PeerId, store::now_secs, Identity};
use fileshare_ipc::{
    module::{Capability, Kind, Manifest},
    IpcError, MethodHandler, Result,
};
use fileshare_rendezvous::{
    client::RendezvousClient,
    pass::{RelayPassBody, SignedRelayPass, MAX_GROUP_LEN},
    pool::{RelayHealthSnapshot, RelayPool, RelayTarget},
    proto::RelayAccess,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashMap},
    path::PathBuf,
    sync::{Arc, RwLock, Weak},
};

/// Serving as a relay for others (`relay.serve`), using other people's
/// (`relay.find_relays`), and `relay.*`.
pub struct Relay;

#[async_trait]
impl Module for Relay {
    fn about(&self) -> Manifest {
        Manifest::built_in(
            "relay",
            Kind::Service,
            "Peer relay",
            "Relays for others what can't connect directly, and finds others who do.",
            &[Capability::Connect],
        )
    }
    fn on(&self, cfg: &DaemonConfig) -> bool {
        cfg.relay.serve != RelayServe::Off || cfg.relay.find_relays
    }
    fn follows(&self) -> bool {
        true
    }
    async fn register(&self, setup: &mut Setup) -> fileshare_core::Result<()> {
        let (cfg, identity) = (setup.config.clone(), setup.identity.clone());
        let pool = setup.shared::<RelayPool>();
        let lan = setup.shared::<LanHandle>();
        let status = find::ServeStatus::default();
        #[cfg(not(target_os = "wasi"))]
        let serving = {
            let (cfg, shut) = (setup.config(), setup.shut.clone());
            serve::start(&cfg, identity.clone(), status.clone(), shut).await
        };
        #[cfg(not(target_os = "wasi"))]
        if let Some(serving) = serving {
            let (pool, lan) = (pool.clone(), lan.clone());
            setup.run(move |node, shut| serving.advertise(node.networks(), pool, lan, shut));
        }
        let methods = RelayMethods {
            cfg: cfg.clone(),
            path: setup.config_path.clone(),
            identity: identity.clone(),
            pool: pool.clone(),
            serving: Some(status.clone()),
            node: setup.node.clone(),
            lan: lan.clone(),
            others: setup.others.clone(),
        };
        setup.methods("relay.", Arc::new(methods));
        if let Some(pool) = pool {
            setup.run(move |node, shut| find::find(cfg, identity, pool, node, lan, status, shut));
        }
        Ok(())
    }
}

/// Parse configured passes, keeping valid ones issued to one that `is_me`, and
/// common ones (`subject: None`).
pub fn parse_passes(raw: &[String], is_me: impl Fn(&PeerId) -> bool) -> Vec<SignedRelayPass> {
    raw.iter()
        .filter_map(|s| match s.parse::<SignedRelayPass>() {
            // Another identity's, if anyone's.
            Ok(p) if p.body.subject.is_some_and(|sub| !is_me(&sub)) => None,
            Ok(p) if p.verify_signature().is_err() => {
                tracing::warn!(issuer = %p.body.issuer, "ignoring relay pass with a bad signature");
                None
            }
            Ok(p) => Some(p),
            Err(e) => {
                tracing::warn!("ignoring unreadable relay pass: {e}");
                None
            }
        })
        .collect()
}

/// Split `ws(s)|quic://host:port[/path]#<relay id>` into a URL and an optional key.
pub fn parse_relay_spec(spec: &str) -> std::result::Result<(String, Option<PeerId>), String> {
    let (url, pin) = match spec.trim().split_once('#') {
        Some((u, id)) => (
            u.trim(),
            Some(
                id.trim()
                    .parse::<PeerId>()
                    .map_err(|_| format!("invalid relay id {id:?}"))?,
            ),
        ),
        None => (spec.trim(), None),
    };
    if !(url.starts_with("ws://") || url.starts_with("wss://") || url.starts_with("quic://")) {
        return Err("relay URL must start with ws://, wss://, or quic://".into());
    }
    Ok((url.to_string(), pin))
}

/// Which relay that is, however it was written.
fn norm_relay_key(raw: &str) -> String {
    let (base, _) = raw.trim().split_once('#').unwrap_or((raw.trim(), ""));
    let base = base.strip_prefix("relay+").unwrap_or(base);
    let there = fileshare_rendezvous::pool::only_host(base);
    let there = there.unwrap_or_else(|_| base.into());
    there.trim_end_matches("/v2/ws").to_string()
}

/// Take the entries for a relay out of `relay.use_relays`.
fn take_relays(cfg: &mut DaemonConfig, key: &str) -> Vec<String> {
    let all = std::mem::take(&mut cfg.relay.use_relays).into_iter();
    let (taken, kept) = all.partition(|s| norm_relay_key(s) == key);
    cfg.relay.use_relays = kept;
    taken
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PassInfo {
    pub index: usize,
    /// Which one it is, wherever it is in the list.
    pub id: String,
    pub version: u8,
    pub issuer: PeerId,
    pub issuer_fingerprint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<PeerId>,
    pub common: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relay: Option<PeerId>,
    pub not_after: u64,
    pub expired: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_per_sec: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub daily_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub monthly_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_channels: Option<u32>,
}

fn pass_id(p: &SignedRelayPass) -> String {
    let name = blake3::hash(p.to_string().as_bytes());
    name.to_hex()[..16].to_string()
}

impl PassInfo {
    pub fn new(index: usize, p: &SignedRelayPass, now: u64) -> Self {
        let b = &p.body;
        Self {
            index,
            id: pass_id(p),
            version: b.version,
            issuer: b.issuer,
            issuer_fingerprint: b.issuer.fingerprint(),
            subject: b.subject,
            common: b.subject.is_none(),
            group: b.group.clone(),
            relay: b.relay,
            not_after: b.not_after,
            expired: now >= b.not_after,
            label: b.label.clone(),
            bytes_per_sec: b.bytes_per_sec,
            daily_bytes: b.daily_bytes,
            monthly_bytes: b.monthly_bytes,
            max_channels: b.max_channels,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssueParams {
    #[serde(default)]
    pub subject: Option<PeerId>,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub common: bool,
    #[serde(default)]
    pub days: Option<u64>,
    #[serde(default)]
    pub relay: Option<PeerId>,
    #[serde(default)]
    pub bytes_per_sec: Option<u64>,
    #[serde(default)]
    pub daily_bytes: Option<u64>,
    #[serde(default)]
    pub monthly_bytes: Option<u64>,
    #[serde(default)]
    pub max_channels: Option<u32>,
    #[serde(default)]
    pub label: Option<String>,
}

struct RelayMethods {
    cfg: Arc<RwLock<DaemonConfig>>,
    path: Option<PathBuf>,
    identity: Identity,
    pool: Option<RelayPool>,
    serving: Option<find::ServeStatus>,
    node: NodeSlot,
    lan: Option<LanHandle>,
    others: OthersSlot,
}

/// The settings of another identity have changed. ([`RelayMethods`] does this
/// for the default one.)
pub fn follow(pool: &RelayPool, node: &Node, was: &RelaySection, now: &RelaySection) {
    let missing = |all: &[String], from: &[String]| -> Vec<String> {
        all.iter().filter(|s| !from.contains(s)).cloned().collect()
    };
    let gone = missing(&was.use_relays, &now.use_relays);
    let new = missing(&now.use_relays, &was.use_relays);
    let passes = parse_passes(&now.passes, |who| *who == node.peer_id());
    let passes = (was.passes != now.passes).then_some(passes);
    if passes.is_none() && gone.is_empty() && new.is_empty() {
        return;
    }
    let (pool, node) = (pool.clone(), node.clone());
    tokio::spawn(async move {
        if let Some(passes) = passes {
            pool.set_passes(passes).await;
        }
        for (url, pin) in new.iter().filter_map(|s| parse_relay_spec(s).ok()) {
            if let Ok(client) = pool.add_home(&url, pin) {
                node.add_advertised_address(pool.address_via(&client));
            }
        }
        for (url, pin) in gone.iter().filter_map(|s| parse_relay_spec(s).ok()) {
            pool.remove(&url, pin);
            if !pool.is_for_others(&url) {
                unadvertise(&node, &norm_relay_key(&url));
            }
        }
        node.keep_announcing();
    });
}

/// It's no longer reached through this relay.
fn unadvertise(node: &Node, key: &str) {
    for addr in node.listen_addresses() {
        if RelayTarget::parse(&addr).is_ok_and(|t| norm_relay_key(&t.ws_url()) == key) {
            node.remove_advertised_address(&addr);
        }
    }
}

impl RelayMethods {
    fn clients(&self) -> Vec<RendezvousClient> {
        self.pool
            .as_ref()
            .map(|p| p.home_clients())
            .unwrap_or_default()
    }

    /// Those of all the user's identities.
    fn passes(&self) -> Vec<SignedRelayPass> {
        let all = self.cfg.read().unwrap().relay.passes.clone();
        parse_passes(&all, |who| self.is_me(who))
    }

    fn is_me(&self, who: &PeerId) -> bool {
        let others = self.others.get().and_then(Weak::upgrade);
        *who == self.identity.peer_id() || others.is_some_and(|all| all.is_me(who))
    }

    fn update_cfg<F, R>(&self, f: F) -> Result<R>
    where
        F: FnOnce(&mut DaemonConfig) -> std::result::Result<R, IpcError>,
    {
        let done = DaemonConfig::change(&self.cfg, self.path.as_deref(), None, f)?;
        if let Some(others) = self.others.get().and_then(Weak::upgrade) {
            others.apply_settings();
        }
        Ok(done)
    }

    /// Takes `pass` out, and puts it at the end if it's to be there. The others
    /// stay as they are: they may be another identity's, or a newer version's.
    async fn change_passes(&self, pass: &SignedRelayPass, there: bool) -> Result<usize> {
        self.update_cfg(|updated| {
            let all = &mut updated.relay.passes;
            all.retain(|p| p.parse::<SignedRelayPass>().ok().as_ref() != Some(pass));
            all.extend(there.then(|| pass.to_string()));
            Ok(())
        })?;
        let mut now = self.passes();
        let count = now.len();
        if let Some(pool) = &self.pool {
            let me = self.identity.peer_id();
            now.retain(|p| p.body.subject.is_none_or(|who| who == me));
            pool.set_passes(now).await;
        }
        Ok(count)
    }

    async fn status(&self) -> Result<Value> {
        let now = now_secs();
        let passes: Vec<PassInfo> = self
            .passes()
            .iter()
            .enumerate()
            .map(|(i, p)| PassInfo::new(i + 1, p, now))
            .collect();
        let mut servers = Vec::new();
        for c in &self.clients() {
            let limits = c.limits();
            let mut entry = json!({
                "url": c.url(),
                "connected": limits.is_some(),
                "server": c.server_peer_id(),
                "access": limits.as_ref().map(|l| l.relay_access).unwrap_or(RelayAccess::Open),
                "groups": limits.as_ref().map(|l| l.groups.clone()).unwrap_or_default(),
            });
            if limits.is_some() {
                match tokio::time::timeout(std::time::Duration::from_secs(5), c.relay_usage()).await
                {
                    Ok(Ok(u)) => entry["usage"] = serde_json::to_value(u)?,
                    Ok(Err(e)) => entry["error"] = json!(e.to_string()),
                    Err(_) => entry["error"] = json!("timed out"),
                }
            }
            servers.push(entry);
        }
        let serving = self.serving.as_ref().map(|s| s.snapshot());
        Ok(
            json!({ "device": self.identity.peer_id(), "passes": passes, "servers": servers, "serving": serving }),
        )
    }

    fn list(&self) -> Result<Value> {
        let cfg = self.cfg.read().unwrap().clone();
        let starred_keys: Vec<String> = cfg
            .relay
            .starred_relays
            .iter()
            .map(|s| norm_relay_key(s))
            .collect();

        #[derive(Default, Serialize)]
        struct Entry {
            url: String,
            #[serde(skip_serializing_if = "Option::is_none")]
            peer_id: Option<PeerId>,
            connected: bool,
            configured: bool,
            starred: bool,
            source: String,
            access: String,
            groups: Vec<String>,
            #[serde(skip_serializing_if = "Option::is_none")]
            ewma_rtt_ms: Option<u32>,
            consecutive_failures: u32,
            quarantined: bool,
            priority: i32,
        }

        let mut map: BTreeMap<String, Entry> = BTreeMap::new();
        fn ensure_entry<'a>(
            map: &'a mut BTreeMap<String, Entry>,
            starred_keys: &[String],
            url: &str,
        ) -> &'a mut Entry {
            let key = norm_relay_key(url);
            map.entry(key.clone()).or_insert_with(|| Entry {
                url: url.to_string(),
                starred: starred_keys.contains(&key),
                source: "discovered".to_string(),
                access: "open".to_string(),
                ..Default::default()
            })
        }

        for url in &cfg.discovery.rendezvous_servers {
            let e = ensure_entry(&mut map, &starred_keys, url);
            e.configured = true;
            e.source = "rendezvous".to_string();
        }
        for spec in &cfg.relay.use_relays {
            if let Ok((url, pin)) = parse_relay_spec(spec) {
                let e = ensure_entry(&mut map, &starred_keys, &url);
                e.configured = true;
                e.source = "use_relays".to_string();
                if pin.is_some() {
                    e.peer_id = pin;
                }
            }
        }
        if let Some(serving) = &self.serving {
            for d in serving.snapshot().discovered {
                let e = ensure_entry(&mut map, &starred_keys, &d.url);
                if e.source == "discovered" {
                    e.source = d.source;
                }
                e.access = d.access;
                if d.peer_id.is_some() {
                    e.peer_id = d.peer_id;
                }
                for g in d.groups {
                    if !e.groups.contains(&g) {
                        e.groups.push(g);
                    }
                }
            }
        }

        let health_by_key: HashMap<String, RelayHealthSnapshot> = self
            .pool
            .as_ref()
            .map(|p| {
                p.health_snapshot()
                    .into_iter()
                    .map(|h| (norm_relay_key(&h.url), h))
                    .collect()
            })
            .unwrap_or_default();

        for c in &self.clients() {
            let e = ensure_entry(&mut map, &starred_keys, c.url());
            e.url = c.url().to_string();
            e.connected = c.is_connected();
            if let Some(id) = c.server_peer_id() {
                e.peer_id = Some(id);
            }
            if let Some(lim) = c.limits() {
                e.access = match lim.relay_access {
                    RelayAccess::Open => "open",
                    RelayAccess::Allowlist => "allowlist",
                    RelayAccess::Pass => "pass",
                }
                .to_string();
                for g in lim.groups {
                    if !e.groups.contains(&g) {
                        e.groups.push(g);
                    }
                }
            }
        }

        for (k, h) in health_by_key {
            if let Some(e) = map.get_mut(&k) {
                e.ewma_rtt_ms = h.ewma_rtt_ms;
                e.consecutive_failures = h.consecutive_failures;
                e.quarantined = h.quarantined;
                e.starred |= h.starred;
                e.priority = h.priority;
            }
        }

        let mut relays: Vec<Entry> = map.into_values().collect();
        relays.sort_by(|a, b| {
            b.starred
                .cmp(&a.starred)
                .then_with(|| b.connected.cmp(&a.connected))
                .then_with(|| b.priority.cmp(&a.priority))
                .then_with(|| a.url.cmp(&b.url))
        });

        Ok(json!({
            "relays": relays,
            "groups": cfg.relay.relay_groups,
            "starred": cfg.relay.starred_relays,
        }))
    }

    async fn discover(&self) -> Result<Value> {
        let cfg = self.cfg.read().unwrap().clone();
        let fallback_status = find::ServeStatus::default();
        let st = self.serving.as_ref().unwrap_or(&fallback_status);
        let discovered =
            find::discover_once(&cfg, &self.identity, self.node.get(), self.lan.as_ref(), st).await;
        Ok(json!({ "discovered": discovered }))
    }

    fn star(&self, url: String, starred: bool) -> Result<Value> {
        let trimmed = url.trim().to_string();
        if trimmed.is_empty() {
            return Err(IpcError::InvalidParams(
                "relay url must not be empty".into(),
            ));
        }
        let target_key = norm_relay_key(&trimmed);
        if let Some(pool) = &self.pool {
            pool.set_starred(&trimmed, starred)
                .map_err(|e| IpcError::InvalidParams(e.to_string()))?;
        }
        let updated = self.update_cfg(|cfg| {
            cfg.relay
                .starred_relays
                .retain(|u| norm_relay_key(u) != target_key);
            if starred {
                cfg.relay.starred_relays.push(trimmed.clone());
            }
            Ok(cfg.relay.starred_relays.clone())
        })?;
        Ok(json!({ "url": trimmed, "starred": starred, "starred_relays": updated }))
    }

    fn set_groups(&self, groups: Vec<String>) -> Result<Value> {
        let mut cleaned: Vec<String> = Vec::new();
        for g in groups {
            let t = g.trim().to_string();
            if t.is_empty() {
                continue;
            }
            if t.len() > MAX_GROUP_LEN {
                return Err(IpcError::InvalidParams(format!(
                    "relay group {t:?} exceeds {MAX_GROUP_LEN} bytes"
                )));
            }
            if !cleaned.contains(&t) {
                cleaned.push(t);
            }
        }
        cleaned.sort();
        self.update_cfg(|cfg| {
            cfg.relay.relay_groups = cleaned.clone();
            Ok(())
        })?;
        Ok(json!({ "groups": cleaned }))
    }

    async fn add_relay(&self, spec: String) -> Result<Value> {
        let (url, pin) = parse_relay_spec(&spec).map_err(IpcError::InvalidParams)?;
        let normalized_spec = match pin {
            Some(p) => format!("{url}#{p}"),
            None => url.clone(),
        };
        let key = norm_relay_key(&url);
        let client = match &self.pool {
            Some(pool) => Some(
                pool.add_home(&url, pin)
                    .map_err(|e| IpcError::InvalidParams(e.to_string()))?,
            ),
            None => None,
        };
        let before = self.update_cfg(|cfg| {
            let before = take_relays(cfg, &key);
            cfg.relay.use_relays.push(normalized_spec.clone());
            Ok(before)
        })?;
        self.forget_relays(before);
        if let (Some(pool), Some(client), Some(node)) = (&self.pool, client, self.node.get()) {
            // With the relay's old key, maybe.
            unadvertise(node, &key);
            node.add_advertised_address(pool.address_via(&client));
            node.keep_announcing();
        }
        Ok(json!({ "spec": normalized_spec, "url": url, "peer_id": pin }))
    }

    /// These are no longer in the settings.
    fn forget_relays(&self, specs: Vec<String>) {
        for (url, pin) in specs.iter().filter_map(|s| parse_relay_spec(s).ok()) {
            if let Some(pool) = &self.pool {
                pool.remove(&url, pin);
            }
        }
    }

    async fn remove_relay(&self, url: String) -> Result<Value> {
        let key = norm_relay_key(&url);
        let removed_cfg = self.update_cfg(|cfg| {
            cfg.relay
                .starred_relays
                .retain(|s| norm_relay_key(s) != key);
            Ok(take_relays(cfg, &key))
        })?;
        let removed = !removed_cfg.is_empty();
        self.forget_relays(removed_cfg);
        // It may also be a server in the settings, or one that was found.
        let used = self.pool.as_ref().is_some_and(|p| p.is_for_others(&url));
        if let Some(node) = self.node.get().filter(|_| !used) {
            unadvertise(node, &key);
            node.keep_announcing();
        }
        Ok(json!({ "removed": removed }))
    }

    fn issue(&self, p: IssueParams) -> Result<Value> {
        let days = p.days.unwrap_or(30);
        if days == 0 || days > 3_650 {
            return Err(IpcError::InvalidParams(
                "days must be between 1 and 3650".into(),
            ));
        }
        let subject = if p.common { None } else { p.subject };
        let use_v2 = subject.is_none() || p.group.is_some();
        let mut body = if use_v2 {
            RelayPassBody::new_v2(
                self.identity.peer_id(),
                subject,
                p.group,
                now_secs(),
                days * 86_400,
            )
        } else {
            RelayPassBody::new(
                self.identity.peer_id(),
                subject.expect("non-common v1 pass requires subject"),
                now_secs(),
                days * 86_400,
            )
        };
        body.relay = p.relay;
        body.bytes_per_sec = p.bytes_per_sec;
        body.daily_bytes = p.daily_bytes;
        body.monthly_bytes = p.monthly_bytes;
        body.max_channels = p.max_channels;
        body.label = p.label;
        let pass = body
            .sign(&self.identity)
            .map_err(|e| IpcError::Protocol(e.to_string()))?;
        Ok(json!({ "pass": pass.to_string(), "info": PassInfo::new(0, &pass, now_secs()) }))
    }

    async fn add(&self, raw: &str) -> Result<Value> {
        let pass: SignedRelayPass = raw
            .parse()
            .map_err(|e| IpcError::InvalidParams(format!("{e}")))?;
        if let Some(sub) = pass.body.subject {
            if !self.is_me(&sub) {
                return Err(IpcError::InvalidParams(format!(
                    "this pass is for device {sub}, not this one ({})",
                    self.identity.peer_id()
                )));
            }
        }
        pass.verify_signature()
            .map_err(|e| IpcError::InvalidParams(e.to_string()))?;
        let now = now_secs();
        if now >= pass.body.not_after {
            return Err(IpcError::InvalidParams("this pass has expired".into()));
        }
        let count = self.change_passes(&pass, true).await?;
        Ok(serde_json::to_value(PassInfo::new(count, &pass, now))?)
    }

    /// The one at this place in the list, if it's still the one the user saw there.
    async fn remove(&self, index: usize, seen: Option<&str>) -> Result<Value> {
        let passes = self.passes();
        let pass = index.checked_sub(1).and_then(|i| passes.get(i));
        let pass = pass.filter(|p| seen.is_none_or(|id| id == pass_id(p)));
        let pass = pass.ok_or_else(|| {
            IpcError::NotFound(format!(
                "Relay pass {index} is another one by now: look again."
            ))
        })?;
        self.change_passes(pass, false).await?;
        Ok(serde_json::to_value(PassInfo::new(
            index,
            pass,
            now_secs(),
        ))?)
    }
}

#[async_trait]
impl MethodHandler for RelayMethods {
    async fn call(&self, method: &str, params: Value) -> Result<Value> {
        let field = |name: &str| params.get(name).cloned().unwrap_or(Value::Null);
        match method {
            "relay.status" => self.status().await,
            "relay.list" => self.list(),
            "relay.discover" => self.discover().await,
            "relay.star" => match (field("url"), field("starred").as_bool()) {
                (Value::String(url), Some(starred)) => self.star(url, starred),
                _ => Err(IpcError::InvalidParams(
                    "expected {\"url\": \"...\", \"starred\": bool}".into(),
                )),
            },
            "relay.groups.set" => {
                let groups: Vec<String> = serde_json::from_value(field("groups"))
                    .map_err(|_| IpcError::InvalidParams("expected {\"groups\": [..]}".into()))?;
                self.set_groups(groups)
            }
            "relay.add" => match field("spec") {
                Value::String(spec) => self.add_relay(spec).await,
                _ => Err(IpcError::InvalidParams(
                    "expected {\"spec\": \"wss://...\"}".into(),
                )),
            },
            "relay.remove" => match field("url") {
                Value::String(url) => self.remove_relay(url).await,
                _ => Err(IpcError::InvalidParams(
                    "expected {\"url\": \"...\"}".into(),
                )),
            },
            "relay.pass.issue" => {
                let p: IssueParams = serde_json::from_value(params.clone())
                    .map_err(|e| IpcError::InvalidParams(e.to_string()))?;
                self.issue(p)
            }
            "relay.pass.add" => match field("pass") {
                Value::String(s) => self.add(&s).await,
                _ => Err(IpcError::InvalidParams(
                    "expected {\"pass\": \"fsrp1.|fsrp2.…\"}".into(),
                )),
            },
            "relay.pass.remove" => match field("index").as_u64() {
                Some(i) => self.remove(i as usize, field("id").as_str()).await,
                None => Err(IpcError::InvalidParams("expected {\"index\": n}".into())),
            },
            other => Err(IpcError::NotFound(format!("unknown method {other:?}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// It's the same relay, however its address is written.
    #[test]
    fn a_relay_has_one_name() {
        let same = |all: &[&str], as_: &str| {
            for url in all {
                assert_eq!(norm_relay_key(url), as_, "{url}");
            }
        };
        let r = "wss://r.example";
        same(
            &[r, "relay+wss://r.example/v2/ws", " wss://R.example:443/#x"],
            r,
        );
        same(&["ws://1.2.3.4:80", "ws://1.2.3.4/v2/ws"], "ws://1.2.3.4");
        same(&["quic://r.example:4433#x"], "quic://r.example:4433");
    }

    #[tokio::test]
    async fn relay_methods_passes_star_groups_and_list() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("daemon.toml");
        let cfg = Arc::new(RwLock::new(DaemonConfig::default()));
        let issuer = Identity::generate();
        let holder = Identity::generate();
        let methods = |cfg, path, identity| RelayMethods {
            cfg,
            path,
            identity,
            pool: None,
            serving: None,
            node: NodeSlot::default(),
            lan: None,
            others: OthersSlot::default(),
        };
        let holder_methods = methods(
            Arc::new(RwLock::new(DaemonConfig::default())),
            None,
            holder.clone(),
        );
        let methods = methods(cfg.clone(), Some(cfg_path.clone()), issuer.clone());

        // Issue targeted v1 pass
        let v1 = methods
            .call(
                "relay.pass.issue",
                json!({ "subject": holder.peer_id(), "days": 7 }),
            )
            .await
            .unwrap();
        let v1_str = v1["pass"].as_str().unwrap();
        assert!(v1_str.starts_with("fsrp1."));

        // Issue common + group v2 pass
        let v2 = methods
            .call(
                "relay.pass.issue",
                json!({ "common": true, "group": "crew", "days": 7 }),
            )
            .await
            .unwrap();
        let v2_str = v2["pass"].as_str().unwrap().to_string();
        assert!(v2_str.starts_with("fsrp2."));
        assert_eq!(v2["info"]["common"], true);
        assert_eq!(v2["info"]["group"], "crew");

        // Another peer can add common pass; holder also keeps targeted pass
        holder_methods
            .call("relay.pass.add", json!({ "pass": v1_str }))
            .await
            .unwrap();
        holder_methods
            .call("relay.pass.add", json!({ "pass": v2_str }))
            .await
            .unwrap();
        let st = holder_methods
            .call("relay.status", json!({}))
            .await
            .unwrap();
        assert_eq!(st["passes"].as_array().unwrap().len(), 2);

        // Those it can't use are another identity's, or a newer version's.
        let theirs = json!({ "subject": Identity::generate().peer_id() });
        let theirs = methods.call("relay.pass.issue", theirs).await.unwrap();
        let theirs = theirs["pass"].as_str().unwrap().to_string();
        let kept = [theirs, "fsrp9.newer".to_string()];
        let all = || holder_methods.cfg.read().unwrap().relay.passes.clone();
        {
            let mut mine = holder_methods.cfg.write().unwrap();
            mine.relay.passes.splice(1..1, kept.clone());
        }
        let seen = |i: usize| json!({ "index": i, "id": st["passes"][i - 1]["id"] });
        let remove = |which| holder_methods.call("relay.pass.remove", which);
        let gone = remove(seen(1)).await.unwrap();
        assert_eq!(gone["id"], st["passes"][0]["id"]);
        assert_eq!(all(), [&kept[..], std::slice::from_ref(&v2_str)].concat());
        // Another app shows the list as it was.
        assert!(remove(seen(1)).await.is_err() && remove(seen(2)).await.is_err());
        let v1_again = json!({ "pass": v1_str });
        holder_methods
            .call("relay.pass.add", v1_again)
            .await
            .unwrap();
        assert_eq!(all().len(), 4);
        assert_eq!(all()[..2], kept);

        // Star + groups persist and reflect in relay.list
        methods
            .call(
                "relay.star",
                json!({ "url": "wss://fs.myc.li/v2/ws", "starred": true }),
            )
            .await
            .unwrap();
        methods
            .call(
                "relay.groups.set",
                json!({ "groups": ["crew", "lab", "crew"] }),
            )
            .await
            .unwrap();
        let listed = methods.call("relay.list", json!({})).await.unwrap();
        assert_eq!(listed["groups"], json!(["crew", "lab"]));
        assert!(listed["relays"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["starred"] == true));

        let reloaded = DaemonConfig::load_or_default(&cfg_path).unwrap();
        assert_eq!(reloaded.relay.relay_groups, vec!["crew", "lab"]);
        assert_eq!(reloaded.relay.starred_relays, vec!["wss://fs.myc.li/v2/ws"]);
    }
}
