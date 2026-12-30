//! `relay.*` IPC methods: relay passes, discovery, health, and per-server usage.
//!
//! * `relay.status`: passes held, and our standing on each rendezvous server.
//! * `relay.list`: merged configured, discovered, and live relays with health/RTT.
//! * `relay.discover`: run multi-channel discovery (DHT, Nostr, LAN, verified contacts).
//! * `relay.add` / `relay.remove`: manage `relay.use_relays`.
//! * `relay.pass.issue`: sign a pass with this device's key.
//! * `relay.pass.add` / `relay.pass.remove`: manage passes we present.

mod find;
#[cfg(not(target_os = "wasi"))]
mod serve;

use super::discovery::LanHandle;
use crate::{
    config::DaemonConfig,
    module::{Module, NodeSlot, Setup},
};
use async_trait::async_trait;
use fileshare_core::{engine::Node, id::PeerId, store::now_secs, Identity};
use fileshare_ipc::{
    module::{Capability, Kind, Manifest},
    IpcError, MethodHandler, Result,
};
use fileshare_rendezvous::{
    client::RendezvousClient,
    pass::{RelayPassBody, SignedRelayPass},
    pool::{RelayHealthSnapshot, RelayPool, RelayTarget},
    proto::RelayAccess,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashMap},
    path::PathBuf,
    sync::{Arc, RwLock},
};

/// Serving as a relay for others (`relay.serve`), using other people's, and
/// `relay.*`.
pub struct Relay;

#[async_trait]
impl Module for Relay {
    fn about(&self) -> Manifest {
        Manifest::built_in(
            "relay",
            Kind::Service,
            "Relays",
            "Go through a server or another device when nothing else works.",
            &[Capability::Connect],
        )
    }
    fn setting(&self) -> Option<&'static str> {
        Some("transports.relay")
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
            setup.run(move |node, shut| serving.advertise(node, pool, lan, shut));
        }
        let methods = RelayMethods {
            cfg: cfg.clone(),
            path: setup.config_path.clone(),
            identity: identity.clone(),
            pool: pool.clone(),
            serving: status.clone(),
            node: setup.node.clone(),
            lan: lan.clone(),
        };
        setup.methods("relay.", Arc::new(methods));
        if let Some(pool) = pool {
            setup.run(move |node, shut| find::find(cfg, identity, pool, node, lan, status, shut));
        }
        Ok(())
    }
}

/// Parse configured passes, keeping valid ones issued to `me`, and common ones
/// (`subject: None`).
pub fn parse_passes(raw: &[String], me: PeerId) -> Vec<SignedRelayPass> {
    raw.iter()
        .filter_map(|s| match s.parse::<SignedRelayPass>() {
            // Another device's, if anyone's.
            Ok(p) if p.body.subject.is_some_and(|sub| sub != me) => None,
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

/// Whether that server is from the settings.
fn is_chosen(cfg: &DaemonConfig, url: &str) -> bool {
    let (servers, relays) = (&cfg.discovery.rendezvous_servers, &cfg.relay.use_relays);
    let mut all = servers.iter().chain(relays);
    all.any(|known| norm_relay_key(known) == norm_relay_key(url))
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
    serving: find::ServeStatus,
    node: NodeSlot,
    lan: Option<LanHandle>,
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

    fn passes(&self) -> Vec<SignedRelayPass> {
        let all = self.cfg.read().unwrap().relay.passes.clone();
        parse_passes(&all, self.identity.peer_id())
    }

    fn update_cfg<F, R>(&self, f: F) -> Result<R>
    where
        F: FnOnce(&mut DaemonConfig) -> std::result::Result<R, IpcError>,
    {
        DaemonConfig::change(&self.cfg, self.path.as_deref(), None, f)
    }

    /// Takes `pass` out, and puts it at the end if it's to be there. The others
    /// stay as they are: they may be another device's, or a newer version's.
    async fn change_passes(&self, pass: &SignedRelayPass, there: bool) -> Result<usize> {
        self.update_cfg(|updated| {
            let all = &mut updated.relay.passes;
            all.retain(|p| p.parse::<SignedRelayPass>().ok().as_ref() != Some(pass));
            all.extend(there.then(|| pass.to_string()));
            Ok(())
        })?;
        let now = self.passes();
        let count = now.len();
        if let Some(pool) = &self.pool {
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
        let serving = self.serving.snapshot();
        Ok(
            json!({ "device": self.identity.peer_id(), "passes": passes, "servers": servers, "serving": serving }),
        )
    }

    fn list(&self) -> Result<Value> {
        let cfg = self.cfg.read().unwrap().clone();
        #[derive(Default, Serialize)]
        struct Entry {
            url: String,
            #[serde(skip_serializing_if = "Option::is_none")]
            peer_id: Option<PeerId>,
            connected: bool,
            configured: bool,
            source: String,
            access: String,
            #[serde(skip_serializing_if = "Option::is_none")]
            ewma_rtt_ms: Option<u32>,
            consecutive_failures: u32,
            quarantined: bool,
            priority: i32,
        }

        let mut map: BTreeMap<String, Entry> = BTreeMap::new();
        fn ensure_entry<'a>(map: &'a mut BTreeMap<String, Entry>, url: &str) -> &'a mut Entry {
            map.entry(norm_relay_key(url)).or_insert_with(|| Entry {
                url: url.to_string(),
                source: "discovered".to_string(),
                access: "open".to_string(),
                ..Default::default()
            })
        }

        for url in &cfg.discovery.rendezvous_servers {
            let e = ensure_entry(&mut map, url);
            e.configured = true;
            e.source = "rendezvous".to_string();
        }
        for spec in &cfg.relay.use_relays {
            if let Ok((url, pin)) = parse_relay_spec(spec) {
                let e = ensure_entry(&mut map, &url);
                if !e.configured {
                    e.configured = true;
                    e.source = "use_relays".to_string();
                }
                if pin.is_some() {
                    e.peer_id = pin;
                }
            }
        }
        for d in self.serving.snapshot().discovered {
            let e = ensure_entry(&mut map, &d.url);
            if e.source == "discovered" {
                e.source = d.source;
            }
            e.access = d.access;
            if d.peer_id.is_some() {
                e.peer_id = d.peer_id;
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
            let e = ensure_entry(&mut map, c.url());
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
            }
        }

        for (k, h) in health_by_key {
            if let Some(e) = map.get_mut(&k) {
                e.ewma_rtt_ms = h.ewma_rtt_ms;
                e.consecutive_failures = h.consecutive_failures;
                e.quarantined = h.quarantined;
                e.priority = h.priority;
            }
        }

        let mut relays: Vec<Entry> = map.into_values().collect();
        relays.sort_by(|a, b| {
            b.connected
                .cmp(&a.connected)
                .then_with(|| b.priority.cmp(&a.priority))
                .then_with(|| a.url.cmp(&b.url))
        });

        Ok(json!({ "relays": relays }))
    }

    async fn discover(&self) -> Result<Value> {
        let cfg = self.cfg.read().unwrap().clone();
        let (node, lan) = (self.node.get(), self.lan.as_ref());
        let discovered = find::discover_once(&cfg, &self.identity, node, lan, &self.serving).await;
        Ok(json!({ "discovered": discovered }))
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
        let removed_cfg = self.update_cfg(|cfg| Ok(take_relays(cfg, &key)))?;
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
        let mut body =
            RelayPassBody::new(self.identity.peer_id(), subject, now_secs(), days * 86_400);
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
            if sub != self.identity.peer_id() {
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
    async fn passes_are_given_and_kept() {
        let issuer = Identity::generate();
        let holder = Identity::generate();
        let methods = |identity| RelayMethods {
            cfg: Arc::default(),
            path: None,
            identity,
            pool: None,
            serving: find::ServeStatus::default(),
            node: NodeSlot::default(),
            lan: None,
        };
        let holder_methods = methods(holder.clone());
        let methods = methods(issuer.clone());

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

        // And one for anyone
        let v2 = methods
            .call("relay.pass.issue", json!({ "common": true, "days": 7 }))
            .await
            .unwrap();
        let v2_str = v2["pass"].as_str().unwrap().to_string();
        assert!(v2_str.starts_with("fsrp2."));
        assert_eq!(v2["info"]["common"], true);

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

        // Those it can't use are another device's, or a newer version's.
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
    }
}
