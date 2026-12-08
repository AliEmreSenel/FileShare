//! `relay.*` IPC methods: relay passes and per-server relay usage.
//!
//! * `relay.status`: passes held, and our standing on each rendezvous server.
//! * `relay.pass.issue`: sign a pass with this device's key, for a relay that
//!   lists this device as a trusted issuer.
//! * `relay.pass.add` / `relay.pass.remove`: manage passes we present.

use crate::config::DaemonConfig;
use async_trait::async_trait;
use fileshare_core::{id::PeerId, store::now_secs, Identity};
use fileshare_ipc::{IpcError, MethodHandler, Result};
use fileshare_rendezvous::{
    client::RendezvousClient,
    pool::RelayPool,
    pass::{RelayPassBody, SignedRelayPass},
    proto::RelayAccess,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    path::PathBuf,
    sync::{Arc, RwLock},
};

/// Parse configured passes, keeping valid ones issued to `identity`.
pub fn parse_passes(raw: &[String], identity: &Identity) -> Vec<SignedRelayPass> {
    let me = identity.peer_id();
    raw.iter()
        .filter_map(|s| match s.parse::<SignedRelayPass>() {
            Ok(p) if p.body.subject != me => {
                tracing::warn!(issuer = %p.body.issuer, "ignoring relay pass issued to another device");
                None
            }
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

/// Split `ws://host:port[/path]#<relay id>` into a URL and an optional key.
pub fn parse_relay_spec(spec: &str) -> std::result::Result<(String, Option<PeerId>), String> {
    let (url, pin) = match spec.split_once('#') {
        Some((u, id)) => (u, Some(id.parse::<PeerId>().map_err(|_| format!("invalid relay id {id:?}"))?)),
        None => (spec, None),
    };
    if !(url.starts_with("ws://") || url.starts_with("wss://")) {
        return Err("relay URL must start with ws:// or wss://".into());
    }
    Ok((url.to_string(), pin))
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PassInfo {
    pub index: usize,
    pub issuer: PeerId,
    pub issuer_fingerprint: String,
    pub subject: PeerId,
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

impl PassInfo {
    pub fn new(index: usize, p: &SignedRelayPass, now: u64) -> Self {
        let b = &p.body;
        Self {
            index,
            issuer: b.issuer,
            issuer_fingerprint: b.issuer.fingerprint(),
            subject: b.subject,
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
    pub subject: PeerId,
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

pub struct RelayMethods {
    cfg: Arc<RwLock<DaemonConfig>>,
    path: Option<PathBuf>,
    identity: Identity,
    pool: Option<RelayPool>,
    serving: Option<crate::relay_serve::ServeStatus>,
}

impl RelayMethods {
    pub fn new(
        cfg: Arc<RwLock<DaemonConfig>>,
        path: Option<PathBuf>,
        identity: Identity,
        pool: Option<RelayPool>,
        serving: Option<crate::relay_serve::ServeStatus>,
    ) -> Self {
        Self { cfg, path, identity, pool, serving }
    }

    fn clients(&self) -> Vec<RendezvousClient> {
        self.pool.as_ref().map(|p| p.home_clients()).unwrap_or_default()
    }

    fn passes(&self) -> Vec<SignedRelayPass> {
        parse_passes(&self.cfg.read().unwrap().relay.passes, &self.identity)
    }

    fn save_passes(&self, passes: &[SignedRelayPass]) -> Result<()> {
        let mut guard = self.cfg.write().unwrap();
        let mut updated = guard.clone();
        updated.relay.passes = passes.iter().map(|p| p.to_string()).collect();
        if let Some(p) = &self.path {
            updated.save(p)?;
        }
        *guard = updated;
        Ok(())
    }

    async fn present(&self, passes: &[SignedRelayPass]) {
        if let Some(pool) = &self.pool {
            pool.set_passes(passes.to_vec()).await;
        }
    }

    async fn status(&self) -> Result<Value> {
        let now = now_secs();
        let passes: Vec<PassInfo> =
            self.passes().iter().enumerate().map(|(i, p)| PassInfo::new(i + 1, p, now)).collect();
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
                match tokio::time::timeout(std::time::Duration::from_secs(5), c.relay_usage()).await {
                    Ok(Ok(u)) => entry["usage"] = serde_json::to_value(u)?,
                    Ok(Err(e)) => entry["error"] = json!(e.to_string()),
                    Err(_) => entry["error"] = json!("timed out"),
                }
            }
            servers.push(entry);
        }
        let serving = self.serving.as_ref().map(|s| s.snapshot());
        Ok(json!({ "device": self.identity.peer_id(), "passes": passes, "servers": servers, "serving": serving }))
    }

    fn issue(&self, p: IssueParams) -> Result<Value> {
        let days = p.days.unwrap_or(30);
        if days == 0 || days > 3_650 {
            return Err(IpcError::InvalidParams("days must be between 1 and 3650".into()));
        }
        let mut body = RelayPassBody::new(self.identity.peer_id(), p.subject, now_secs(), days * 86_400);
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
        let pass: SignedRelayPass =
            raw.parse().map_err(|e| IpcError::InvalidParams(format!("{e}")))?;
        if pass.body.subject != self.identity.peer_id() {
            return Err(IpcError::InvalidParams(format!(
                "this pass is for device {}, not this one ({})",
                pass.body.subject,
                self.identity.peer_id()
            )));
        }
        pass.verify_signature().map_err(|e| IpcError::InvalidParams(e.to_string()))?;
        let now = now_secs();
        if now >= pass.body.not_after {
            return Err(IpcError::InvalidParams("this pass has expired".into()));
        }
        let mut passes = self.passes();
        passes.retain(|p| p != &pass);
        passes.push(pass.clone());
        self.save_passes(&passes)?;
        self.present(&passes).await;
        Ok(serde_json::to_value(PassInfo::new(passes.len(), &pass, now))?)
    }

    async fn remove(&self, index: usize) -> Result<Value> {
        let mut passes = self.passes();
        if index == 0 || index > passes.len() {
            return Err(IpcError::NotFound(format!("no relay pass #{index}")));
        }
        let removed = passes.remove(index - 1);
        self.save_passes(&passes)?;
        self.present(&passes).await;
        Ok(serde_json::to_value(PassInfo::new(index, &removed, now_secs()))?)
    }
}

#[async_trait]
impl MethodHandler for RelayMethods {
    async fn call(&self, method: &str, params: Value) -> Result<Value> {
        let field = |name: &str| params.get(name).cloned().unwrap_or(Value::Null);
        match method {
            "relay.status" => self.status().await,
            "relay.pass.issue" => {
                let p: IssueParams = serde_json::from_value(params.clone())
                    .map_err(|e| IpcError::InvalidParams(e.to_string()))?;
                self.issue(p)
            }
            "relay.pass.add" => match field("pass") {
                Value::String(s) => self.add(&s).await,
                _ => Err(IpcError::InvalidParams("expected {\"pass\": \"fsrp1.…\"}".into())),
            },
            "relay.pass.remove" => match field("index").as_u64() {
                Some(i) => self.remove(i as usize).await,
                None => Err(IpcError::InvalidParams("expected {\"index\": n}".into())),
            },
            other => Err(IpcError::NotFound(format!("unknown method {other:?}"))),
        }
    }
}
