//! JSON-RPC 2.0 wire types and method request/response payloads matching `docs/IPC.md`.

use fileshare_core::{
    engine::{Event, Ranges, Version},
    id::PeerId,
    manifest::{without_mark, Share, TransferId},
    store::{path, FilePriority, PeerEntry, RateLimits},
    transport::Address,
};
use serde::{Deserialize, Deserializer, Serialize};
use std::{collections::HashMap, path::PathBuf};

pub const JSONRPC_VERSION: &str = "2.0";

/// JSON-RPC 2.0 request identifier.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RpcId {
    Int(i64),
    Str(String),
}

impl From<u64> for RpcId {
    fn from(v: u64) -> Self {
        Self::Int(v as i64)
    }
}

impl From<i64> for RpcId {
    fn from(v: i64) -> Self {
        Self::Int(v)
    }
}

impl From<String> for RpcId {
    fn from(v: String) -> Self {
        Self::Str(v)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RpcRequest {
    pub jsonrpc: String,
    pub id: RpcId,
    pub method: String,
    #[serde(default)]
    pub params: serde_json::Value,
}

impl RpcRequest {
    pub fn new(id: impl Into<RpcId>, method: impl Into<String>, params: serde_json::Value) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id: id.into(),
            method: method.into(),
            params,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RpcResponse {
    pub jsonrpc: String,
    pub id: RpcId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

impl RpcResponse {
    pub fn ok(id: RpcId, result: serde_json::Value) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: RpcId, code: i64, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id,
            result: None,
            error: Some(RpcError {
                code,
                message: message.into(),
            }),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RpcNotification {
    pub jsonrpc: String,
    pub method: String,
    pub params: Event,
}

impl RpcNotification {
    pub fn event(event: Event) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_string(),
            method: "event".to_string(),
            params: event,
        }
    }
}

/// Either a response to a request or an unsolicited `"event"` notification.
#[derive(Clone, Debug)]
pub enum ServerMessage {
    Response(RpcResponse),
    Notification(Box<RpcNotification>),
}

pub fn decode_server_message(line: &str) -> Result<ServerMessage, serde_json::Error> {
    let val: serde_json::Value = serde_json::from_str(line)?;
    if val.get("id").is_some_and(|v| !v.is_null()) {
        Ok(ServerMessage::Response(serde_json::from_value(val)?))
    } else {
        Ok(ServerMessage::Notification(serde_json::from_value(val)?))
    }
}

// ---------------------------------------------------------------------------
// Method constants
// ---------------------------------------------------------------------------

pub mod methods {
    pub const STATUS: &str = "status";
    pub const SUBSCRIBE: &str = "subscribe";
    pub const TRANSFERS_LIST: &str = "transfers.list";
    pub const TRANSFERS_GET: &str = "transfers.get";
    pub const TRANSFERS_FILES: &str = "transfers.files";
    pub const TRANSFERS_BROWSE: &str = "transfers.browse";
    pub const TRANSFERS_BROUGHT: &str = "transfers.brought";
    pub const TRANSFERS_PICKED: &str = "transfers.picked";
    pub const TRANSFERS_MAP: &str = "transfers.map";
    pub const SEND: &str = "send";
    pub const ACCEPT: &str = "accept";
    pub const REJECT: &str = "reject";
    pub const PAUSE: &str = "pause";
    pub const RESUME: &str = "resume";
    pub const RETRY: &str = "retry";
    pub const FINISH_WITHOUT: &str = "finish_without";
    pub const TRANSFERS_SET_LIMIT: &str = "transfers.set_limit";
    pub const TRANSFERS_SET_PRIORITY: &str = "transfers.set_priority";
    pub const TRANSFERS_ALLOW_METERED: &str = "transfers.allow_metered";
    pub const ACTIVITY_GET: &str = "activity.get";
    pub const CANCEL: &str = "cancel";
    pub const REMOVE: &str = "remove";
    pub const PEERS_LIST: &str = "peers.list";
    pub const PEERS_UPDATE: &str = "peers.update";
    pub const PEERS_ADD: &str = "peers.add";
    pub const PEERS_NEARBY: &str = "peers.nearby";
    pub const PEERS_DISCOVERABLE: &str = "peers.discoverable";
    pub const PEERS_REMOVE: &str = "peers.remove";
    pub const PEERS_BLOCK: &str = "peers.block";
    pub const CODE_CREATE: &str = "code.create";
    pub const CODE_PAIR: &str = "code.pair";
    pub const CODE_REVOKE: &str = "code.revoke";
    pub const QR_MINE: &str = "qr.mine";
    pub const QR_IMPORT: &str = "qr.import";
    pub const CONFIG_GET: &str = "config.get";
    pub const CONFIG_SET: &str = "config.set";
    pub const SHUTDOWN: &str = "shutdown";
}

// ---------------------------------------------------------------------------
// Method params & results (docs/IPC.md)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusResult {
    pub peer_id: PeerId,
    pub fingerprint: String,
    pub name: Option<String>,
    pub listen: Vec<Address>,
    pub discovery: Vec<String>,
    pub version: String,
    /// The folder with its key, its contacts and its transfers. Whoever stops it
    /// waits for its lock there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<PathBuf>,
    /// The network is metered (mobile data ...), as far as we can tell.
    #[serde(default)]
    pub metered: bool,
    /// Transfers wait for an unmetered network.
    #[serde(default)]
    pub pause_on_metered: bool,
    /// App-wide speed limits.
    #[serde(default)]
    pub limits: RateLimits,
    /// Devices it's connected to.
    #[serde(default)]
    pub connected: Vec<PeerId>,
    /// Those whose version of FileShare is too different to send each other files.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub versions: HashMap<PeerId, Version>,
    /// The servers through which devices find each other, if any are used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub servers: Option<Servers>,
    /// Settings were changed that only count once FileShare was started again.
    #[serde(default)]
    pub restart: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Servers {
    pub set: usize,
    pub connected: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetLimitParams {
    #[serde(deserialize_with = "de_transfer_id")]
    pub id: TransferId,
    /// Bytes per second; `null` or 0 removes the limit.
    #[serde(default)]
    pub limit: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetPriorityParams {
    #[serde(deserialize_with = "de_transfer_id")]
    pub id: TransferId,
    pub files: Ranges,
    pub priority: FilePriority,
}

/// The last `seconds` seconds of network and disk activity.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityParams {
    #[serde(default)]
    pub seconds: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowMeteredParams {
    #[serde(deserialize_with = "de_transfer_id")]
    pub id: TransferId,
    pub allow: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferIdParams {
    #[serde(deserialize_with = "de_transfer_id")]
    pub id: TransferId,
}

/// Some of the files of a transfer, from this one on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilesParams {
    #[serde(deserialize_with = "de_transfer_id")]
    pub id: TransferId,
    /// `transfers.browse`: what's in this one, `a/b`. Empty for what's outermost.
    #[serde(default)]
    pub folder: String,
    #[serde(default)]
    pub from: u64,
    #[serde(default = "a_page")]
    pub most: usize,
}

/// Where a file is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathParams {
    #[serde(with = "path")]
    pub path: PathBuf,
}

fn a_page() -> usize {
    1000
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendParams {
    pub to: String,
    #[serde(with = "path::all")]
    pub paths: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// The modules that may change what's sent, by their ids. Without this,
    /// those that always do.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modules: Option<Vec<String>>,
    /// Who else is sent the same, and passes on what they have.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share: Option<Share>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendResult {
    pub id: TransferId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptParams {
    #[serde(deserialize_with = "de_transfer_id")]
    pub id: TransferId,
    /// Which of its files, by their numbers. All without this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files: Option<Ranges>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "path::option"
    )]
    pub dest_dir: Option<PathBuf>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CancelParams {
    #[serde(deserialize_with = "de_transfer_id")]
    pub id: TransferId,
    /// Delete what's complete already, too.
    #[serde(default)]
    pub delete: bool,
}

fn de_transfer_id<'de, D>(de: D) -> std::result::Result<TransferId, D::Error>
where
    D: Deserializer<'de>,
{
    let val = serde_json::Value::deserialize(de)?;
    match val {
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.len() == 36 && trimmed.chars().filter(|&c| c == '-').count() == 4 {
                let compact: String = trimmed.chars().filter(|&c| c != '-').collect();
                compact.parse().map_err(serde::de::Error::custom)
            } else {
                trimmed.parse().map_err(serde::de::Error::custom)
            }
        }
        other => serde_json::from_value(other).map_err(serde::de::Error::custom),
    }
}

fn de_peer_id<'de, D>(de: D) -> std::result::Result<PeerId, D::Error>
where
    D: Deserializer<'de>,
{
    let val = serde_json::Value::deserialize(de)?;
    match val {
        serde_json::Value::String(s) => s.parse().map_err(serde::de::Error::custom),
        other => serde_json::from_value(other).map_err(serde::de::Error::custom),
    }
}

/// Another one, or none any more. Its name may be no text.
mod folder {
    use super::*;

    pub fn serialize<S: serde::Serializer>(
        to: &Option<Option<PathBuf>>,
        s: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        path::option::serialize(&to.clone().flatten(), s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> std::result::Result<Option<Option<PathBuf>>, D::Error> {
        path::option::deserialize(d).map(Some)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeersUpdateParams {
    #[serde(deserialize_with = "de_peer_id")]
    pub peer: PeerId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_accept: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "folder")]
    pub dest_dir: Option<Option<PathBuf>>,
    /// Speed limits for this device (replaces the previous ones).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<RateLimits>,
    /// Always ask about its files, whatever else lets them be taken.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asks: Option<bool>,
}

impl PeersUpdateParams {
    /// Nothing changes about this one yet.
    pub fn of(peer: PeerId) -> Self {
        Self {
            peer,
            name: None,
            verified: None,
            auto_accept: None,
            dest_dir: None,
            limits: None,
            asks: None,
        }
    }
}

/// Someone who can be sent to, as the user has it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Known {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The same without what tells them from others who are called that, if
    /// there are any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plain: Option<String>,
    /// Their files are taken without asking, from where it's sure that it's them.
    pub accepts: bool,
    /// All that lead to them. The first is the one to use.
    pub ways: Vec<Way>,
}

/// One way to reach someone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Way {
    /// What `send` takes: a device's key, or `<module>://...`.
    pub to: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub sure: bool,
}

impl Known {
    /// Everyone who can be sent to, as a FileShare that has them says.
    pub async fn all(of: &dyn crate::Backend) -> crate::Result<Vec<Self>> {
        let all = of.call_ext("people.list", serde_json::Value::Null).await?;
        Ok(serde_json::from_value(all)?)
    }

    /// The devices, of which only those have `auto_accept` whose files are
    /// taken without asking, whyever.
    pub async fn devices(of: &dyn crate::Backend) -> crate::Result<Vec<PeerEntry>> {
        let mut devices = of.peers_list().await?;
        if let Ok(all) = Self::all(of).await {
            for p in &mut devices {
                p.auto_accept = p.peer.is_some_and(|id| Self::taken(&all, &id.to_string()));
            }
        }
        Ok(devices)
    }

    /// The ways to whom the user means by `name`: someone, or one of the ways to
    /// them. That's what they're shown as, or else what several of them are
    /// called.
    pub fn called<'a>(all: &'a [Self], name: &str) -> Vec<&'a Way> {
        let they = |name_of: fn(&Self) -> &Option<String>| -> Vec<&Way> {
            let named = |p: &&Self| name_of(p).as_deref() == Some(name);
            all.iter()
                .filter(named)
                .filter_map(|p| p.ways.first())
                .collect()
        };
        let mut found = they(|p| &p.name);
        if found.is_empty() {
            found = they(|p| &p.plain);
        }
        if found.is_empty() {
            found = Self::ways_called(all, name);
        }
        // Who was checked rather than who just says so.
        if found.iter().any(|w| w.sure) {
            found.retain(|w| w.sure);
        }
        found
    }

    /// Those of all ways that are called that, in the same way.
    pub fn ways_called<'a>(all: &'a [Self], name: &str) -> Vec<&'a Way> {
        let ways = || all.iter().flat_map(|p| &p.ways);
        let shown: Vec<_> = ways().filter(|w| w.name.as_deref() == Some(name)).collect();
        if !shown.is_empty() {
            return shown;
        }
        let plain = |w: &&Way| {
            let (shown, peer) = (w.name.as_deref(), w.to.parse().ok());
            shown.zip(peer).and_then(|(n, p)| without_mark(n, &p)) == Some(name)
        };
        ways().filter(plain).collect()
    }

    /// Who's at `at`, and the way to it. An account may have several devices,
    /// which may be somebody's too.
    pub fn at<'a>(all: &'a [Self], at: &str) -> Option<(&'a Self, &'a Way)> {
        let ways = all.iter().flat_map(|p| p.ways.iter().map(move |w| (p, w)));
        let leads = ways.filter(|(_, w)| {
            let rest = at.strip_prefix(&w.to);
            rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        });
        leads.max_by_key(|(_, w)| w.to.len())
    }

    /// What someone's in a group as: only a FileShare device can pass on what
    /// it's sent.
    pub fn in_groups(&self) -> Option<&str> {
        let device = |w: &&Way| w.to.parse::<PeerId>().is_ok();
        let way = self.ways.iter().find(device).or(self.ways.first());
        way.map(|w| w.to.as_str())
    }

    /// Whether what's sent from there is taken without asking.
    pub fn taken(all: &[Self], at: &str) -> bool {
        Self::at(all, at).is_some_and(|(they, way)| they.accepts && way.sure)
    }
}

/// Several people who can be sent to at once.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group {
    /// `group://...`: what [`Self::send`] takes.
    pub to: String,
    pub name: String,
    /// Who made it, and says who's in it. None if that's the user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<GroupPerson>,
    /// The user was asked to be in it, and hasn't answered.
    #[serde(default)]
    pub asks: bool,
    /// Everyone else.
    pub people: Vec<GroupPerson>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupPerson {
    /// What `send` takes.
    pub to: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// They pass on what's sent to the group, or don't want to. None: they
    /// haven't said.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shares: Option<bool>,
    /// They did, and don't want to any more.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub left: bool,
    /// Their device doesn't know of the group yet.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unheard: bool,
    /// Who made the group let them in since the user joined, or last heard who
    /// is in it. Nothing's sent to the group until the user was told.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub new: bool,
}

/// What became of sending to one of a group.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sent {
    pub to: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<TransferId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl Sent {
    /// Who isn't sent anything, and why: the same reason once.
    pub fn missed(all: &[Self]) -> Option<String> {
        let mut why: Vec<(&str, Vec<&str>)> = Vec::new();
        for (sent, e) in all.iter().filter_map(|s| Some((s, s.error.as_deref()?))) {
            let who = sent.name.as_deref().unwrap_or(&sent.to);
            match why.iter_mut().find(|(known, _)| *known == e) {
                Some((_, people)) => people.push(who),
                None => why.push((e, vec![who])),
            }
        }
        let said = why.iter().map(|(why, who)| {
            let (last, rest) = who.split_last().expect("one at least");
            match rest {
                [] => format!("Not sent to {last}: {why}"),
                _ => format!("Not sent to {} and {last}: {why}", rest.join(", ")),
            }
        });
        let said: Vec<_> = said.collect();
        (!said.is_empty()).then(|| said.join(" "))
    }
}

impl Group {
    pub const SCHEME: &str = "group://";

    pub fn id(&self) -> Option<TransferId> {
        self.to.strip_prefix(Self::SCHEME)?.parse().ok()
    }

    pub async fn all(of: &dyn crate::Backend) -> crate::Result<Vec<Self>> {
        let all = of.call_ext("groups.list", serde_json::Value::Null).await?;
        Ok(serde_json::from_value(all)?)
    }

    /// Send to everyone in it, `p.to`. An error only if nobody's sent anything.
    pub async fn send(of: &dyn crate::Backend, p: SendParams) -> crate::Result<Vec<Sent>> {
        let sent = of.call_ext("groups.send", serde_json::to_value(p)?).await?;
        Ok(serde_json::from_value(sent)?)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeersAddParams {
    #[serde(deserialize_with = "de_peer_id")]
    pub peer: PeerId,
    pub addresses: Vec<Address>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeCreateParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeCreateResult {
    pub code: String,
    pub qr_uri: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodePairParams {
    pub code: String,
}

/// `code.revoke`: a code from `code.create`, or just its nameplate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeRevokeParams {
    pub code: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerParams {
    #[serde(deserialize_with = "de_peer_id")]
    pub peer: PeerId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoverableParams {
    pub secs: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeersBlockParams {
    #[serde(deserialize_with = "de_peer_id")]
    pub peer: PeerId,
    #[serde(default = "yes")]
    pub blocked: bool,
}

fn yes() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerResult {
    pub peer: PeerId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QrMineResult {
    pub uri: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QrImportParams {
    pub uri: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigGetParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigSetParams {
    pub key: String,
    pub value: serde_json::Value,
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStringExt;

    /// The names of some files aren't text.
    #[test]
    fn a_name_that_isnt_text() {
        fn same<T: Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug>(it: T) {
            let there = serde_json::to_string(&it).unwrap();
            assert_eq!(serde_json::from_str::<T>(&there).unwrap(), it);
        }
        let text = PathBuf::from("/a/b");
        let odd = PathBuf::from(std::ffi::OsString::from_vec(b"/a/Caf\xe9".into()));
        same(SendParams {
            paths: vec![text.clone(), odd.clone()],
            ..Default::default()
        });
        for dir in [None, Some(text), Some(odd)] {
            same(AcceptParams {
                id: TransferId([1; 16]),
                files: None,
                dest_dir: dir.clone(),
            });
            let update = |dest_dir| PeersUpdateParams {
                peer: PeerId([1; 32]),
                name: None,
                verified: None,
                auto_accept: None,
                dest_dir,
                limits: None,
                asks: None,
            };
            same(update(Some(dir.clone())));
            same(update(None));
            serde_json::to_string(&Event::FileCompleted {
                id: TransferId([1; 16]),
                index: 0,
                path: dir.unwrap_or_default(),
            })
            .unwrap();
        }
    }
}
