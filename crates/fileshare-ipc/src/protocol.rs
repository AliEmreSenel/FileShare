//! JSON-RPC 2.0 wire types and method request/response payloads matching `docs/IPC.md`.

use fileshare_core::{
    discovery::PeerRecord,
    engine::{Event, TransferSummary},
    id::PeerId,
    manifest::TransferId,
    store::{FilePriority, PeerEntry, RateLimits},
    transport::Address,
};
use serde::{Deserialize, Deserializer, Serialize};
use std::path::PathBuf;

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
    Notification(RpcNotification),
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
    pub const TRANSFERS_MAP: &str = "transfers.map";
    pub const SEND: &str = "send";
    pub const ACCEPT: &str = "accept";
    pub const REJECT: &str = "reject";
    pub const PAUSE: &str = "pause";
    pub const RESUME: &str = "resume";
    pub const RETRY: &str = "retry";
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

    pub const BLIP_STATUS: &str = "blip.status";
    pub const BLIP_LOGIN_REQUEST_CODE: &str = "blip.login.request_code";
    pub const BLIP_LOGIN_COMPLETE: &str = "blip.login.complete";
    pub const BLIP_LOGOUT: &str = "blip.logout";
    pub const BLIP_CONTACTS: &str = "blip.contacts";
    pub const BLIP_SET_CONTACT: &str = "blip.set_contact";
    pub const BLIP_SEARCH: &str = "blip.search";
    pub const BLIP_SEND: &str = "blip.send";
    pub const BLIP_ACCEPT: &str = "blip.accept";
    pub const BLIP_REJECT: &str = "blip.reject";
    pub const BLIP_PAUSE: &str = "blip.pause";
    pub const BLIP_RESUME: &str = "blip.resume";
    pub const BLIP_CANCEL: &str = "blip.cancel";
    pub const BLIP_TRANSFERS: &str = "blip.transfers";
    pub const BLIP_SET_LEVEL: &str = "blip.set_level";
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
    /// The network is metered (mobile data ...), as far as we can tell.
    #[serde(default)]
    pub metered: bool,
    /// Transfers wait for an unmetered network.
    #[serde(default)]
    pub pause_on_metered: bool,
    /// App-wide speed limits.
    #[serde(default)]
    pub limits: RateLimits,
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
    pub files: Vec<u32>,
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendParams {
    pub to: String,
    pub paths: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_identity: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendResult {
    pub id: TransferId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptParams {
    #[serde(deserialize_with = "de_transfer_id")]
    pub id: TransferId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files: Option<Vec<u32>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dest_dir: Option<PathBuf>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectParams {
    #[serde(deserialize_with = "de_transfer_id")]
    pub id: TransferId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CancelParams {
    #[serde(deserialize_with = "de_transfer_id")]
    pub id: TransferId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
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

fn deserialize_double_option<'de, T, D>(de: D) -> std::result::Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    Deserialize::deserialize(de).map(Some)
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
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_double_option"
    )]
    pub dest_dir: Option<Option<PathBuf>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_double_option"
    )]
    pub preferred_identity: Option<Option<String>>,
    /// Speed limits for this device (replaces the previous ones).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<RateLimits>,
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

pub type TransfersListResult = Vec<TransferSummary>;
pub type PeersListResult = Vec<PeerEntry>;
pub type PeersNearbyResult = Vec<PeerRecord>;

// ---------------------------------------------------------------------------
// Blip interoperability types (docs/IPC.md)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BlipInteropLevel {
    #[default]
    Off,
    #[serde(alias = "signaling_only")]
    Signaling,
    Full,
}

impl std::fmt::Display for BlipInteropLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Off => f.write_str("off"),
            Self::Signaling => f.write_str("signaling"),
            Self::Full => f.write_str("full"),
        }
    }
}

impl std::str::FromStr for BlipInteropLevel {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" => Ok(Self::Off),
            "signaling" | "signaling_only" => Ok(Self::Signaling),
            "full" => Ok(Self::Full),
            other => Err(format!(
                "invalid Blip level {other:?} (expected off, signaling, or full)"
            )),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlipStatus {
    pub available: bool,
    pub enabled: bool,
    pub level: BlipInteropLevel,
    pub logged_in: bool,
    pub connected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlipLoginRequestCodeParams {
    pub email: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlipRequestCodeResult {
    pub sent: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlipLoginCompleteParams {
    pub code: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlipLoginResult {
    pub user_id: String,
    pub email: String,
    pub device_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlipDeviceInfo {
    pub user_id: String,
    pub device_id: String,
    pub handle: String,
    pub address: String,
    pub contact_name: String,
    pub device_name: String,
    pub online: bool,
    pub pushable: bool,
    pub is_contact: bool,
    /// Set when this Blip device runs FileShare and has proven it: its
    /// FileShare peer ID. Transfers with it use FileShare's own protocol
    /// ("FileShare over Blip").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fileshare_peer: Option<String>,
    /// One of the signed-in account's own other devices.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_self: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlipSearchParams {
    pub query: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlipSendParams {
    pub to: String,
    pub paths: Vec<PathBuf>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlipAcceptParams {
    #[serde(deserialize_with = "de_transfer_id")]
    pub id: TransferId,
    #[serde(default, alias = "dest_dir", skip_serializing_if = "Option::is_none")]
    pub dest: Option<PathBuf>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BlipTransferSummary {
    pub protocol: String,
    pub blip_user_id: String,
    pub blip_device_id: String,
    #[serde(flatten)]
    pub summary: TransferSummary,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlipSetLevelParams {
    pub level: BlipInteropLevel,
}
