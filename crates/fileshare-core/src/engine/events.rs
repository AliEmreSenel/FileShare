//! Events and summaries exposed to UIs (GUI, TUI, CLI, daemon IPC).

use crate::{
    id::PeerId,
    manifest::TransferId,
    store::Status,
    transport::LinkInfo,
    wire::Role,
};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FileSummary {
    pub index: u32,
    pub path: String,
    pub size: u64,
    /// Hex BLAKE3 root the content is verified against.
    pub root: String,
    pub mime: Option<String>,
    pub accepted: bool,
    pub bytes_done: u64,
    /// Receiver: where this file will be (or was) written.
    pub destination: Option<PathBuf>,
    pub complete: bool,
    /// Why this file could not be sent, if it could not.
    #[serde(default)]
    pub failed: Option<String>,
}

/// Which chunks of one file are across (received, or for a sender, sent),
/// squeezed into at most 256 cells: 0 means none of a cell's chunks, 255 all.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkMap {
    pub index: u32,
    pub chunks: u64,
    pub cells: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransferSummary {
    pub id: TransferId,
    pub role: Role,
    pub peer: PeerId,
    pub peer_name: Option<String>,
    pub peer_fingerprint: String,
    pub peer_verified: bool,
    /// Words both sides can compare to rule out a man in the middle.
    pub sas: String,
    pub status: Status,
    pub paused_local: bool,
    pub paused_remote: bool,
    pub message: Option<String>,
    pub files: Vec<FileSummary>,
    pub bytes_total: u64,
    pub bytes_done: u64,
    pub dest_dir: Option<PathBuf>,
    /// Paths currently carrying this transfer (direct/relayed, transport).
    pub paths: Vec<LinkInfo>,
    pub created_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    /// A new offer awaits the user's decision.
    OfferReceived { transfer: TransferSummary },
    /// Status, pause state or file-level change.
    TransferUpdated { transfer: TransferSummary },
    Progress { id: TransferId, bytes_done: u64, bytes_total: u64 },
    FileCompleted { id: TransferId, index: u32, path: PathBuf },
    SessionUp { peer: PeerId, info: LinkInfo, suite: String },
    SessionDown { peer: PeerId, reason: String },
    /// What we know about a peer changed (e.g. it told us its name).
    PeerUpdated { peer: PeerId },
    /// Something the user should know about (integrity failure, source
    /// changed, peer key mismatch ...).
    Warning { id: Option<TransferId>, peer: Option<PeerId>, message: String },
}
