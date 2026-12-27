//! Events and summaries exposed to UIs (GUI, TUI, CLI, daemon IPC).

use crate::{
    id::PeerId,
    manifest::TransferId,
    store::{FilePriority, Status},
    transport::LinkInfo,
    wire::Role,
};
use serde::{Deserialize, Serialize};
use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
use tokio::sync::broadcast;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FileSummary {
    pub index: u32,
    pub path: String,
    pub size: u64,
    /// Hex BLAKE3 root the content is verified against.
    pub root: String,
    pub mime: Option<String>,
    /// When it was changed last, in seconds since 1970, as the sender says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtime: Option<i64>,
    pub accepted: bool,
    pub bytes_done: u64,
    /// Receiver: where this file will be (or was) written.
    #[serde(default, with = "crate::store::path::option")]
    pub destination: Option<PathBuf>,
    pub complete: bool,
    /// Why this file could not be sent, if it could not.
    #[serde(default)]
    pub failed: Option<String>,
    /// Why it's tried again once all others are there, if it is.
    #[serde(default)]
    pub waits: Option<String>,
    /// Receiver: download priority.
    #[serde(default)]
    pub priority: FilePriority,
}

/// Where one file sits in a [`TransferMap`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileSpan {
    pub index: u32,
    /// Byte offset of the file with all accepted files laid end to end.
    pub offset: u64,
    pub size: u64,
}

/// The whole transfer as one bar, like a torrent client's: every accepted
/// file laid end to end at its real (uncompressed) size, cut into at most
/// 512 cells. Each of them can be in several chunks, and each chunk in several
/// cells.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferMap {
    pub total_bytes: u64,
    pub chunks: u64,
    /// Per cell: share of its chunks verified by the receiver, 0..=255.
    pub done: Vec<u8>,
    /// Per cell: `MAP_*` bits for what else is going on in it.
    pub flags: Vec<u8>,
    pub files: Vec<FileSpan>,
    /// Chunk bytes that went over the wire, and the same chunks unpacked.
    pub wire_bytes: u64,
    pub raw_bytes: u64,
    /// Bytes the receiver copied from identical chunks it already had.
    pub dedup_bytes: u64,
    /// Of what others are sent as well: bytes that came from them, and went to
    /// them, since this device started.
    pub from_others: u64,
    pub to_others: u64,
}

/// A chunk in the cell is requested and on its way.
pub const MAP_IN_FLIGHT: u8 = 1;
/// Sender: a chunk in the cell went out but isn't confirmed yet.
pub const MAP_SENT: u8 = 2;
/// Receiver: a chunk in the cell was copied from an identical one.
pub const MAP_DEDUP: u8 = 4;
/// The cell belongs to a file that could not be sent.
pub const MAP_FAILED: u8 = 8;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransferSummary {
    pub id: TransferId,
    /// When it was so: what's greater is later (`now`). An answer and an event
    /// can overtake each other.
    #[serde(default)]
    pub as_of: u64,
    pub role: Role,
    pub peer: PeerId,
    pub peer_name: Option<String>,
    pub peer_fingerprint: String,
    pub peer_verified: bool,
    /// Not one of the user's contacts: they may call themselves anything.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stranger: bool,
    /// Words both sides can compare to rule out a man in the middle.
    pub sas: String,
    pub status: Status,
    pub paused_local: bool,
    pub paused_remote: bool,
    /// Why the peer paused, when it said so (newer peers do).
    #[serde(default)]
    pub remote_pause: Option<crate::wire::PauseWhy>,
    pub message: Option<String>,
    pub files: Vec<FileSummary>,
    /// Set if these are only the first of them, as in events and lists: how many
    /// there are. Whoever wants all asks for the transfer itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short: Option<FileCounts>,
    /// Set if these are only the files of the part it's at, of one with too
    /// many for a single list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parts: Option<PartsSummary>,
    pub bytes_total: u64,
    pub bytes_done: u64,
    #[serde(default, with = "crate::store::path::option")]
    pub dest_dir: Option<PathBuf>,
    /// Paths currently carrying this transfer (direct/relayed, transport).
    pub paths: Vec<LinkInfo>,
    pub created_at: u64,
    /// Why this side paused itself (disk full ...), until resumed.
    #[serde(default)]
    pub paused_reason: Option<String>,
    /// Held until the network is no longer metered (mobile data).
    #[serde(default)]
    pub waiting_for_unmetered: bool,
    /// Allowed to use a metered network anyway.
    #[serde(default)]
    pub allow_metered: bool,
    /// This transfer's own speed limit, bytes per second.
    #[serde(default)]
    pub rate_limit: Option<u64>,
    /// Received data from before a restart is being checked.
    #[serde(default)]
    pub checking: bool,
    /// How far that check has got.
    #[serde(default)]
    pub checking_progress: Option<Hashing>,
    /// Sender: the files are being read and hashed; the offer goes out
    /// when this is done.
    #[serde(default)]
    pub preparing: Option<Hashing>,
    /// Sender: the other device hasn't said yet that its user is asked. It may
    /// be off.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unheard: bool,
    /// It's sent to several at once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared: Option<Shared>,
}

/// How many files there are, are there by now, and couldn't be sent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileCounts {
    pub files: u64,
    pub done: u64,
    pub failed: u64,
}

/// About a transfer that several are sent at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Shared {
    /// The same for all that were sent together.
    pub id: TransferId,
    /// How many others can pass on what they have, and how many do now. None if
    /// this one only has it from the sender.
    pub others: u32,
    pub here: u32,
}

/// A transfer in parts, as a whole.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartsSummary {
    pub files: u64,
    /// Of these, how many are there.
    pub done: u64,
    pub failed: u64,
    /// Files that were gone when it was their turn, and aren't among the others.
    pub gone: u64,
    /// The files that failed in earlier parts and why, as far as there's room.
    pub which: Vec<(String, String)>,
    /// Sender: what was picked, while there's more of it to come.
    #[serde(with = "crate::store::path::all")]
    pub picked: Vec<PathBuf>,
}

impl TransferSummary {
    /// How many files it has.
    pub fn file_count(&self) -> u64 {
        let all = self.parts.as_ref().map(|p| p.files);
        let all = all.or(self.short.map(|s| s.files));
        all.unwrap_or(self.files.len() as u64)
    }

    /// How many of them couldn't be sent.
    pub fn missing_count(&self) -> u64 {
        let here = || self.files.iter().filter(|f| f.failed.is_some()).count() as u64;
        let all = self.parts.as_ref().map(|p| p.failed + p.gone);
        all.or(self.short.map(|s| s.failed)).unwrap_or_else(here)
    }

    /// What's read of its files, before they're sent or after a restart.
    pub fn hashing(&self) -> Option<&Hashing> {
        self.preparing.as_ref().or(self.checking_progress.as_ref())
    }

    /// Take over what an [`Event::Hashing`] says, unless that's over by now.
    pub fn hashed(&mut self, now: Hashing) {
        let was = self.preparing.as_mut();
        if let Some(was) = was.or(self.checking_progress.as_mut()) {
            *was = now;
        }
    }
}

/// Progress of reading and hashing files (before sending, or checking
/// received data after a restart).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hashing {
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub files_done: u32,
    pub files_total: u32,
    /// The file being read now.
    pub current: Option<String>,
}

impl Hashing {
    /// Nothing, while it isn't known yet what there is.
    pub fn percent(&self) -> u64 {
        let all = self.files_total > 0 && self.files_done >= self.files_total;
        let known = (self.bytes_done * 100).checked_div(self.bytes_total);
        known.unwrap_or(if all { 100 } else { 0 }).min(100)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    /// A new offer awaits the user's decision.
    OfferReceived {
        transfer: TransferSummary,
    },
    /// Status, pause state or file-level change.
    TransferUpdated {
        transfer: TransferSummary,
    },
    Progress {
        id: TransferId,
        bytes_done: u64,
        bytes_total: u64,
    },
    /// How far it is with [`preparing`](TransferSummary::preparing), or
    /// [checking](TransferSummary::checking_progress).
    Hashing {
        id: TransferId,
        hashing: Hashing,
    },
    FileCompleted {
        id: TransferId,
        index: u32,
        #[serde(with = "crate::store::path")]
        path: PathBuf,
    },
    /// It's off the list.
    TransferRemoved {
        id: TransferId,
        #[serde(default)]
        as_of: u64,
    },
    SessionUp {
        peer: PeerId,
        info: LinkInfo,
        suite: String,
    },
    SessionDown {
        peer: PeerId,
        reason: String,
    },
    /// What we know about a peer changed (e.g. it told us its name).
    PeerUpdated {
        peer: PeerId,
    },
    /// Something the user should know about (integrity failure, source
    /// changed, peer key mismatch ...).
    Warning {
        id: Option<TransferId>,
        peer: Option<PeerId>,
        message: String,
    },
    /// A code we created paired a device; it can't be used again.
    CodeUsed {
        nameplate: String,
        peer: PeerId,
    },
    /// A code we created was disabled after too many wrong guesses.
    CodeBurned {
        nameplate: String,
    },
    /// The groups, or what's known of someone in them, or whom the user put
    /// together.
    GroupsChanged,
    /// Who hears this was too slow for some that came before: ask again for
    /// all that's shown.
    Missed,
}

/// Of this process: greater each time. To be asked while what it's about
/// can't change.
pub fn now() -> u64 {
    static LAST: AtomicU64 = AtomicU64::new(0);
    LAST.fetch_add(1, Ordering::Relaxed) + 1
}

impl Event {
    /// The next one. None once there are no more.
    pub async fn next(events: &mut broadcast::Receiver<Event>) -> Option<Event> {
        match events.recv().await {
            Ok(event) => Some(event),
            Err(broadcast::error::RecvError::Lagged(_)) => Some(Event::Missed),
            Err(broadcast::error::RecvError::Closed) => None,
        }
    }

    pub fn removed(id: TransferId) -> Self {
        Self::TransferRemoved { id, as_of: now() }
    }

    /// About which one, with another id for it.
    pub(super) fn of(mut self, shown: impl Fn(TransferId) -> TransferId) -> Self {
        match &mut self {
            Self::Progress { id, .. }
            | Self::Hashing { id, .. }
            | Self::FileCompleted { id, .. }
            | Self::TransferRemoved { id, .. }
            | Self::Warning { id: Some(id), .. } => *id = shown(*id),
            _ => {}
        }
        self
    }

    /// All there is to say of a transfer, if it says that.
    pub fn summary(&mut self) -> Option<&mut TransferSummary> {
        match self {
            Self::OfferReceived { transfer } | Self::TransferUpdated { transfer } => Some(transfer),
            _ => None,
        }
    }

    /// The transfer it's about.
    pub fn transfer(&self) -> Option<TransferId> {
        match self {
            Self::OfferReceived { transfer } | Self::TransferUpdated { transfer } => {
                Some(transfer.id)
            }
            Self::Progress { id, .. }
            | Self::Hashing { id, .. }
            | Self::FileCompleted { id, .. }
            | Self::TransferRemoved { id, .. } => Some(*id),
            Self::Warning { id, .. } => *id,
            _ => None,
        }
    }
}
