//! Events and summaries exposed to UIs (GUI, TUI, CLI, daemon IPC).

use super::apart::Version;
use crate::{
    id::PeerId, manifest::TransferId, store::FilePriority, transport::LinkInfo, wire::Role,
};
use serde::{Deserialize, Serialize};
use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
use tokio::sync::broadcast;

/// How far a transfer is. While it isn't over it can still wait: see [`TransferSummary::waits`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Status {
    /// Sender: they haven't answered yet.
    Offered,
    /// Receiver: its user hasn't answered yet.
    AwaitingDecision,
    Active,
    Completed,
    Rejected {
        reason: String,
    },
    Cancelled {
        by_local: bool,
        reason: String,
    },
}

impl Status {
    /// Nothing more happens with it.
    pub fn is_final(&self) -> bool {
        use Status::*;
        matches!(self, Completed | Rejected { .. } | Cancelled { .. })
    }
}

/// Why a transfer doesn't go on right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// Someone paused it. All others end by themselves once what's wrong is over.
    Paused,
    /// For a network that isn't metered.
    Metered,
    /// The folder it's saved in can't be used.
    Place,
    /// There's no room to save it.
    Full,
    /// All else is there, but some files can't be had. Or what's to be sent can't be read.
    Files,
    /// The same, and some were changed since they were sent: they can be sent as they are now.
    Changed,
    /// A module isn't there, or doesn't work.
    Module,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Wait {
    /// It's about this device, and not the other one.
    pub mine: bool,
    pub reason: Reason,
    pub text: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FileSummary {
    pub index: u64,
    pub path: String,
    pub size: u64,
    /// When it was changed last, in seconds since 1970, as the sender says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtime: Option<i64>,
    pub bytes_done: u64,
    /// Where it is, or will be.
    #[serde(default, with = "crate::store::path::option")]
    pub destination: Option<PathBuf>,
    pub complete: bool,
    /// Why this file doesn't come, if it doesn't.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed: Option<String>,
    /// Why it can't be had right now, if it can't.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waits: Option<String>,
    #[serde(default)]
    pub priority: FilePriority,
}

/// What's in a folder of a transfer: a file, or another folder.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Item {
    pub name: String,
    /// The first of its files, and how many there are. The next item begins after those.
    pub from: u64,
    pub files: u64,
    /// None if they differ in that.
    pub priority: Option<FilePriority>,
    pub size: u64,
    pub bytes_done: u64,
    /// How many of its files can't be had: right now, or at all.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub missing: u64,
    /// If it's a file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<FileSummary>,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// Where one file sits in a [`TransferMap`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileSpan {
    pub index: u64,
    /// Where it begins with all files that are wanted laid end to end.
    pub offset: u64,
    pub size: u64,
}

/// The whole transfer as one bar, like a torrent client's: every file that's
/// wanted laid end to end at its real (uncompressed) size, cut into at most
/// 512 cells.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferMap {
    pub total_bytes: u64,
    /// Per cell: how much of it the receiver has, 0..=255.
    pub done: Vec<u8>,
    /// Per cell: `MAP_*` bits for what else is going on in it.
    pub flags: Vec<u8>,
    /// Nothing if there are more than cells.
    pub files: Vec<FileSpan>,
    /// Bytes that went over the wire, and the same unpacked.
    pub wire_bytes: u64,
    pub raw_bytes: u64,
    /// Bytes that didn't have to be sent, as the receiver had them already.
    pub dedup_bytes: u64,
    /// Of what others are sent as well: bytes that came from them, and went to
    /// them, since this device started.
    pub from_others: u64,
    pub to_others: u64,
}

/// Something in the cell is requested and on its way.
pub const MAP_IN_FLIGHT: u8 = 1;
/// Sender: something in the cell went out but isn't confirmed yet.
pub const MAP_SENT: u8 = 2;
/// Receiver: something in the cell didn't have to be sent.
pub const MAP_DEDUP: u8 = 4;
/// The cell belongs to a file that can't be had right now.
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
    /// Why it doesn't go on right now, if it doesn't.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub waits: Vec<Wait>,
    pub message: Option<String>,
    /// The first of its files. Of all others ask with `files` or `browse`.
    pub files: Vec<FileSummary>,
    pub counts: FileCounts,
    pub bytes_total: u64,
    pub bytes_done: u64,
    #[serde(default, with = "crate::store::path::option")]
    pub dest_dir: Option<PathBuf>,
    /// Paths currently carrying this transfer (direct/relayed, transport).
    pub paths: Vec<LinkInfo>,
    pub created_at: u64,
    /// Allowed to use a metered network anyway.
    #[serde(default)]
    pub allow_metered: bool,
    /// This transfer's own speed limit, bytes per second.
    #[serde(default)]
    pub rate_limit: Option<u64>,
    /// Sender: how many files were found so far of what's sent, with `bytes_total`. They hear of
    /// it once that's all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listing: Option<FileCounts>,
    /// Sender: the other device hasn't said yet that its user is asked. It may
    /// be off.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unheard: bool,
    /// Why the other device can't be reached, if someone on the way says so: a relay that takes a
    /// pass, for one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused: Option<String>,
    /// The other device's version of FileShare is too different: it waits until one is updated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<Version>,
    /// It's sent to several at once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared: Option<Shared>,
}

/// How many files are wanted, are there by now, and don't come.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileCounts {
    pub files: u64,
    pub done: u64,
    pub without: u64,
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

impl TransferSummary {
    /// Something keeps it from going on here, or there.
    pub fn waits_for(&self, reason: Reason) -> bool {
        self.waits.iter().any(|w| w.reason == reason)
    }

    /// Its user paused it here.
    pub fn is_paused(&self) -> bool {
        let paused = |w: &Wait| w.mine && w.reason == Reason::Paused;
        self.waits.iter().any(paused)
    }

    /// What's wrong here, that only its user can put right: nothing they said themselves.
    pub fn problem(&self) -> Option<&str> {
        let ours = |w: &&Wait| w.mine && !matches!(w.reason, Reason::Paused | Reason::Metered);
        self.waits.iter().find(ours).map(|w| w.text.as_str())
    }

    /// Files are on the move, or could be.
    pub fn is_running(&self) -> bool {
        self.status == Status::Active && self.waits.is_empty()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    /// A new offer awaits the user's decision.
    OfferReceived {
        transfer: TransferSummary,
    },
    /// Something about it changed.
    TransferUpdated {
        transfer: TransferSummary,
    },
    Progress {
        id: TransferId,
        bytes_done: u64,
        bytes_total: u64,
    },
    FileCompleted {
        id: TransferId,
        index: u64,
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
            | Self::FileCompleted { id, .. }
            | Self::TransferRemoved { id, .. } => Some(*id),
            Self::Warning { id, .. } => *id,
            _ => None,
        }
    }
}
