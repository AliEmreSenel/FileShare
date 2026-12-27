//! Durable state: transfer records, progress bitmaps, chunk-hash lists and
//! the peer book. Everything needed to resume after a crash, reboot or an
//! arbitrarily long offline period lives here.
//!
//! Crash-safety invariant: a bit is set in a *persisted* bitmap only after the
//! corresponding chunk data has been fsynced. So after any crash, the
//! persisted bitmap is a subset of the chunks actually on disk.

use crate::{
    cdc::Chunks,
    id::PeerId,
    manifest::{Hash, Manifest, Part, Place, Share, SignedManifest, TransferId},
    transport::Address,
    wire::Role,
    Error, Result,
};
use serde::{Deserialize, Deserializer, Serialize};
use std::{
    collections::BTreeSet,
    io::{Seek, Write},
    path::{Path, PathBuf},
    sync::{Arc, RwLock, RwLockReadGuard},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Write via temp file + fsync + rename so readers never see a torn file, and
/// other users of the computer see none of it.
pub fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    write(path, true, |f| f.write_all(data))
}

/// Not `durable`, a crash may leave a torn file, or none: for what's checked
/// when it's read and can be had again. Waiting for the disk takes longer than
/// receiving a small file does.
fn write(
    path: &Path,
    durable: bool,
    all: impl FnOnce(&mut std::fs::File) -> std::io::Result<()>,
) -> Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir)?;
    // A browser has a single program, without a number.
    let me = if cfg!(target_os = "wasi") {
        0
    } else {
        std::process::id()
    };
    let tmp = dir.join(format!(
        ".{}.tmp{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("f"),
        me
    ));
    {
        let mut how = std::fs::OpenOptions::new();
        how.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut how, 0o600);
        let written = how.open(&tmp).and_then(|mut f| {
            all(&mut f)?;
            if durable {
                f.sync_all()?;
            }
            drop(f);
            std::fs::rename(&tmp, path)
        });
        if let Err(e) = written {
            let _ = std::fs::remove_file(&tmp);
            return Err(e.into());
        }
    }
    #[cfg(unix)]
    if let Some(d) = durable.then(|| std::fs::File::open(dir).ok()).flatten() {
        let _ = d.sync_all();
    }
    Ok(())
}

/// Saves paths as they are. Most are text; the names of some files aren't.
pub mod path {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::path::{Path, PathBuf};

    pub fn serialize<S: Serializer>(path: &Path, s: S) -> Result<S::Ok, S::Error> {
        #[cfg(any(unix, windows))]
        if path.to_str().is_none() {
            return path.as_os_str().serialize(s);
        }
        path.to_string_lossy().serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<PathBuf, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Either {
            Text(PathBuf),
            #[cfg(any(unix, windows))]
            Raw(std::ffi::OsString),
        }
        Ok(match Either::deserialize(d)? {
            Either::Text(path) => path,
            #[cfg(any(unix, windows))]
            Either::Raw(path) => path.into(),
        })
    }

    #[derive(Serialize, Deserialize)]
    #[serde(transparent)]
    pub struct One(#[serde(with = "self")] pub PathBuf);

    /// One, or none.
    pub mod option {
        use super::*;

        pub fn serialize<S: Serializer>(path: &Option<PathBuf>, s: S) -> Result<S::Ok, S::Error> {
            path.clone().map(One).serialize(s)
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<PathBuf>, D::Error> {
            Ok(Option::<One>::deserialize(d)?.map(|p| p.0))
        }
    }

    /// Each one, or none.
    pub mod options {
        use super::*;

        pub fn serialize<S: Serializer>(all: &[Option<PathBuf>], s: S) -> Result<S::Ok, S::Error> {
            s.collect_seq(all.iter().map(|p| p.clone().map(One)))
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(
            d: D,
        ) -> Result<Vec<Option<PathBuf>>, D::Error> {
            let all = Vec::<Option<One>>::deserialize(d)?;
            Ok(all.into_iter().map(|p| p.map(|p| p.0)).collect())
        }
    }

    /// Many of them.
    pub mod all {
        use super::*;

        pub fn serialize<S: Serializer>(paths: &[PathBuf], s: S) -> Result<S::Ok, S::Error> {
            s.collect_seq(paths.iter().map(|p| One(p.clone())))
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<PathBuf>, D::Error> {
            let all = Vec::<One>::deserialize(d)?;
            Ok(all.into_iter().map(|p| p.0).collect())
        }
    }
}

/// A fixed-size bitset of verified chunks.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bitmap {
    len: u64,
    words: Vec<u64>,
    /// How many are set: asked for with every chunk, of which there can be
    /// millions.
    #[serde(skip)]
    ones: u64,
}

impl Bitmap {
    pub fn new(len: u64) -> Self {
        Self {
            len,
            words: vec![0; len.div_ceil(64) as usize],
            ones: 0,
        }
    }
    pub fn len(&self) -> u64 {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn get(&self, i: u64) -> bool {
        i < self.len && self.words[(i / 64) as usize] >> (i % 64) & 1 == 1
    }
    pub fn set(&mut self, i: u64) {
        assert!(i < self.len, "bitmap index out of range");
        self.set_in((i / 64) as usize, 1 << (i % 64));
    }
    fn set_in(&mut self, word: usize, bits: u64) {
        let ones = |w: u64| w.count_ones() as u64;
        let (was, is) = (self.words[word], self.words[word] | bits);
        self.ones = self.ones - ones(was) + ones(is);
        self.words[word] = is;
    }
    pub fn clear(&mut self, i: u64) {
        if self.get(i) {
            self.ones -= 1;
            self.words[(i / 64) as usize] &= !(1 << (i % 64));
        }
    }
    /// Set indices, in order.
    pub fn ones(&self) -> impl Iterator<Item = u64> + '_ {
        (0..self.len).filter(|&i| self.get(i))
    }
    /// Those next to each other in one: where they start, and how many they are.
    pub fn runs(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        let mut at = 0;
        std::iter::from_fn(move || {
            while at < self.len {
                let zeros = (self.words[(at / 64) as usize] >> (at % 64)).trailing_zeros() as u64;
                if zeros == 0 {
                    let end = self.next_missing(at).unwrap_or(self.len);
                    let run = (at, end - at);
                    at = end;
                    return Some(run);
                }
                at += zeros.min(64 - at % 64);
            }
            None
        })
    }
    /// The words with `start` up to, not including, `end`, and which bits of
    /// each that is.
    fn within(&self, start: u64, end: u64) -> impl Iterator<Item = (usize, u64)> {
        let end = end.min(self.len);
        (start / 64..end.div_ceil(64)).map(move |w| {
            let [from, to] = [start, end].map(|at| at.clamp(w * 64, w * 64 + 64) - w * 64);
            let below = |n: u64| u64::MAX.checked_shr(64 - n as u32).unwrap_or(0);
            (w as usize, below(to) & !below(from))
        })
    }
    /// Set all from `start` up to, not including, `end`.
    pub fn set_range(&mut self, start: u64, end: u64) {
        for (w, bits) in self.within(start, end) {
            self.set_in(w, bits);
        }
    }
    pub fn clear_range(&mut self, start: u64, end: u64) {
        for (w, bits) in self.within(start, end) {
            self.ones -= (self.words[w] & bits).count_ones() as u64;
            self.words[w] &= !bits;
        }
    }
    /// Also those that are in one, but not in another.
    pub fn set_from(&mut self, one: &Self, not: &Self) {
        for (w, word) in one.words.iter().enumerate().take(self.words.len()) {
            let not = not.words.get(w).copied().unwrap_or(0);
            self.set_in(w, word & !not);
        }
    }
    /// How many there are from `start` up to, not including, `end`.
    pub fn count_in(&self, start: u64, end: u64) -> u64 {
        let ones = |(w, bits): (usize, u64)| (self.words[w] & bits).count_ones() as u64;
        self.within(start, end).map(ones).sum()
    }
    /// Whether one of those isn't in `other`.
    pub fn has_more_in(&self, other: Option<&Self>, start: u64, end: u64) -> bool {
        self.within(start, end).any(|(w, bits)| {
            let there = other.and_then(|o| o.words.get(w)).copied().unwrap_or(0);
            self.words[w] & bits & !there != 0
        })
    }
    /// 64 at a time.
    pub fn words(&self) -> impl Iterator<Item = u64> + '_ {
        self.words.iter().copied()
    }
    pub fn count(&self) -> u64 {
        self.ones
    }
    pub fn is_full(&self) -> bool {
        self.ones == self.len
    }
    /// First unset index at or after `from`.
    pub fn next_missing(&self, from: u64) -> Option<u64> {
        let mut i = from;
        while i < self.len {
            let ones = (self.words[(i / 64) as usize] >> (i % 64)).trailing_ones() as u64;
            if ones == 0 {
                return Some(i);
            }
            i += ones;
        }
        None
    }
    pub fn to_bytes(&self) -> Vec<u8> {
        postcard::to_stdvec(self).expect("bitmap encodes")
    }
    pub fn from_bytes(b: &[u8], expect_len: u64) -> Result<Self> {
        let bm: Bitmap = postcard::from_bytes(b)?;
        if bm.len != expect_len || bm.words.len() as u64 != expect_len.div_ceil(64) {
            return Err(Error::malformed("bitmap length mismatch"));
        }
        // Clear any stray bits past `len` so count() stays truthful.
        let mut bm = bm;
        if !bm.len.is_multiple_of(64) {
            let last = bm.words.len() - 1;
            bm.words[last] &= (1u64 << (bm.len % 64)) - 1;
        }
        bm.ones = bm.count_in(0, bm.len);
        Ok(bm)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Status {
    /// Sender: offer sent (or queued), waiting for the receiver's decision.
    Offered,
    /// Receiver: waiting for the local user to accept or reject.
    AwaitingDecision,
    Active,
    /// All of this part is there, and another one is still to come. Users see
    /// the parts as one transfer, and this as [`Status::Active`].
    PartDone,
    Completed,
    Rejected {
        reason: String,
    },
    Cancelled {
        by_local: bool,
        reason: String,
    },
    Failed {
        reason: String,
    },
}

impl TransferRecord {
    /// The receiver said yes to this file. `accepted` is in order.
    pub fn wants(&self, file: u32) -> bool {
        self.accepted.binary_search(&file).is_ok()
    }

    /// Which device's of ours it is, if its manifest says so.
    pub fn owner(&self, manifest: &Manifest) -> Option<PeerId> {
        match self.role {
            Role::Sender => Some(manifest.sender),
            Role::Receiver => manifest.recipient,
        }
    }
}

impl Status {
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Status::Completed
                | Status::Rejected { .. }
                | Status::Cancelled { .. }
                | Status::Failed { .. }
        )
    }

    /// Over for good. One that failed can still be retried.
    pub fn is_final(&self) -> bool {
        self.is_terminal() && !matches!(self, Status::Failed { .. })
    }
}

/// Persisted per-transfer record (everything except bitmaps and hashes).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransferRecord {
    pub id: TransferId,
    pub role: Role,
    pub peer: PeerId,
    pub status: Status,
    pub paused_local: bool,
    pub paused_remote: bool,
    /// Why the peer paused, when it said so.
    #[serde(default)]
    pub remote_pause: Option<crate::wire::PauseWhy>,
    /// Sender: absolute source path for each manifest file.
    #[serde(with = "path::all")]
    pub sources: Vec<PathBuf>,
    /// Receiver: directory files are placed under.
    #[serde(default, with = "crate::store::path::option")]
    pub dest_dir: Option<PathBuf>,
    /// Receiver: accepted file indices.
    pub accepted: Vec<u32>,
    /// Receiver: final path of each finished file (index-aligned with manifest).
    #[serde(with = "path::options")]
    pub finished: Vec<Option<PathBuf>>,
    /// Files that could not be sent, with the reason. They no longer hold
    /// up the rest of the transfer.
    #[serde(default)]
    pub failed: std::collections::BTreeMap<u32, String>,
    /// It ended here, and the peer may not know how yet.
    pub notify_pending: bool,
    /// The user took it off the list. It's kept until the peer knows.
    #[serde(default)]
    pub removed: bool,
    pub created_at: u64,
    pub updated_at: u64,
    /// Why the transfer paused itself (disk full, folder gone ...), shown
    /// to the user until it is resumed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused_reason: Option<String>,
    /// This transfer's own speed limit in bytes per second (upload for a
    /// sender, download for a receiver).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<u64>,
    /// Keep going on a metered network (mobile data) even when transfers
    /// are set to wait for an unmetered one.
    #[serde(default)]
    pub allow_metered: bool,
    /// Receiver: per-file download priority (files not listed are Normal).
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub priority: std::collections::BTreeMap<u32, FilePriority>,
    /// Sender: the modules that change its chunks on their way.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub modules: Vec<String>,
    /// Sender: the folder of files that modules made for this transfer.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "path::option"
    )]
    pub made: Option<PathBuf>,
    /// Modules that are still to have the files that arrived, by name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub owed: Vec<String>,
    /// Receiver: `dest_dir` was there. If it isn't, its drive is away.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub there: bool,
    /// Receiver: there's a folder with what hasn't got its place yet, to be
    /// deleted once it's over. Nothing if there may be one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staged: Option<bool>,
    /// Receiver: files that couldn't be saved here. Sender: there.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub unplaced: BTreeSet<u32>,
    /// Sender: it waited for what wasn't there, and went on by itself. If it finds
    /// another file then, the one that was sent may still be on its way back.
    #[serde(default)]
    pub went_on: bool,
    /// Sender: they have been asked.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub asked: bool,
    /// Sender: what its user picked. Nothing if an older version sent it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub picked: Option<Picked>,
    /// Those it waits for when they're away.
    #[serde(default, with = "path::all", skip_serializing_if = "Vec::is_empty")]
    pub drives: Vec<PathBuf>,
    /// Sender: a chunk of each file it's paused for, as that couldn't be read.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lost: Vec<(u32, u64)>,
    /// The drive or folder this is about, if it's about all that's in there.
    #[serde(
        default,
        with = "path::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub away: Option<PathBuf>,
    /// Of a transfer in parts: what came before this one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<Before>,
    /// Sender: the part that comes next.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<PendingSend>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Picked {
    #[serde(with = "path::all")]
    pub paths: Vec<PathBuf>,
    /// Those that were to change it.
    pub modules: Option<Vec<String>>,
    /// Who else was sent the same.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share: Option<Share>,
}

/// The parts of a transfer that are over, all together.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Before {
    pub files: u64,
    pub bytes: u64,
    /// How many of the files aren't there, and which they were and why, as far
    /// as there's room for that.
    pub failed: u64,
    pub which: Vec<(String, String)>,
    /// Receiver: how many files and bytes the user said yes to.
    pub agreed: Option<(u64, u64)>,
}

/// Bytes per second each way; `None` means no limit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateLimits {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download: Option<u64>,
}

impl RateLimits {
    pub fn is_unlimited(&self) -> bool {
        self.upload.is_none() && self.download.is_none()
    }
}

/// How eagerly a receiver fetches a file, as in a torrent client. Higher
/// priority files are fetched first, so they finish (and can be opened)
/// before the rest; `Skip` is not fetched at all.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum FilePriority {
    Skip,
    Low,
    #[default]
    Normal,
    High,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct PeerEntry {
    pub peer: Option<PeerId>,
    pub name: Option<String>,
    /// The user picked `name` themselves; the peer's own name never
    /// replaces it.
    #[serde(default)]
    pub nickname: bool,
    pub handle: Option<String>,
    /// Pinned via QR, PAKE, SAS comparison, or explicit user action.
    pub verified: bool,
    /// Offers from this peer are accepted without prompting.
    pub auto_accept: bool,
    /// The user wants to be asked about this one, also if all other contacts'
    /// offers are accepted.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub asks: bool,
    /// Where auto-accepted files go (default: download dir).
    #[serde(default, with = "crate::store::path::option")]
    pub dest_dir: Option<PathBuf>,
    /// Preferred local identity slug for outbound sends to this contact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_identity: Option<String>,
    /// Speed limits for everything exchanged with this device.
    #[serde(default, skip_serializing_if = "RateLimits::is_unlimited")]
    pub limits: RateLimits,
    #[serde(deserialize_with = "good_addresses")]
    pub addresses: Vec<Address>,
    pub last_seen: u64,
    /// The user added it, or dealt with it. None in what older versions saved,
    /// which listed everyone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub added: Option<bool>,
    /// Refuse every connection, offer and mailbox delivery from this device.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub blocked: bool,
    /// Whether it can take what's cut by a file's size, as it last said.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cuts: bool,
}

/// Older versions took addresses that aren't any. A device with one is still
/// the same device.
fn good_addresses<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Vec<Address>, D::Error> {
    let all = Vec::<String>::deserialize(d)?;
    Ok(all.into_iter().flat_map(Address::try_from).collect())
}

impl PeerEntry {
    /// It came by itself, and the user has decided nothing about it.
    pub fn is_stranger(&self) -> bool {
        self.added != Some(true)
            && !self.verified
            && !self.nickname
            && !self.blocked
            && !self.auto_accept
            && !self.asks
            && self.dest_dir.is_none()
            && self.preferred_identity.is_none()
            && self.limits.is_unlimited()
    }

    /// What it sends is accepted without asking. Only from one that's sure to be
    /// who it says.
    pub fn accepts(&self) -> bool {
        self.verified && self.auto_accept
    }

    /// The user decided it for this one.
    pub fn set_accepts(&mut self, on: bool) {
        self.auto_accept = on;
        self.asks = !on;
    }
}

pub trait StateStore: Send + Sync + 'static {
    fn save_transfer(&self, rec: &TransferRecord) -> Result<()>;
    fn save_manifest(&self, id: &TransferId, m: &SignedManifest) -> Result<()>;
    fn load_all(&self) -> Result<Vec<(TransferRecord, SignedManifest)>>;
    /// These may be gone after a crash; those of all files at once aren't.
    fn save_chunks(&self, id: &TransferId, file: u32, chunks: &Chunks) -> Result<()>;
    fn save_all_chunks(&self, id: &TransferId, files: &[Arc<Chunks>]) -> Result<()> {
        let mut all = (0..).zip(files);
        all.try_for_each(|(file, chunks)| self.save_chunks(id, file, chunks))
    }
    fn load_chunks(&self, id: &TransferId, file: u32) -> Result<Option<Chunks>>;
    /// What version 0.2 has saved of a file whose chunks are all equally long.
    fn load_hashes(&self, _id: &TransferId, _file: u32) -> Result<Option<Vec<Hash>>> {
        Ok(None)
    }
    fn save_bitmap(&self, id: &TransferId, file: u32, bm: &Bitmap) -> Result<()>;
    fn load_bitmap(&self, id: &TransferId, file: u32, len: u64) -> Result<Option<Bitmap>>;
    fn delete_transfer(&self, id: &TransferId) -> Result<()>;
    fn save_peers(&self, peers: &[PeerEntry]) -> Result<()>;
    fn load_peers(&self) -> Result<Vec<PeerEntry>>;
    /// A send whose files are still being hashed, so it can start over
    /// after a restart.
    fn save_pending_send(&self, _p: &PendingSend) -> Result<()> {
        Ok(())
    }
    fn load_pending_sends(&self) -> Result<Vec<PendingSend>> {
        Ok(Vec::new())
    }
    fn delete_pending_send(&self, _id: &TransferId) -> Result<()> {
        Ok(())
    }
    /// It's over, and nothing else says so any more.
    fn save_ended(&self, _id: &TransferId) -> Result<()> {
        Ok(())
    }
    /// Those of the last [`ENDED_FOR`] seconds.
    fn load_ended(&self) -> Result<Vec<TransferId>> {
        Ok(Vec::new())
    }
    /// The number of the last [record](crate::discovery::PeerRecord) others
    /// may have.
    fn save_said(&self, _seq: u64) -> Result<()> {
        Ok(())
    }
    fn load_said(&self) -> u64 {
        0
    }
    /// See [`Drives`](crate::drives::Drives).
    fn save_drives(&self, _all: &[(PathBuf, bool)]) -> Result<()> {
        Ok(())
    }
    fn load_drives(&self) -> Result<Vec<(PathBuf, bool)>> {
        Ok(Vec::new())
    }
    /// Nothing is written from now on. If all is saved, these are the files
    /// that aren't all here yet, as they are now.
    fn close(&self, _all: Option<&[Partial]>) {}
    /// Forget that, and say which they were.
    fn reopen(&self) -> Vec<Partial> {
        Vec::new()
    }
}

/// How long a file is, and when it was last written to. Nobody has touched it
/// as long as that's the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stamp(u64, Duration);

impl Stamp {
    pub fn of(file: &std::fs::Metadata) -> Option<Self> {
        let at = file.modified().ok()?.duration_since(UNIX_EPOCH).ok()?;
        Some(Self(file.len(), at))
    }
}

/// A file that isn't all here yet: which one, of which transfer.
pub type Partial = (TransferId, u32, Stamp);

/// How long it matters that something ended: nothing's taken from a mailbox that
/// was offered longer ago than this.
pub const ENDED_FOR: u64 = 30 * 86_400;

/// What the user asked to send, before it becomes a transfer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingSend {
    pub id: TransferId,
    pub peer: PeerId,
    #[serde(with = "path::all")]
    pub paths: Vec<PathBuf>,
    pub message: Option<String>,
    pub created_at: u64,
    /// The modules that change what's sent. `None`, from an older version:
    /// those that always do.
    #[serde(default)]
    pub modules: Option<Vec<String>>,
    /// Set if it's a later part of a transfer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub part: Option<NextPart>,
    /// Why nothing came of it, until the user tries again or removes it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed: Option<String>,
    /// How many files there were, and how large. In parts: of the first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub had: Option<(u64, u64)>,
    /// Its user stopped it, until they resume it.
    #[serde(default)]
    pub paused: bool,
    /// Its user goes on without what can't be read, and with what's something
    /// else by now.
    #[serde(default)]
    pub anyway: bool,
    /// As in [`TransferRecord`].
    #[serde(default, with = "path::all", skip_serializing_if = "Vec::is_empty")]
    pub drives: Vec<PathBuf>,
    /// Others are sent the same.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share: Option<Share>,
    /// Its own limit, as soon as it's sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NextPart {
    pub part: Part,
    /// Its first file.
    pub from: Place,
    /// How many files were found before that.
    pub found: u64,
}

pub const PEERS_FILE: &str = "peers.json";

/// Directory-backed store: `<root>/transfers/<id>/...`, `<root>/peers.json`.
pub struct FsStore {
    root: PathBuf,
    peers: PathBuf,
    closed: RwLock<bool>,
}

impl FsStore {
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        std::fs::create_dir_all(root.join("transfers"))?;
        Ok(Self {
            peers: root.clone(),
            root,
            closed: RwLock::new(false),
        })
    }
    /// The known devices are in `dir` instead.
    pub fn peers_in(self, dir: impl Into<PathBuf>) -> Self {
        Self {
            peers: dir.into(),
            ..self
        }
    }
    fn dir(&self, id: &TransferId) -> PathBuf {
        self.root.join("transfers").join(id.to_string())
    }

    /// While this is held it isn't closed. Then someone else may have the
    /// folder, or it's deleted.
    fn open_still(&self) -> Result<RwLockReadGuard<'_, bool>> {
        let closed = self.closed.read().unwrap();
        (!*closed).then_some(closed).ok_or(Error::Closed)
    }

    fn write(&self, path: &Path, data: &[u8], durable: bool) -> Result<()> {
        let _open = self.open_still()?;
        write(path, durable, |f| f.write_all(data))
    }

    /// The list of `file`, from its own file or that of all.
    fn load_list(&self, own: &Path, all: &Path, file: u32) -> Result<Option<Vec<u8>>> {
        use std::io::{Read, Seek, SeekFrom};
        if let Some(list) = read_opt(own)? {
            return Ok(Some(list));
        }
        let mut f = match std::fs::File::open(all) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            f => f?,
        };
        let mut number = |at: u64| -> std::io::Result<u64> {
            let mut raw = [0; 8];
            f.seek(SeekFrom::Start(at * 8))?;
            f.read_exact(&mut raw)?;
            Ok(u64::from_le_bytes(raw))
        };
        let (count, file) = (number(0)?, file as u64);
        if file >= count {
            return Ok(None);
        }
        let start = if file == 0 { 0 } else { number(file)? };
        let len = number(file + 1)?.saturating_sub(start);
        let mut list = Vec::new();
        let lists = count.saturating_add(1).saturating_mul(8);
        f.seek(SeekFrom::Start(lists.saturating_add(start)))?;
        f.take(len).read_to_end(&mut list)?;
        Ok(Some(list))
    }
}

/// How much an entry of a list takes.
const EACH: usize = 36;

fn list_bytes(chunks: &[(u32, Hash)]) -> Vec<u8> {
    let mut raw = Vec::with_capacity(chunks.len() * EACH);
    for (len, hash) in chunks {
        raw.extend_from_slice(&len.to_le_bytes());
        raw.extend_from_slice(hash);
    }
    raw
}

/// The transfer in `dir`, if all of it had been saved.
fn load(dir: &Path) -> Result<Option<(TransferRecord, SignedManifest)>> {
    let [rec, manifest] = ["record.json", "manifest.bin"].map(|name| read_opt(&dir.join(name)));
    let (Some(rec), Some(manifest)) = (rec?, manifest?) else {
        return Ok(None);
    };
    let rec = serde_json::from_slice(&rec).map_err(|e| Error::Other(e.to_string()))?;
    Ok(Some((rec, postcard::from_bytes(&manifest)?)))
}

fn read_opt(p: &Path) -> Result<Option<Vec<u8>>> {
    match std::fs::read(p) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

impl StateStore for FsStore {
    fn save_transfer(&self, rec: &TransferRecord) -> Result<()> {
        let j = serde_json::to_vec(rec).map_err(|e| Error::Other(e.to_string()))?;
        self.write(&self.dir(&rec.id).join("record.json"), &j, true)
    }
    fn save_manifest(&self, id: &TransferId, m: &SignedManifest) -> Result<()> {
        self.write(
            &self.dir(id).join("manifest.bin"),
            &postcard::to_stdvec(m)?,
            true,
        )
    }
    fn load_all(&self) -> Result<Vec<(TransferRecord, SignedManifest)>> {
        let mut out = Vec::new();
        for d in std::fs::read_dir(self.root.join("transfers"))?.flatten() {
            let d = d.path();
            // Whatever is in there, and whatever became of one: the others go on.
            match load(&d) {
                Ok(Some(one)) => out.push(one),
                // It never got that far, or was about to be deleted.
                Ok(None) if !d.join("record.json").exists() => _ = std::fs::remove_dir_all(&d),
                Ok(None) => {}
                Err(e) => tracing::warn!("a transfer can't be read, in {}: {e}", d.display()),
            }
        }
        Ok(out)
    }
    fn load_hashes(&self, id: &TransferId, file: u32) -> Result<Option<Vec<Hash>>> {
        let dir = self.dir(id);
        let own = dir.join(format!("hashes-{file}.bin"));
        Ok(self
            .load_list(&own, &dir.join("hashes.bin"), file)?
            .and_then(|b| {
                (b.len() % 32 == 0).then(|| b.chunks(32).map(|c| c.try_into().unwrap()).collect())
            }))
    }
    fn save_chunks(&self, id: &TransferId, file: u32, chunks: &Chunks) -> Result<()> {
        let at = self.dir(id).join(format!("chunkmap-{file}.bin"));
        self.write(&at, &list_bytes(chunks.list()), false)
    }
    /// In one file: where each list begins, and they.
    fn save_all_chunks(&self, id: &TransferId, files: &[Arc<Chunks>]) -> Result<()> {
        let _open = self.open_still()?;
        write(&self.dir(id).join("chunkmaps.bin"), true, |f| {
            let mut f = std::io::BufWriter::new(f);
            f.write_all(&(files.len() as u64).to_le_bytes())?;
            let mut end = 0;
            for chunks in files {
                end += chunks.count() * EACH as u64;
                f.write_all(&end.to_le_bytes())?;
            }
            for some in files.iter().flat_map(|c| c.list().chunks(1 << 15)) {
                f.write_all(&list_bytes(some))?;
            }
            f.flush()
        })
    }
    fn load_chunks(&self, id: &TransferId, file: u32) -> Result<Option<Chunks>> {
        let dir = self.dir(id);
        let own = dir.join(format!("chunkmap-{file}.bin"));
        let list = self.load_list(&own, &dir.join("chunkmaps.bin"), file)?;
        Ok(list.and_then(|list| {
            let (all, rest) = list.as_chunks::<EACH>();
            let entry = |raw: &[u8; EACH]| {
                let (len, hash) = raw.split_first_chunk::<4>()?;
                Some((u32::from_le_bytes(*len), hash.try_into().ok()?))
            };
            let all = all.iter().map(entry).collect::<Option<_>>();
            all.filter(|_| rest.is_empty()).map(Chunks::new)
        }))
    }
    fn save_bitmap(&self, id: &TransferId, file: u32, bm: &Bitmap) -> Result<()> {
        self.write(
            &self.dir(id).join(format!("bitmap-{file}.bin")),
            &bm.to_bytes(),
            true,
        )
    }
    fn load_bitmap(&self, id: &TransferId, file: u32, len: u64) -> Result<Option<Bitmap>> {
        Ok(read_opt(&self.dir(id).join(format!("bitmap-{file}.bin")))?
            .and_then(|b| Bitmap::from_bytes(&b, len).ok()))
    }
    fn delete_transfer(&self, id: &TransferId) -> Result<()> {
        let _open = self.open_still()?;
        let dir = self.dir(id);
        // First, or it would be there again without the rest after a crash.
        let _ = std::fs::remove_file(dir.join("record.json"));
        match std::fs::remove_dir_all(dir) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }
    fn save_peers(&self, peers: &[PeerEntry]) -> Result<()> {
        let j = serde_json::to_vec_pretty(peers).map_err(|e| Error::Other(e.to_string()))?;
        self.write(&self.peers.join(PEERS_FILE), &j, true)
    }
    fn load_peers(&self) -> Result<Vec<PeerEntry>> {
        let at = self.peers.join(PEERS_FILE);
        let Some(b) = read_opt(&at)? else {
            return Ok(Vec::new());
        };
        // One device that can't be read doesn't make us forget the others,
        // which ones are blocked say.
        let all: Option<Vec<serde_json::Value>> = serde_json::from_slice(&b).ok();
        let all = all.map(|all| (all.len(), all.into_iter().flat_map(serde_json::from_value)));
        let (len, peers) = all.map_or((1, Vec::new()), |(len, all)| (len, all.collect()));
        if peers.len() != len {
            let kept = at.with_extension("json.damaged");
            tracing::warn!("some devices can't be read, see {}", kept.display());
            let _ = std::fs::copy(&at, &kept);
        }
        Ok(peers)
    }
    fn save_pending_send(&self, p: &PendingSend) -> Result<()> {
        let j = serde_json::to_vec_pretty(p).map_err(|e| Error::Other(e.to_string()))?;
        self.write(
            &self.root.join("sending").join(format!("{}.json", p.id)),
            &j,
            true,
        )
    }
    fn load_pending_sends(&self) -> Result<Vec<PendingSend>> {
        let dir = self.root.join("sending");
        let rd = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        let mut out = Vec::new();
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().is_some_and(|x| x == "json") {
                match std::fs::read(&p)
                    .ok()
                    .and_then(|b| serde_json::from_slice(&b).ok())
                {
                    Some(s) => out.push(s),
                    None => tracing::warn!("skipping unreadable pending send {}", p.display()),
                }
            }
        }
        Ok(out)
    }
    fn close(&self, all: Option<&[Partial]>) {
        let mut closed = self.closed.write().unwrap();
        if let (Some(all), false) = (all, *closed) {
            // If this fails, all that's there is only read again.
            let all = postcard::to_stdvec(all).unwrap_or_default();
            let _ = write_atomic(&self.root.join("closed"), &all);
        }
        *closed = true;
    }
    fn reopen(&self) -> Vec<Partial> {
        let at = self.root.join("closed");
        let all = std::fs::read(&at).unwrap_or_default();
        match std::fs::remove_file(at) {
            Ok(()) => postcard::from_bytes(&all).unwrap_or_default(),
            // They'd still be taken for right next time.
            Err(_) => Vec::new(),
        }
    }
    fn delete_pending_send(&self, id: &TransferId) -> Result<()> {
        let _open = self.open_still()?;
        match std::fs::remove_file(self.root.join("sending").join(format!("{id}.json"))) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }
    // One after the other in a file: each the id and when, in seconds.
    fn save_ended(&self, id: &TransferId) -> Result<()> {
        let _open = self.open_still()?;
        let mut f = std::fs::OpenOptions::new();
        let f = f.create(true).write(true).truncate(false);
        let mut f = f.open(self.root.join("ended"))?;
        // Not all of one may be there, if the disk was full.
        let end = f.metadata()?.len() / 24 * 24;
        f.seek(std::io::SeekFrom::Start(end))?;
        let line = [&id.0[..], &now_secs().to_le_bytes()].concat();
        Ok(f.write_all(&line)?)
    }
    fn load_ended(&self) -> Result<Vec<TransferId>> {
        let path = self.root.join("ended");
        let all = read_opt(&path)?.unwrap_or_default();
        let since = now_secs().saturating_sub(ENDED_FOR);
        let when = |line: &[u8; 24]| u64::from_le_bytes(line[16..].try_into().unwrap());
        let mut recent = all.as_chunks::<24>().0.to_vec();
        recent.retain(|line| when(line) >= since);
        // Also what a crash left half written.
        if recent.len() * 24 != all.len() {
            self.write(&path, &recent.concat(), true)?;
        }
        let id = |line: [u8; 24]| TransferId(line[..16].try_into().unwrap());
        Ok(recent.into_iter().map(id).collect())
    }
    fn save_said(&self, seq: u64) -> Result<()> {
        let seq = seq.to_string();
        self.write(&self.root.join("said"), seq.as_bytes(), true)
    }
    fn load_said(&self) -> u64 {
        let said = std::fs::read_to_string(self.root.join("said"));
        said.ok().and_then(|s| s.parse().ok()).unwrap_or(0)
    }
    fn save_drives(&self, all: &[(PathBuf, bool)]) -> Result<()> {
        let one = |(at, waits): &(PathBuf, bool)| (path::One(at.clone()), *waits);
        let all: Vec<_> = all.iter().map(one).collect();
        let j = serde_json::to_vec(&all).map_err(|e| Error::Other(e.to_string()))?;
        self.write(&self.root.join("drives.json"), &j, true)
    }
    fn load_drives(&self) -> Result<Vec<(PathBuf, bool)>> {
        let all = read_opt(&self.root.join("drives.json"))?.unwrap_or_default();
        let all: Vec<(path::One, bool)> = serde_json::from_slice(&all).unwrap_or_default();
        Ok(all.into_iter().map(|(p, waits)| (p.0, waits)).collect())
    }
}

/// What's proven of [`Bitmap`]: see `formal/README.md`.
#[cfg(kani)]
mod proofs {
    use super::*;

    /// Any of 65 to 128 chunks.
    fn any() -> Bitmap {
        let len = kani::any_where(|len: &u64| (65..=128).contains(len));
        let (first, mut last): (u64, u64) = kani::any();
        last &= u64::MAX >> (128 - len);
        let (words, ones) = (vec![first, last], ones([first, last]));
        Bitmap { len, words, ones }
    }

    fn ones(words: [u64; 2]) -> u64 {
        words.map(|w| w.count_ones() as u64).iter().sum()
    }

    fn is_counted(b: &Bitmap) -> bool {
        b.count() == ones([b.words[0], b.words[1]])
    }

    /// Setting and clearing one changes that one only.
    #[kani::proof]
    #[kani::unwind(3)]
    fn a_bitmap_is_a_set() {
        let (mut b, i, other): (_, u64, u64) = (any(), kani::any(), kani::any());
        let (was, there) = (b.get(other), b.get(i));
        assert!(!there || i < b.len());
        if kani::any() {
            kani::assume(i < b.len());
            b.set(i);
            assert_eq!(b.get(other), was || other == i);
        } else {
            b.clear(i);
            assert_eq!(b.get(other), was && other != i);
        }
        assert!(is_counted(&b));
    }

    /// The next missing one is missing, and there's none before it.
    #[kani::proof]
    #[kani::unwind(4)]
    fn no_missing_chunk_is_passed_over() {
        let (b, from, other): (_, u64, u64) = (any(), kani::any(), kani::any());
        let next = b.next_missing(from);
        if let Some(i) = next {
            assert!(from <= i && i < b.len() && !b.get(i));
        }
        kani::assume(from <= other && other < next.unwrap_or(b.len()));
        assert!(b.get(other));
    }

    /// For every set, range and place in it.
    #[kani::proof]
    #[kani::unwind(4)]
    fn a_range_is_all_that_is_in_it() {
        let (mut b, start, end, i): (_, u64, u64, u64) =
            (any(), kani::any(), kani::any(), kani::any());
        let (was, has) = (b.get(i), start <= i && i < end && i < b.len());
        assert!(!(was && has) || b.count_in(start, end) > 0);
        assert!(!(was && has) || b.has_more_in(None, start, end));
        assert!(!b.has_more_in(Some(&b), start, end));
        b.set_range(start, end);
        assert_eq!(b.get(i), was || has);
        let all = end.min(b.len()).saturating_sub(start);
        assert_eq!(b.count_in(start, end), all);
        assert!(is_counted(&b));
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn full_is_when_none_is_missing() {
        let b = any();
        assert_eq!(b.is_full(), b.next_missing(0).is_none());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn what_ended() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FsStore::open(tmp.path()).unwrap();
        let ids = [1, 2, 3].map(|n| TransferId([n; 16]));
        assert!(store.load_ended().unwrap().is_empty());
        store.save_ended(&ids[0]).unwrap();
        // Half of one, from a full disk, and one from long ago.
        let path = tmp.path().join("ended");
        let mut all = std::fs::read(&path).unwrap();
        all.extend([7; 10]);
        std::fs::write(&path, &all).unwrap();
        store.save_ended(&ids[1]).unwrap();
        assert_eq!(store.load_ended().unwrap(), ids[..2]);
        let mut all = std::fs::read(&path).unwrap();
        all[16..24].copy_from_slice(&(now_secs() - ENDED_FOR - 1).to_le_bytes());
        std::fs::write(&path, &all).unwrap();
        store.save_ended(&ids[2]).unwrap();
        assert_eq!(store.load_ended().unwrap(), ids[1..]);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 48);
    }

    /// Once it's shut down, someone else may use the folder, or delete it.
    #[test]
    fn nothing_is_written_once_it_is_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FsStore::open(tmp.path().join("state")).unwrap();
        let id = TransferId([1; 16]);
        let write = || -> Vec<Result<()>> {
            vec![
                store.save_bitmap(&id, 0, &Bitmap::new(3)),
                store.save_chunks(&id, 0, &Chunks::default()),
                store.save_all_chunks(&id, &[]),
                store.save_peers(&[]),
                store.save_ended(&id),
                store.delete_transfer(&id),
                store.delete_pending_send(&id),
            ]
        };
        assert!(write().iter().all(|r| r.is_ok()));
        assert_eq!(store.reopen(), []);
        let here = Stamp::of(&std::fs::metadata(tmp.path()).unwrap());
        let here = [(id, 0, here.unwrap())];
        store.close(Some(&here));
        store.close(None);
        assert_eq!(store.reopen(), here);
        assert_eq!(store.reopen(), []);
        std::fs::remove_dir_all(tmp.path().join("state")).unwrap();
        assert!(write().iter().all(|r| r.is_err()));
        assert!(!tmp.path().join("state").exists());
    }

    /// Whatever happens to the list of devices on disk, we start, forget none
    /// that can still be read, and keep the rest for whoever looks into it.
    #[test]
    fn a_damaged_list_of_devices() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FsStore::open(tmp.path()).unwrap();
        let (at, kept) = ["peers.json", "peers.json.damaged"]
            .map(|name| tmp.path().join(name))
            .into();
        let names = |all: &[PeerEntry]| -> Vec<_> { all.iter().map(|p| p.name.clone()).collect() };
        let peers = ["a", "b", "c"].map(|name| PeerEntry {
            peer: Some(crate::Identity::generate().peer_id()),
            name: Some(name.into()),
            blocked: name == "b",
            addresses: vec![Address::new("tcp://1.2.3.4:5").unwrap()],
            ..PeerEntry::default()
        });
        store.save_peers(&peers).unwrap();
        assert_eq!(names(&store.load_peers().unwrap()), names(&peers));
        let whole = std::fs::read(&at).unwrap();

        // An address older versions took is left out.
        let text = String::from_utf8(whole.clone()).unwrap();
        std::fs::write(&at, text.replacen("tcp://1.2.3.4:5", "nowhere", 1)).unwrap();
        let read = store.load_peers().unwrap();
        assert_eq!(names(&read), names(&peers));
        let addresses = |p: &PeerEntry| p.addresses.len();
        assert_eq!(read.iter().map(addresses).collect::<Vec<_>>(), [0, 1, 1]);
        assert!(read[1].blocked && !kept.exists());

        // The second one can't be read.
        std::fs::write(&at, text.replacen("\"blocked\": true", "\"blocked\": 7", 1)).unwrap();
        let read = store.load_peers().unwrap();
        assert_eq!(names(&read), [Some("a".into()), Some("c".into())]);
        assert_eq!(std::fs::read(&at).unwrap(), std::fs::read(&kept).unwrap());

        for i in 0..whole.len() {
            let mut other = whole.clone();
            other[i] ^= 0x15;
            for bad in [&other, &whole[..i]] {
                let _ = std::fs::remove_file(&kept);
                std::fs::write(&at, bad).unwrap();
                let read = store.load_peers().unwrap();
                assert!(read.len() == 3 || std::fs::read(&kept).unwrap() == bad);
            }
        }
    }

    /// Whatever else is among the transfers, and whatever became of one, we
    /// start, and those that can be read are there.
    #[test]
    fn a_transfer_that_cant_be_read() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FsStore::open(tmp.path()).unwrap();
        let all = tmp.path().join("transfers");
        let me = crate::Identity::generate();
        let one = |_| {
            let size = crate::manifest::MIN_CHUNK_SIZE;
            let m = Manifest::new(&me, 1, None, size, None);
            let rec = TransferRecord::incoming(&m);
            store.save_transfer(&rec).unwrap();
            store.save_manifest(&rec.id, &m.sign(&me).unwrap()).unwrap();
            rec.id
        };
        let [good, cut, unreadable] = [0, 1, 2].map(one);
        let at = |id: TransferId, name: &str| all.join(id.to_string()).join(name);
        std::fs::write(all.join(".DS_Store"), "x").unwrap();
        std::fs::create_dir(all.join("empty")).unwrap();
        std::fs::write(at(cut, "manifest.bin"), "x").unwrap();
        // Reading that is an error, whoever we are.
        std::fs::remove_file(at(unreadable, "record.json")).unwrap();
        std::fs::create_dir(at(unreadable, "record.json")).unwrap();
        let read = store.load_all().unwrap();
        assert_eq!(read.iter().map(|(r, _)| r.id).collect::<Vec<_>>(), [good]);
    }

    /// Each file gets its own list back, a list saved for one file goes
    /// before those saved for all, and damage never brings us down.
    #[test]
    fn the_lists_of_all_files() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FsStore::open(tmp.path()).unwrap();
        let id = TransferId([7; 16]);
        let lists = [vec![(5, [1; 32])], vec![], vec![(6, [2; 32]), (7, [3; 32])]];
        let lists = lists.map(|list| Arc::new(Chunks::new(list)));
        assert!(store.load_chunks(&id, 0).unwrap().is_none());
        store.save_all_chunks(&id, &lists).unwrap();
        let read = |file| store.load_chunks(&id, file).unwrap();
        for (file, list) in (0..).zip(&lists) {
            assert_eq!(read(file).as_ref(), Some(&**list));
        }
        assert!(read(3).is_none());
        let own = Chunks::new(vec![(8, [9; 32])]);
        store.save_chunks(&id, 1, &own).unwrap();
        assert_eq!(read(1), Some(own));
        assert_eq!(read(2).as_ref(), Some(&*lists[2]));

        // As version 0.2 had them.
        let old = store.dir(&id).join("hashes.bin");
        let ends = [3u64, 64, 64, 96].map(u64::to_le_bytes).concat();
        let hashes = [[1; 32], [2; 32], [3; 32]];
        std::fs::write(&old, [ends, hashes.concat()].concat()).unwrap();
        let read = |file| store.load_hashes(&id, file).unwrap();
        assert_eq!(read(0).unwrap(), hashes[..2]);
        assert_eq!(read(1).unwrap(), [[0; 32]; 0]);
        assert_eq!(read(2).unwrap(), hashes[2..]);
        assert!(read(3).is_none());

        for at in [old, store.dir(&id).join("chunkmaps.bin")] {
            let whole = std::fs::read(&at).unwrap();
            for i in 0..whole.len() {
                let mut other = whole.clone();
                other[i] ^= 0xff;
                for bad in [&other, &whole[..i]] {
                    std::fs::write(&at, bad).unwrap();
                    (0..4).for_each(|file| drop(store.load_hashes(&id, file)));
                    (0..4).for_each(|file| drop(store.load_chunks(&id, file)));
                }
            }
        }
    }

    proptest! {
        #[test]
        fn bitmap_model(
            len in 0u64..700,
            sets in proptest::collection::vec(0u64..700, 0..300),
            ranges in proptest::collection::vec((0u64..800, 0u64..800), 0..3),
        ) {
            let mut bm = Bitmap::new(len);
            let mut model = std::collections::BTreeSet::new();
            for s in sets {
                if s < len { bm.set(s); model.insert(s); }
            }
            for (start, end) in ranges {
                bm.set_range(start, end);
                model.extend(start..end.min(len));
            }
            prop_assert_eq!(bm.count(), model.len() as u64);
            prop_assert_eq!(bm.is_full(), model.len() as u64 == len);
            let first_missing = (0..len).find(|i| !model.contains(i));
            prop_assert_eq!(bm.next_missing(0), first_missing);
            let rt = Bitmap::from_bytes(&bm.to_bytes(), len).unwrap();
            prop_assert_eq!(&rt, &bm);
            // Bits beyond the end don't count.
            let mut stray = bm.clone();
            if let Some(last) = stray.words.last_mut().filter(|_| len % 64 != 0) {
                *last |= u64::MAX << (len % 64);
            }
            prop_assert_eq!(Bitmap::from_bytes(&stray.to_bytes(), len).unwrap(), bm);
        }
    }
}
