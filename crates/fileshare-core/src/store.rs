//! Durable state: transfer records, progress bitmaps, chunk-hash lists and
//! the peer book. Everything needed to resume after a crash, reboot or an
//! arbitrarily long offline period lives here.
//!
//! Crash-safety invariant: a bit is set in a *persisted* bitmap only after the
//! corresponding chunk data has been fsynced. So after any crash, the
//! persisted bitmap is a subset of the chunks actually on disk.

use crate::{
    id::PeerId,
    manifest::{Hash, SignedManifest, TransferId},
    transport::Address,
    wire::Role,
    Error, Result,
};
use serde::{Deserialize, Serialize};
use std::{
    io::Write,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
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

/// Write via temp file + fsync + rename so readers never see a torn file.
pub fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(
        ".{}.tmp{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("f"),
        std::process::id()
    ));
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    #[cfg(unix)]
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

/// A fixed-size bitset of verified chunks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bitmap {
    len: u64,
    words: Vec<u64>,
}

impl Bitmap {
    pub fn new(len: u64) -> Self {
        Self {
            len,
            words: vec![0; len.div_ceil(64) as usize],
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
        self.words[(i / 64) as usize] |= 1 << (i % 64);
    }
    pub fn clear(&mut self, i: u64) {
        if i < self.len {
            self.words[(i / 64) as usize] &= !(1 << (i % 64));
        }
    }
    /// Set indices, in order.
    pub fn ones(&self) -> impl Iterator<Item = u64> + '_ {
        (0..self.len).filter(|&i| self.get(i))
    }
    pub fn count(&self) -> u64 {
        self.words.iter().map(|w| w.count_ones() as u64).sum()
    }
    pub fn is_full(&self) -> bool {
        self.count() == self.len
    }
    /// First unset index at or after `from`.
    pub fn next_missing(&self, from: u64) -> Option<u64> {
        let mut i = from;
        while i < self.len {
            let w = self.words[(i / 64) as usize] >> (i % 64);
            if w == u64::MAX >> (i % 64) {
                i = (i / 64 + 1) * 64;
                continue;
            }
            if !self.get(i) {
                return Some(i);
            }
            i += 1;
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
    pub sources: Vec<PathBuf>,
    /// Receiver: directory files are placed under.
    pub dest_dir: Option<PathBuf>,
    /// Receiver: accepted file indices.
    pub accepted: Vec<u32>,
    /// Receiver: final path of each finished file (index-aligned with manifest).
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub made: Option<PathBuf>,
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

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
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
    /// Where auto-accepted files go (default: download dir).
    pub dest_dir: Option<PathBuf>,
    /// Preferred local identity slug for outbound sends to this contact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_identity: Option<String>,
    /// Speed limits for everything exchanged with this device.
    #[serde(default, skip_serializing_if = "RateLimits::is_unlimited")]
    pub limits: RateLimits,
    pub addresses: Vec<Address>,
    pub last_seen: u64,
    /// Refuse every connection, offer and mailbox delivery from this device.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub blocked: bool,
}

pub trait StateStore: Send + Sync + 'static {
    fn save_transfer(&self, rec: &TransferRecord) -> Result<()>;
    fn save_manifest(&self, id: &TransferId, m: &SignedManifest) -> Result<()>;
    fn load_all(&self) -> Result<Vec<(TransferRecord, SignedManifest)>>;
    fn save_hashes(&self, id: &TransferId, file: u32, hashes: &[Hash]) -> Result<()>;
    fn load_hashes(&self, id: &TransferId, file: u32) -> Result<Option<Vec<Hash>>>;
    fn save_chunk_map(&self, id: &TransferId, file: u32, chunks: &[(u32, Hash)]) -> Result<()>;
    fn load_chunk_map(&self, id: &TransferId, file: u32) -> Result<Option<Vec<(u32, Hash)>>>;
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
}

/// What the user asked to send, before it becomes a transfer.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PendingSend {
    pub id: TransferId,
    pub peer: PeerId,
    pub paths: Vec<PathBuf>,
    pub message: Option<String>,
    pub chunk_size: Option<u32>,
    pub created_at: u64,
    /// The modules that change what's sent. `None`, from an older version:
    /// those that always do.
    #[serde(default)]
    pub modules: Option<Vec<String>>,
}

/// Directory-backed store: `<root>/transfers/<id>/...`, `<root>/peers.json`.
pub struct FsStore {
    root: PathBuf,
}

impl FsStore {
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        std::fs::create_dir_all(root.join("transfers"))?;
        Ok(Self { root })
    }
    fn dir(&self, id: &TransferId) -> PathBuf {
        self.root.join("transfers").join(id.to_string())
    }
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
        let j = serde_json::to_vec_pretty(rec).map_err(|e| Error::Other(e.to_string()))?;
        write_atomic(&self.dir(&rec.id).join("record.json"), &j)
    }
    fn save_manifest(&self, id: &TransferId, m: &SignedManifest) -> Result<()> {
        write_atomic(&self.dir(id).join("manifest.bin"), &postcard::to_stdvec(m)?)
    }
    fn load_all(&self) -> Result<Vec<(TransferRecord, SignedManifest)>> {
        let mut out = Vec::new();
        for e in std::fs::read_dir(self.root.join("transfers"))? {
            let d = e?.path();
            let (Some(r), Some(m)) = (
                read_opt(&d.join("record.json"))?,
                read_opt(&d.join("manifest.bin"))?,
            ) else {
                continue;
            };
            let (Ok(r), Ok(m)) = (
                serde_json::from_slice::<TransferRecord>(&r),
                postcard::from_bytes::<SignedManifest>(&m),
            ) else {
                tracing::warn!("skipping corrupt transfer state in {}", d.display());
                continue;
            };
            out.push((r, m));
        }
        Ok(out)
    }
    fn save_hashes(&self, id: &TransferId, file: u32, hashes: &[Hash]) -> Result<()> {
        write_atomic(
            &self.dir(id).join(format!("hashes-{file}.bin")),
            &hashes.concat(),
        )
    }
    fn load_hashes(&self, id: &TransferId, file: u32) -> Result<Option<Vec<Hash>>> {
        Ok(
            read_opt(&self.dir(id).join(format!("hashes-{file}.bin")))?.and_then(|b| {
                (b.len() % 32 == 0).then(|| b.chunks(32).map(|c| c.try_into().unwrap()).collect())
            }),
        )
    }
    fn save_chunk_map(&self, id: &TransferId, file: u32, chunks: &[(u32, Hash)]) -> Result<()> {
        let mut raw = Vec::with_capacity(chunks.len() * 36);
        for (len, hash) in chunks {
            raw.extend_from_slice(&len.to_le_bytes());
            raw.extend_from_slice(hash);
        }
        write_atomic(&self.dir(id).join(format!("chunkmap-{file}.bin")), &raw)
    }
    fn load_chunk_map(&self, id: &TransferId, file: u32) -> Result<Option<Vec<(u32, Hash)>>> {
        Ok(
            read_opt(&self.dir(id).join(format!("chunkmap-{file}.bin")))?.and_then(|b| {
                if b.len() % 36 != 0 {
                    return None;
                }
                let mut out = Vec::with_capacity(b.len() / 36);
                for rec in b.as_chunks::<36>().0 {
                    let len = u32::from_le_bytes(rec[..4].try_into().unwrap());
                    let hash: Hash = rec[4..36].try_into().unwrap();
                    out.push((len, hash));
                }
                Some(out)
            }),
        )
    }
    fn save_bitmap(&self, id: &TransferId, file: u32, bm: &Bitmap) -> Result<()> {
        write_atomic(
            &self.dir(id).join(format!("bitmap-{file}.bin")),
            &bm.to_bytes(),
        )
    }
    fn load_bitmap(&self, id: &TransferId, file: u32, len: u64) -> Result<Option<Bitmap>> {
        Ok(read_opt(&self.dir(id).join(format!("bitmap-{file}.bin")))?
            .and_then(|b| Bitmap::from_bytes(&b, len).ok()))
    }
    fn delete_transfer(&self, id: &TransferId) -> Result<()> {
        match std::fs::remove_dir_all(self.dir(id)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }
    fn save_peers(&self, peers: &[PeerEntry]) -> Result<()> {
        let j = serde_json::to_vec_pretty(peers).map_err(|e| Error::Other(e.to_string()))?;
        write_atomic(&self.root.join("peers.json"), &j)
    }
    fn load_peers(&self) -> Result<Vec<PeerEntry>> {
        Ok(match read_opt(&self.root.join("peers.json"))? {
            Some(b) => serde_json::from_slice(&b).unwrap_or_default(),
            None => Vec::new(),
        })
    }
    fn save_pending_send(&self, p: &PendingSend) -> Result<()> {
        let j = serde_json::to_vec_pretty(p).map_err(|e| Error::Other(e.to_string()))?;
        write_atomic(
            &self.root.join("sending").join(format!("{}.json", p.id)),
            &j,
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
    fn delete_pending_send(&self, id: &TransferId) -> Result<()> {
        match std::fs::remove_file(self.root.join("sending").join(format!("{id}.json"))) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn bitmap_model(len in 0u64..700, sets in proptest::collection::vec(0u64..700, 0..300)) {
            let mut bm = Bitmap::new(len);
            let mut model = std::collections::BTreeSet::new();
            for s in sets {
                if s < len { bm.set(s); model.insert(s); }
            }
            prop_assert_eq!(bm.count(), model.len() as u64);
            prop_assert_eq!(bm.is_full(), model.len() as u64 == len);
            let first_missing = (0..len).find(|i| !model.contains(i));
            prop_assert_eq!(bm.next_missing(0), first_missing);
            let rt = Bitmap::from_bytes(&bm.to_bytes(), len).unwrap();
            prop_assert_eq!(rt, bm);
        }
    }
}
