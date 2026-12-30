//! What's kept on the disk: transfers, who is known, and a few small things. With it everything goes
//! on after a crash, a restart, or however long nobody was there.
//!
//! Of what was received, only what the disk has for sure is noted as being there.

use crate::{
    engine::{fsio, get::Got, list::Entry, ranges::Ranges, rules::Deal},
    id::PeerId,
    manifest::{Share, TransferId},
    transport::Address,
    Error, Result,
};
use serde::{Deserialize, Deserializer, Serialize};
use std::{
    collections::BTreeMap,
    io::Write,
    path::{Path, PathBuf},
    sync::{RwLock, RwLockReadGuard},
    time::{SystemTime, UNIX_EPOCH},
};

pub(crate) mod old;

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
    let dir = path.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir)?;
    if !path.exists() {
        // The folders it's in may be new as well.
        fsio::sync_dirs(dir)?;
    }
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
    let mut how = std::fs::OpenOptions::new();
    how.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut how, 0o600);
    let written = how.open(&tmp).and_then(|mut f| {
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)
    });
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(fsio::sync_dir(dir)?)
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

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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

fn is_default<T: Default + PartialEq>(it: &T) -> bool {
    *it == T::default()
}

/// A transfer, but for the list of its files and what's here of them.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Record {
    pub id: TransferId,
    pub peer: PeerId,
    pub deal: Deal,
    pub created_at: u64,
    pub updated_at: u64,
    pub note: Option<String>,
    /// How many files there are and their bytes, and the first of them.
    pub files: u64,
    pub bytes: u64,
    pub first: Vec<Entry>,
    /// Others are sent the same.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share: Option<Share>,
    /// What it's called among them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub common: Option<TransferId>,
    /// The user took it off the list. It's kept until the other side knows how it ended.
    #[serde(default, skip_serializing_if = "is_default")]
    pub removed: bool,
    /// Its own speed limit, in bytes per second.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<u64>,
    /// It goes on over mobile data, whatever others do.
    #[serde(default, skip_serializing_if = "is_default")]
    pub allow_metered: bool,
    /// Why this side waits, in words.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,

    /// Sender: what was picked.
    #[serde(default, with = "path::all", skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<PathBuf>,
    /// Receiver: so many pages the list of files has.
    #[serde(default, skip_serializing_if = "is_default")]
    pub pages: u64,
    /// All files in it are known, and their list is saved.
    #[serde(default, skip_serializing_if = "is_default")]
    pub listed: bool,
    /// Sender: goes on without what can't be read.
    #[serde(default, skip_serializing_if = "is_default")]
    pub anyway: bool,
    /// Sender: the modules that were chosen, and of them those that change its pieces.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modules: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub packs: Vec<String>,
    /// Sender: see [`Walk::real`](crate::engine::walk::Walk::real).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub real: BTreeMap<String, path::One>,
    /// Sender: the folder of files that modules made for it.
    #[serde(
        default,
        with = "path::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub made: Option<PathBuf>,
    /// Those it waits for when they're away.
    #[serde(default, with = "path::all", skip_serializing_if = "Vec::is_empty")]
    pub drives: Vec<PathBuf>,
    /// Sender: what of it isn't sent, in words.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passed: Option<String>,
    /// Sender: files it goes on without.
    #[serde(default, skip_serializing_if = "Ranges::is_empty")]
    pub left: Ranges,

    /// Receiver: where it goes.
    #[serde(
        default,
        with = "path::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub dest: Option<PathBuf>,
    /// Receiver: that was there. If it isn't, its drive is away.
    #[serde(default, skip_serializing_if = "is_default")]
    pub there: bool,
    /// There may be a folder with what isn't done, to be deleted once it's over.
    #[serde(default, skip_serializing_if = "is_default")]
    pub staged: bool,
    /// Receiver: modules that are still to have the files that arrived, by name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub owed: Vec<String>,

    /// How many files and bytes were there when this was saved.
    #[serde(default)]
    pub done: (u64, u64),
}

impl Record {
    pub fn new(id: TransferId, peer: PeerId, deal: Deal) -> Self {
        Self {
            id,
            peer,
            deal,
            created_at: now_secs(),
            updated_at: now_secs(),
            note: None,
            files: 0,
            bytes: 0,
            first: Vec::new(),
            share: None,
            common: None,
            removed: false,
            rate_limit: None,
            allow_metered: false,
            why: None,
            paths: Vec::new(),
            pages: 0,
            listed: false,
            anyway: false,
            modules: None,
            packs: Vec::new(),
            real: BTreeMap::new(),
            made: None,
            drives: Vec::new(),
            passed: None,
            left: Ranges::default(),
            dest: None,
            there: false,
            staged: false,
            owed: Vec::new(),
            done: (0, 0),
        }
    }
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
    /// Refuse every connection and offer from this device.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub blocked: bool,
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

pub const PEERS_FILE: &str = "peers.json";

/// All of it in one folder: `transfers/<id>/...`, `peers.json` and so on.
pub struct FsStore {
    root: PathBuf,
    closed: RwLock<bool>,
}

fn read_opt(p: &Path) -> Result<Option<Vec<u8>>> {
    match std::fs::read(p) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn from_json<T: for<'a> Deserialize<'a>>(all: &[u8]) -> Result<T> {
    serde_json::from_slice(all).map_err(|e| Error::Other(e.to_string()))
}

fn to_json<T: Serialize + ?Sized>(it: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(it).map_err(|e| Error::Other(e.to_string()))
}

const RECORD: &str = "record.json";

impl FsStore {
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        std::fs::create_dir_all(root.join("transfers"))?;
        Ok(Self {
            root,
            closed: RwLock::new(false),
        })
    }

    fn dir(&self, id: &TransferId) -> PathBuf {
        self.root.join("transfers").join(id.to_string())
    }

    /// Where the list of its files is.
    pub fn list(&self, id: &TransferId) -> PathBuf {
        self.dir(id).join("list")
    }

    /// While this is held it isn't closed. Then someone else may have the
    /// folder, or it's deleted.
    fn open_still(&self) -> Result<RwLockReadGuard<'_, bool>> {
        let closed = self.closed.read().unwrap();
        (!*closed).then_some(closed).ok_or(Error::Closed)
    }

    /// Nothing is written from now on.
    pub fn close(&self) {
        *self.closed.write().unwrap() = true;
    }

    fn write(&self, path: &Path, data: &[u8]) -> Result<()> {
        let _open = self.open_still()?;
        write_atomic(path, data)
    }

    pub fn save(&self, rec: &Record) -> Result<()> {
        self.write(&self.dir(&rec.id).join(RECORD), &to_json(rec)?)
    }

    pub fn save_got(&self, id: &TransferId, got: &Got) -> Result<()> {
        let at = self.dir(id).join("got");
        self.write(&at, &to_json(got)?)
    }

    pub fn load_got(&self, id: &TransferId) -> Result<Got> {
        let got = read_opt(&self.dir(id).join("got"))?;
        got.map_or_else(|| Ok(Got::default()), |got| from_json(&got))
    }

    pub fn load_all(&self) -> Result<Vec<Record>> {
        let mut out = Vec::new();
        for d in std::fs::read_dir(self.root.join("transfers"))?.flatten() {
            let d = d.path();
            let read = || match d.join("manifest.bin").exists() {
                true => old::take_over(self, &d),
                false => {
                    let rec = read_opt(&d.join(RECORD))?;
                    rec.map(|rec| from_json(&rec)).transpose()
                }
            };
            // Whatever is in there, and whatever became of one: the others go on.
            match read() {
                Ok(Some(one)) => out.push(one),
                // It never got that far, or was about to be deleted.
                Ok(None) => _ = std::fs::remove_dir_all(&d),
                Err(e) => tracing::warn!("a transfer can't be read, in {}: {e}", d.display()),
            }
        }
        out.extend(old::unsent(self));
        Ok(out)
    }

    pub fn delete_transfer(&self, id: &TransferId) -> Result<()> {
        let _open = self.open_still()?;
        let dir = self.dir(id);
        // First, or it would be there again without the rest after a crash.
        let _ = std::fs::remove_file(dir.join(RECORD));
        match std::fs::remove_dir_all(dir) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }

    pub fn save_peers(&self, peers: &[PeerEntry]) -> Result<()> {
        let j = serde_json::to_vec_pretty(peers).map_err(|e| Error::Other(e.to_string()))?;
        self.write(&self.root.join(PEERS_FILE), &j)
    }

    pub fn load_peers(&self) -> Result<Vec<PeerEntry>> {
        let at = self.root.join(PEERS_FILE);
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

    /// The number of the last [record](crate::discovery::PeerRecord) others
    /// may have.
    pub fn save_said(&self, seq: u64) -> Result<()> {
        let seq = seq.to_string();
        self.write(&self.root.join("said"), seq.as_bytes())
    }

    pub fn load_said(&self) -> u64 {
        let said = std::fs::read_to_string(self.root.join("said"));
        said.ok().and_then(|s| s.parse().ok()).unwrap_or(0)
    }

    /// See [`Drives`](crate::drives::Drives).
    pub fn save_drives(&self, all: &[(PathBuf, bool)]) -> Result<()> {
        let one = |(at, waits): &(PathBuf, bool)| (path::One(at.clone()), *waits);
        let all: Vec<_> = all.iter().map(one).collect();
        self.write(&self.root.join("drives.json"), &to_json(&all)?)
    }

    pub fn load_drives(&self) -> Result<Vec<(PathBuf, bool)>> {
        let all = read_opt(&self.root.join("drives.json"))?.unwrap_or_default();
        let all: Vec<(path::One, bool)> = serde_json::from_slice(&all).unwrap_or_default();
        Ok(all.into_iter().map(|(p, waits)| (p.0, waits)).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Once it's shut down, someone else may use the folder, or delete it.
    #[test]
    fn nothing_is_written_once_it_is_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FsStore::open(tmp.path().join("state")).unwrap();
        let id = TransferId([1; 16]);
        let write = || -> Vec<Result<()>> {
            vec![
                store.save_got(&id, &Got::default()),
                store.save_peers(&[]),
                store.delete_transfer(&id),
            ]
        };
        assert!(write().iter().all(|r| r.is_ok()));
        store.close();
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
        let peer = crate::Identity::generate().peer_id();
        let [good, cut, unreadable] = [0, 1, 2].map(|n| {
            let rec = Record::new(TransferId([n; 16]), peer, Deal::give());
            store.save(&rec).unwrap();
            rec
        });
        let at = |rec: &Record| store.dir(&rec.id).join(RECORD);
        std::fs::write(all.join(".DS_Store"), "x").unwrap();
        std::fs::create_dir(all.join("empty")).unwrap();
        std::fs::write(at(&cut), "x").unwrap();
        // Reading that is an error, whoever we are.
        std::fs::remove_file(at(&unreadable)).unwrap();
        std::fs::create_dir(at(&unreadable)).unwrap();
        assert_eq!(store.load_all().unwrap(), [good]);
        assert!(!all.join("empty").exists() && at(&cut).exists());
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;
    use crate::engine::crash::{self, disk, files, how, Its, Name, TORN};

    const ROOT: usize = 0;
    const STATE: usize = 1;
    const DIR: usize = 2;
    const AT: usize = 3;
    const TMP: usize = 4;
    /// What was at `AT` before that, and may be there again.
    const OLDER: usize = 5;
    const NEW: u8 = 9;

    /// Whatever happened to it before, as long as only `write_atomic` wrote there.
    fn any() {
        let d = disk();
        how().called = &[
            ("/", 9),
            ("/s", ROOT),
            ("/s/t", STATE),
            ("/s/t/r", DIR),
            ("/s/t/.tmp", DIR),
        ];
        how().text = ".tmp";
        let one = |n: usize| kani::any::<bool>().then_some(n);
        for n in 0..5 {
            d.names[n] = Name {
                now: one(n),
                kept: one(n),
            };
            files()[n] = Its {
                has: kani::any(),
                synced: kani::any(),
                len: 0,
                tells: false,
                ours: true,
            };
        }
        files()[OLDER] = files()[AT];
        files()[OLDER].has = kani::any();
        d.names[ROOT] = Name {
            now: Some(ROOT),
            kept: Some(ROOT),
        };
        if kani::any() {
            d.names[AT].kept = Some(OLDER);
            // It was renamed, and nobody knows whether that stays.
            d.names[TMP].kept = one(AT);
        }
        kani::assume(valid());
    }

    fn valid() -> bool {
        let d = disk();
        let [_, state, dir, at, tmp, ..] = d.names;
        let whole =
            |n: Option<usize>| n.is_none_or(|n| files()[n].synced && files()[n].has != TORN);
        let stays = |of: Name| of.now.is_some() && of.now == of.kept;
        // Its folders are there for good before it is. One that's deleted isn't made again.
        let there = at.now.or(at.kept).is_none() || stays(state) && stays(dir);
        let below = (at.now.or(tmp.now).is_none() || dir.now.is_some())
            && (dir.now.is_none() || state.now.is_some());
        let its = tmp
            .now
            .is_none_or(|n| at.now != Some(n) && at.kept != Some(n));
        whole(at.now) && whole(at.kept) && there && below && its
    }

    crash::on_disk! {
    /// Whenever it stops: what's there is what was there before, or the new, and all of it.
    #[kani::unwind(11)]
    fn it_is_the_old_or_the_new() {
        any();
        let (was, stays) = (disk().has(AT), disk().after(AT));
        let done = write_atomic(Path::new("/s/t/r"), &[TORN, NEW]).is_ok();
        assert!(valid());
        let (is, after) = (disk().has(AT), disk().after(AT));
        assert!(is == was || is == Some(NEW));
        assert!(after == was || after == stays || after == Some(NEW));
        assert!(!done || is == Some(NEW) && after == Some(NEW));
        kani::cover!(done && was.is_none());
        kani::cover!(done && was.is_some());
        kani::cover!(disk().stopped && is == Some(NEW) && after == stays && after != was);
        kani::cover!(!done && !disk().stopped && is == Some(NEW));
    }
    }
}
