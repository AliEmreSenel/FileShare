//! What waits on a server for devices that aren't there. Whoever leaves
//! something is told that it's kept, and then forgets about it: so it's on the
//! disk before that, and still there after a restart.

use super::{beyond_share, hex_lower, HubConfig, Piece};
use fileshare_core::{store::write_atomic, PeerId};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    net::IpAddr,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

/// What an item takes up besides what's in it: a file of its own, and what's
/// known of it here.
pub const ITEM_BYTES: usize = 8192;
/// How many items one address may leave in a minute: the disk is for others
/// too.
pub const MOST_A_MINUTE: u32 = 60;
/// A clock may be wrong until it has asked others for the time. What was here
/// before isn't thrown away so soon.
const SETTLED: Duration = Duration::from_secs(600);

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Item {
    /// The later one of two has the higher one.
    pub nth: u64,
    pub to: PeerId,
    pub from: PeerId,
    /// The sender's number for it (see [`Piece::nr`]).
    pub nr: Option<u64>,
    /// The address it came from, as in [`fileshare_core::interface::network`].
    pub ip: IpAddr,
    pub expires: u64,
    pub len: usize,
    #[serde(skip)]
    pub mid: String,
    /// If it isn't on the disk.
    #[serde(skip)]
    blob: Option<Vec<u8>>,
}

impl Item {
    /// One of `len` bytes, none of which are here yet (see [`Self::more`]).
    pub fn new(
        (to, from): (PeerId, PeerId),
        nr: Option<u64>,
        ip: IpAddr,
        len: usize,
        expires: u64,
    ) -> Option<Self> {
        let mut mid = [0u8; 16];
        getrandom::fill(&mut mid).ok()?;
        Some(Self {
            nth: 0,
            to,
            from,
            nr,
            ip,
            expires,
            len,
            mid: hex_lower(&mid),
            blob: Some(Vec::new()),
        })
    }

    /// Whether this piece is what comes next of it.
    pub fn goes_on(&self, to: PeerId, piece: &Piece) -> bool {
        let here = self.blob.as_ref().map(Vec::len);
        (self.to, self.nr, self.len, here) == (to, Some(piece.nr), piece.len, Some(piece.at))
    }

    /// Whether that's all of it now. None if it's more than it should be.
    pub fn more(&mut self, piece: Vec<u8>) -> Option<bool> {
        let blob = self.blob.get_or_insert_default();
        blob.extend(piece);
        (blob.len() <= self.len).then_some(blob.len() == self.len)
    }

    fn size(&self) -> usize {
        self.len + ITEM_BYTES
    }

    /// Whether `old` is the same one, left here before.
    fn replaces(&self, old: &Item) -> bool {
        self.nr.is_some() && (self.nr, self.from, self.to) == (old.nr, old.from, old.to)
    }
}

/// Where to read an item, or a part of it, without keeping others from theirs.
pub enum Blob {
    Here(Vec<u8>),
    At(PathBuf, usize, usize),
}

impl Blob {
    /// None if it was deleted since.
    pub fn read(self) -> Option<Vec<u8>> {
        let (path, from, most) = match self {
            Blob::Here(blob) => return Some(blob),
            Blob::At(path, from, most) => (path, from, most),
        };
        let (mut file, _, start) = open_item(&path).ok()?;
        let mut blob = Vec::new();
        let from = start.checked_add(from as u64)?;
        file.seek(SeekFrom::Start(from)).ok()?;
        file.take(most as u64).read_to_end(&mut blob).ok()?;
        Some(blob)
    }
}

#[derive(Default)]
pub struct Mail {
    dir: Option<PathBuf>,
    boxes: HashMap<PeerId, Vec<Item>>,
    last: u64,
    /// Files of what isn't here any more, to be deleted.
    gone: Vec<PathBuf>,
    /// Since when each address left how many.
    left: HashMap<IpAddr, (u64, u32)>,
    /// When what was here before was read.
    opened: Option<Instant>,
}

impl Mail {
    /// What's in `dir`. Without one, nothing outlives this.
    pub fn open(dir: Option<PathBuf>) -> Self {
        let mut all = Self {
            dir,
            ..Self::default()
        };
        let mut items = Vec::new();
        let files = all.dir.as_ref().and_then(|d| std::fs::read_dir(d).ok());
        for f in files.into_iter().flatten().flatten() {
            match read_item(&f.path()) {
                Ok(it) => items.push(it),
                Err(e) => {
                    tracing::warn!("unreadable mail {}: {e}", f.path().display());
                    // Of one that wasn't written to its end.
                    if f.file_name().to_string_lossy().starts_with('.') {
                        let _ = std::fs::remove_file(f.path());
                    }
                }
            }
        }
        items.sort_by_key(|it| it.nth);
        all.opened = (!items.is_empty()).then(Instant::now);
        for it in items {
            all.add(it);
        }
        all
    }

    fn at(&self, mid: &str) -> Option<PathBuf> {
        Some(self.dir.as_ref()?.join(mid))
    }

    /// Write it into [`Self::dir`]. It isn't there before [`Self::add`].
    pub fn write(dir: &Path, it: &mut Item) -> io::Result<()> {
        let mut file = postcard::to_stdvec(&*it).map_err(io::Error::other)?;
        file.extend(it.blob.take().unwrap_or_default());
        write_atomic(&dir.join(&it.mid), &file).map_err(io::Error::other)
    }

    pub fn dir(&self) -> Option<PathBuf> {
        self.dir.clone()
    }

    /// Whether this address left enough for now.
    pub fn busy(&self, ip: IpAddr, now: u64) -> bool {
        let left = self.left.get(&ip).filter(|_| !ip.is_unspecified());
        left.is_some_and(|(at, n)| now.abs_diff(*at) < 60 && *n >= MOST_A_MINUTE)
    }

    /// It's all here: this is the next one, and it counts for its address.
    pub fn whole(&mut self, it: &mut Item, now: u64) {
        self.last += 1;
        it.nth = self.last;
        self.left.entry(it.ip).or_insert((now, 0)).1 += 1;
    }

    pub fn add(&mut self, it: Item) {
        self.last = self.last.max(it.nth);
        if it.nr.is_some() {
            self.retain(|old| !it.replaces(old));
        }
        self.boxes.entry(it.to).or_default().push(it);
    }

    /// Why there's no room for this one.
    pub fn full(
        &self,
        it: &Item,
        cfg: &HubConfig,
        now: u64,
    ) -> Option<(&'static str, &'static str)> {
        let stays = |old: &&Item| old.expires > now && !it.replaces(old);
        // Nor may one address keep others from reaching someone.
        let known = !it.ip.is_unspecified();
        let max = cfg.limits.mailbox_max_items;
        let there = self.boxes.get(&it.to).into_iter().flatten().filter(stays);
        let its = there.clone().filter(|old| old.ip == it.ip).count();
        if there.count() >= max || (known && its >= max.div_ceil(2)) {
            return Some(("mailbox_full", "recipient mailbox item limit reached"));
        }
        let max = cfg.max_total_mailbox_bytes;
        let (mut all, mut its) = (it.size(), it.size());
        for old in self.boxes.values().flatten().filter(stays) {
            all += old.size();
            its += if old.ip == it.ip { old.size() } else { 0 };
        }
        if all > max || beyond_share(it.ip, its, max) {
            let why = "server mailbox storage limit reached";
            return Some(("mailbox_storage_full", why));
        }
        None
    }

    pub fn of(&self, peer: &PeerId, now: u64) -> impl Iterator<Item = &Item> {
        let all = self.boxes.get(peer).into_iter().flatten();
        all.filter(move |it| it.expires > now)
    }

    /// Who one is from, and `most` of it from there on.
    pub fn get(
        &self,
        peer: &PeerId,
        mid: &str,
        (from, most): (usize, usize),
        now: u64,
    ) -> Option<(PeerId, Blob)> {
        let it = self.of(peer, now).find(|it| it.mid == mid)?;
        let blob = match &it.blob {
            Some(blob) => Blob::Here(blob.iter().skip(from).take(most).copied().collect()),
            None => Blob::At(self.at(mid)?, from, most),
        };
        Some((it.from, blob))
    }

    /// Whether it was there.
    pub fn delete(&mut self, peer: &PeerId, mid: &str) -> bool {
        self.retain(|it| it.to != *peer || it.mid != mid)
    }

    pub fn purge(&mut self, now: u64) {
        self.left.retain(|_, (at, _)| now.abs_diff(*at) < 60);
        if self.opened.is_none_or(|at| at.elapsed() > SETTLED) {
            self.retain(|it| it.expires > now);
        }
    }

    /// Whether any went.
    fn retain(&mut self, keep: impl Fn(&Item) -> bool) -> bool {
        let mut gone = Vec::new();
        self.boxes.retain(|_, items| {
            gone.extend(items.extract_if(.., |it| !keep(it)).map(|it| it.mid));
            !items.is_empty()
        });
        let files = gone.iter().filter_map(|mid| self.at(mid));
        let files: Vec<_> = files.collect();
        self.gone.extend(files);
        !gone.is_empty()
    }

    /// Files to be deleted while nobody waits for it.
    pub fn gone(&mut self) -> Vec<PathBuf> {
        std::mem::take(&mut self.gone)
    }

    #[cfg(test)]
    pub fn all(&self) -> impl Iterator<Item = &Item> {
        self.boxes.values().flatten()
    }

    #[cfg(test)]
    pub fn to_delete(&self) -> &[PathBuf] {
        &self.gone
    }
}

/// An item's file, what's said about it there, and where its content begins.
fn open_item(at: &Path) -> io::Result<(File, Item, u64)> {
    let mut start = Vec::new();
    let mut file = File::open(at)?;
    let len = file.metadata()?.len();
    file.by_ref().take(256).read_to_end(&mut start)?;
    let (it, rest) = postcard::take_from_bytes::<Item>(&start).map_err(io::Error::other)?;
    let begins = (start.len() - rest.len()) as u64;
    if len != begins + it.len as u64 {
        let why = "it isn't whole";
        return Err(io::Error::new(io::ErrorKind::InvalidData, why));
    }
    Ok((file, it, begins))
}

/// All but what's in it: that's read when someone wants it.
fn read_item(at: &Path) -> io::Result<Item> {
    let bad = |why: &str| io::Error::new(io::ErrorKind::InvalidData, why);
    let (_, mut it, _) = open_item(at)?;
    let name = at.file_name().and_then(|n| n.to_str()).unwrap_or_default();
    if name.len() != 32 || !name.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad("not a name of ours"));
    }
    it.mid = name.into();
    Ok(it)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A clock that's wrong when the server starts costs nobody their mail, and
    /// what's counted for an item is at least what it takes up.
    #[test]
    fn what_was_here_before() {
        let dir = tempfile::tempdir().unwrap();
        let who = PeerId([1; 32]);
        for _ in 0..20 {
            let ip = [127, 0, 0, 1].into();
            let mut it = Item::new((who, who), None, ip, 1, 1000).unwrap();
            assert_eq!(it.more(vec![1]), Some(true));
            Mail::write(dir.path(), &mut it).unwrap();
        }
        let mut mail = Mail::open(Some(dir.path().into()));
        mail.purge(1_000_000);
        assert_eq!(
            (mail.of(&who, 1_000_000).count(), mail.gone().len()),
            (0, 0)
        );
        assert_eq!(mail.of(&who, 999).count(), 20);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let files = std::fs::read_dir(dir.path()).unwrap();
            let takes = files.map(|f| f.unwrap().metadata().unwrap().blocks() as usize * 512);
            assert!(takes.sum::<usize>() <= mail.all().map(Item::size).sum());
        }
        mail.opened = None;
        mail.purge(1000);
        assert_eq!((mail.all().count(), mail.gone().len()), (0, 20));
    }
}
