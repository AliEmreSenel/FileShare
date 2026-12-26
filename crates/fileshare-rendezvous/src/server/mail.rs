//! What waits on a server for devices that aren't there. Whoever leaves
//! something is told that it's kept, and then forgets about it: so it's on the
//! disk before that, and still there after a restart.

use super::{beyond_share, hex_lower, HubConfig};
use fileshare_core::{store::write_atomic, PeerId};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    io,
    net::IpAddr,
    path::{Path, PathBuf},
};

/// What an item takes up besides what's in it.
pub const ITEM_BYTES: usize = 512;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Item {
    /// The later one of two has the higher one.
    pub nth: u64,
    pub to: PeerId,
    pub from: PeerId,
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
    pub fn new(
        nth: u64,
        to: PeerId,
        from: PeerId,
        ip: IpAddr,
        blob: Vec<u8>,
        expires: u64,
    ) -> Option<Self> {
        let mut mid = [0u8; 16];
        getrandom::fill(&mut mid).ok()?;
        Some(Self {
            nth,
            to,
            from,
            ip,
            expires,
            len: blob.len(),
            mid: hex_lower(&mid),
            blob: Some(blob),
        })
    }

    fn size(&self) -> usize {
        self.len + ITEM_BYTES
    }
}

/// Where to read an item, without keeping others from theirs.
pub enum Blob {
    Here(Vec<u8>),
    At(PathBuf),
}

impl Blob {
    /// None if it was deleted since.
    pub fn read(self) -> Option<Vec<u8>> {
        let at = match self {
            Blob::Here(blob) => return Some(blob),
            Blob::At(at) => at,
        };
        let file = std::fs::read(at).ok()?;
        let (it, blob) = postcard::take_from_bytes::<Item>(&file).ok()?;
        (it.len == blob.len()).then(|| blob.to_vec())
    }
}

#[derive(Default)]
pub struct Mail {
    dir: Option<PathBuf>,
    boxes: HashMap<PeerId, Vec<Item>>,
    /// All of them together.
    bytes: usize,
    last: u64,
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

    /// The number of the next one.
    pub fn next(&mut self) -> u64 {
        self.last += 1;
        self.last
    }

    pub fn add(&mut self, it: Item) {
        self.last = self.last.max(it.nth);
        self.bytes += it.size();
        self.boxes.entry(it.to).or_default().push(it);
    }

    /// Why there's no room for this one.
    pub fn full(&self, it: &Item, cfg: &HubConfig) -> Option<(&'static str, &'static str)> {
        let max = cfg.limits.mailbox_max_items;
        let there = self.of(&it.to);
        let its = there.iter().filter(|other| other.ip == it.ip).count();
        // Nor may one address keep others from reaching someone.
        let known = !it.ip.is_unspecified();
        if there.len() >= max || (known && its >= max.div_ceil(2)) {
            return Some(("mailbox_full", "recipient mailbox item limit reached"));
        }
        let max = cfg.max_total_mailbox_bytes;
        let its = self.boxes.values().flatten().filter(|o| o.ip == it.ip);
        let its: usize = its.map(Item::size).sum();
        if self.bytes + it.size() > max || beyond_share(it.ip, its + it.size(), max) {
            let why = "server mailbox storage limit reached";
            return Some(("mailbox_storage_full", why));
        }
        None
    }

    pub fn of(&self, peer: &PeerId) -> &[Item] {
        self.boxes.get(peer).map_or(&[], Vec::as_slice)
    }

    pub fn get(&self, peer: &PeerId, mid: &str) -> Option<(PeerId, Blob)> {
        let it = self.of(peer).iter().find(|it| it.mid == mid)?;
        let blob = match &it.blob {
            Some(blob) => Blob::Here(blob.clone()),
            None => Blob::At(self.at(mid)?),
        };
        Some((it.from, blob))
    }

    /// Whether it was there.
    pub fn delete(&mut self, peer: &PeerId, mid: &str) -> bool {
        self.retain(|it| it.to != *peer || it.mid != mid) > 0
    }

    pub fn purge(&mut self, now: u64) {
        self.retain(|it| it.expires > now);
    }

    fn retain(&mut self, keep: impl Fn(&Item) -> bool) -> usize {
        let (mut gone, mut bytes) = (Vec::new(), 0);
        self.boxes.retain(|_, items| {
            items.retain(|it| {
                let keeps = keep(it);
                if !keeps {
                    gone.push(it.mid.clone());
                    bytes += it.size();
                }
                keeps
            });
            !items.is_empty()
        });
        self.bytes -= bytes;
        for at in gone.iter().filter_map(|mid| self.at(mid)) {
            if let Err(e) = std::fs::remove_file(&at) {
                tracing::warn!("can't delete mail {}: {e}", at.display());
            }
        }
        gone.len()
    }

    #[cfg(test)]
    pub fn all(&self) -> impl Iterator<Item = &Item> {
        self.boxes.values().flatten()
    }

    #[cfg(test)]
    pub fn counted(&self) -> bool {
        self.bytes == self.all().map(Item::size).sum::<usize>()
    }
}

/// All but what's in it: that's read when someone wants it.
fn read_item(at: &Path) -> io::Result<Item> {
    use std::io::Read;
    let bad = |why: &str| io::Error::new(io::ErrorKind::InvalidData, why);
    let mut start = Vec::new();
    let file = std::fs::File::open(at)?;
    let len = file.metadata()?.len();
    file.take(256).read_to_end(&mut start)?;
    let (mut it, rest) = postcard::take_from_bytes::<Item>(&start).map_err(io::Error::other)?;
    if len != (start.len() - rest.len() + it.len) as u64 {
        return Err(bad("it isn't whole"));
    }
    let name = at.file_name().and_then(|n| n.to_str()).unwrap_or_default();
    if name.len() != 32 || !name.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad("not a name of ours"));
    }
    it.mid = name.into();
    Ok(it)
}
