//! Where the pieces are of files that came earlier, so that they don't have to be sent again: in
//! this transfer, or in another one from the same device. From others it isn't used, or they could
//! find out what's here by offering it.
//!
//! It's only a hint. A file may be gone or something else by now, so what's read is only taken if
//! it has the right hash, and the piece is asked for as any other if not.

use super::{
    fsio::{read_at, write_at},
    get::{Piece, Where},
    list::List,
    staged::part_name,
    *,
};
use std::sync::atomic::AtomicUsize;

/// Smaller ones are sent sooner than looked for.
pub(super) const LEAST: u32 = 4096;

/// One of them: some of its hash, the transfer, and where it is on its tape.
const ENTRY: usize = 32;
/// So many that could be in the same place are kept, the newest first.
const TOGETHER: usize = 4;
const PLACES: u64 = if cfg!(any(target_os = "ios", target_os = "android")) {
    1 << 17
} else if cfg!(test) {
    8
} else {
    1 << 19
};

/// A disk that takes longer is left alone, and for how long.
const WITHIN: Duration = Duration::from_secs(10);
const RESTS: Duration = Duration::from_secs(300);
/// So many read at once.
const READERS: usize = 4;

pub(super) struct Earlier {
    table: Option<File>,
    rests: Mutex<Option<Instant>>,
    readers: AtomicUsize,
}

type Place = [u8; ENTRY * TOGETHER];

impl Earlier {
    /// Browsers keep what comes only until it's saved.
    pub fn open(state: &Path, on: bool) -> Self {
        let at = state.join("pieces");
        let on = on && !cfg!(target_family = "wasm");
        let table = if on {
            let all = File::options()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&at);
            let whole = PLACES * size_of::<Place>() as u64;
            let sized = all.and_then(|f| f.set_len(whole).map(|()| f));
            sized
                .inspect_err(|e| tracing::warn!("{}: {e}", at.display()))
                .ok()
        } else {
            _ = std::fs::remove_file(&at);
            None
        };
        Self {
            table,
            rests: Mutex::default(),
            readers: AtomicUsize::new(0),
        }
    }

    pub fn is_on(&self) -> bool {
        let rests = *self.rests.lock().unwrap();
        self.table.is_some() && rests.is_none_or(|until| until < Instant::now())
    }

    /// Where it is in the table, and what it's called there: another one for each device.
    fn key(from: &PeerId, hash: &Hash) -> (u64, [u8; 8]) {
        let mut both = blake3::Hasher::new();
        both.update(from.as_bytes()).update(hash);
        let all: [u8; 32] = both.finalize().into();
        let (at, rest) = all.split_first_chunk().unwrap();
        let place = u64::from_le_bytes(*at) % PLACES * size_of::<Place>() as u64;
        (place, *rest.first_chunk().unwrap())
    }

    pub fn note(&self, from: &PeerId, piece: &Piece, of: TransferId) {
        let Some(table) = self.table.as_ref().filter(|_| piece.len >= LEAST) else {
            return;
        };
        let (at, name) = Self::key(from, &piece.hash);
        let mut place: Place = [0; _];
        if read_at(table, &mut place, at).is_err() {
            return;
        }
        let (all, _) = place.as_chunks::<ENTRY>();
        let same = all.iter().position(|e| e.starts_with(&name));
        let last = same.unwrap_or(TOGETHER - 1);
        place.copy_within(..last * ENTRY, ENTRY);
        place[..8].copy_from_slice(&name);
        place[8..24].copy_from_slice(&of.0);
        place[24..ENTRY].copy_from_slice(&piece.at.to_le_bytes());
        _ = write_at(table, &place, at);
    }

    /// The transfer that it came in, and where it was on its tape.
    fn find(&self, from: &PeerId, hash: &Hash) -> Option<(TransferId, u64)> {
        let (at, name) = Self::key(from, hash);
        let mut place: Place = [0; _];
        read_at(self.table.as_ref()?, &mut place, at).ok()?;
        let (all, _) = place.as_chunks::<ENTRY>();
        let entry = all.iter().find(|e| e.starts_with(&name))?;
        let (id, at) = (entry[8..24].try_into(), entry[24..].try_into());
        Some((TransferId(id.ok()?), u64::from_le_bytes(at.ok()?)))
    }
}

impl Transfer {
    /// The file that these bytes are in now, and where in it. Its list is only in memory until it's
    /// over.
    fn is_in(&self, at: u64, len: u32, read: Option<&List>) -> Option<(PathBuf, u64)> {
        let list = self.list.as_ref().or(read).filter(|_| !self.sends())?;
        let of = list.at(at).ok()?;
        let path = if self.get.got.placed.has(of.index) {
            self.place_of(&of)?
        } else if self.get.here.has_all(at..at.checked_add(len.into())?) {
            self.staging_dir()?.join(part_name(of.index))
        } else {
            return None;
        };
        Some((path, at - of.start))
    }
}

impl Node {
    /// Take those of these that came earlier. The others are for `rest`.
    pub(super) fn look_earlier(
        &self,
        id: TransferId,
        from: PeerId,
        pieces: Vec<Piece>,
        rest: impl FnOnce(&Node, Vec<Piece>) + Send + 'static,
    ) {
        self.apart(("earlier", id, pieces), move |node, (_, id, pieces)| {
            let earlier = &node.inner.earlier;
            let (mut found, mut not) = (Vec::new(), Vec::new());
            for piece in pieces {
                let was = earlier.find(&from, &piece.hash);
                match was.filter(|_| piece.len >= LEAST) {
                    Some(was) => found.push((piece, was)),
                    None => not.push(piece),
                }
            }
            rest(node, not);
            if found.is_empty() {
                return;
            }
            let all: Vec<_> = found.iter().map(|(piece, _)| *piece).collect();
            // Others are at it, and there's something to do for the network too.
            let busy = earlier.readers.fetch_add(1, Ordering::SeqCst) >= READERS;
            if !busy {
                let (waits, all) = (node.clone(), all.clone());
                let waits = tokio::spawn(async move {
                    tokio::time::sleep(WITHIN).await;
                    let rests = Some(Instant::now() + RESTS);
                    *waits.inner.earlier.rests.lock().unwrap() = rests;
                    waits.not_here(&id, &all);
                });
                node.copy(&id, &from, found);
                waits.abort();
            }
            earlier.readers.fetch_sub(1, Ordering::SeqCst);
            node.not_here(&id, &all);
        });
    }

    fn copy(&self, id: &TransferId, from: &PeerId, found: Vec<(Piece, (TransferId, u64))>) {
        let mut open: Option<(PathBuf, File)> = None;
        let mut list: Option<(TransferId, List)> = None;
        for (piece, (of, at)) in found {
            if list.as_ref().is_none_or(|(id, _)| *id != of) {
                let over =
                    |t: &mut Transfer| (t.list.is_none() && t.rec.listed).then_some(t.rec.files);
                let files = self.with(&of, over).flatten();
                let read = files.map(|n| List::open(self.inner.store.list(&of), Some(n)).ok());
                list = read.flatten().map(|list| (of, list));
            }
            let place = {
                let st = self.inner.st.lock().unwrap();
                let get = |id| st.transfers.get(id);
                // It may have been given up, or have come with another one.
                let to = get(id).and_then(|t| t.get.pieces.place(piece.at));
                let of = get(&of).filter(|t| t.rec.peer == *from);
                of.filter(|_| to == Some(Where::Seeking))
                    .and_then(|t| t.is_in(at, piece.len, list.as_ref().map(|(_, l)| l)))
            };
            let Some((path, at)) = place else { continue };
            if open.as_ref().is_none_or(|(was, _)| *was != path) {
                open = File::open(&path).ok().map(|file| (path, file));
            }
            let Some((_, file)) = &open else { continue };
            let mut data = vec![0; piece.len as usize];
            if read_at(file, &mut data, at).is_ok() {
                activity::meter().add(activity::Io::DiskRead, data.len());
                self.found(id, piece.at, &data);
            }
        }
    }
}
