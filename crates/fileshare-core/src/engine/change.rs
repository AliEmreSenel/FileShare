//! What modules do to files that go from one FileShare device to another
//! (`docs/MODULES.md`): to whole files before they're sent, to each chunk on
//! its way, and to what needn't be sent, as it's there already. FileShare's
//! own compression, [`Zstd`], is one of them.
//!
//! None of this can damage a file: what arrives is checked against the signed
//! manifest after everything was undone.

use super::{fsio, meter, no_transfer, place, stopped, Drives, Io, Node, SessCtx};
use crate::{
    id::PeerId,
    manifest::{
        chunk_hash, validate_rel_path, Hash, HashProgress, Manifest, SourceFile, TransferId,
        MAX_CHUNK_SIZE,
    },
    store::Status,
    wire::{Msg, OneOf, Role},
    Error, Result, FEATURE_0_3, FEATURE_CDC, PROTOCOL_VERSION,
};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    path::{Path, PathBuf},
    sync::{atomic::Ordering, Arc, RwLock},
    time::Duration,
};
use tokio::{sync::watch, time::timeout};

/// What a changed chunk may take up: some changes add a little.
pub const MAX_PACKED: usize = MAX_CHUNK_SIZE as usize + 64 * 1024;
/// How many a device tells others of, and how much of what each says.
const MAX_CHANGERS: usize = 32;
const MAX_SAYS: usize = 200;
/// How many chunks a module is asked or told about in one call.
const AT_ONCE: usize = 1 << 14;
/// After this, chunks someone may have here come from the sender after all.
const FOUND_WITHIN: Duration = Duration::from_secs(10);

/// A transfer, as a [`Changer`] hears of it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct About {
    pub id: TransferId,
    pub role: Role,
    /// The other device; none if it's something else, that a module sends to.
    pub peer: Option<PeerId>,
    pub files: Vec<Named>,
    /// What this changer [`says`](Changer::says) over there; `None` if that
    /// device doesn't have it.
    pub theirs: Option<String>,
}

impl About {
    pub(super) fn of(m: &Manifest, role: Role, peer: PeerId) -> Self {
        let named = |f: &crate::manifest::FileEntry| Named {
            name: f.path.clone(),
            size: f.size,
        };
        Self {
            id: m.transfer_id,
            role,
            peer: Some(peer),
            files: m.files.iter().map(named).collect(),
            theirs: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Named {
    /// With its folders, and `/` between them.
    pub name: String,
    pub size: u64,
}

/// A chunk of a file that's being sent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Piece {
    pub id: TransferId,
    pub file: u32,
    pub index: u64,
    pub name: String,
}

/// A chunk as it came, and by what it was changed.
pub(super) struct Packed {
    pub file: u32,
    pub index: u64,
    pub by: Vec<String>,
    pub data: Vec<u8>,
}

impl Packed {
    pub fn at(&self) -> (u32, u64) {
        (self.file, self.index)
    }
}

/// Which parts of [`Changer`] one has.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Does {
    pub before: bool,
    pub after: bool,
    pub pack: bool,
    pub keep: bool,
}

fn not_mine<T>() -> Result<T> {
    Err(Error::Unsupported("this module doesn't do that".into()))
}

#[async_trait]
pub trait Changer: Send + Sync {
    /// The same on both devices.
    fn name(&self) -> &str;
    fn does(&self) -> Does;
    /// Whether it's used for what's sent without choosing.
    fn always(&self) -> bool {
        true
    }
    /// Leaving it out is fine wherever it isn't there or doesn't help. Of
    /// others, a transfer uses those it was sent with or fails.
    fn optional(&self) -> bool {
        false
    }
    /// Lower ones change a chunk first. FileShare's compression is 0: what
    /// encrypts comes after it.
    fn order(&self) -> i32 {
        0
    }
    /// What other devices with this changer are told, 200 bytes at most.
    fn says(&self) -> String {
        String::new()
    }

    /// Before anything is sent: the files to send instead of `files`. New
    /// ones are written into the folder `out`.
    async fn before(
        &self,
        _about: &About,
        _files: Vec<SourceFile>,
        _out: &Path,
    ) -> Result<Vec<SourceFile>> {
        not_mine()
    }

    /// Files arrived, and are the module's to change. For each, the one there
    /// should be now: the same, or one (or a folder) in the folder `out` that
    /// takes its place. What else is in `out` is put next to them.
    async fn after(
        &self,
        _about: &About,
        _files: Vec<PathBuf>,
        _out: &Path,
    ) -> Result<Vec<PathBuf>> {
        not_mine()
    }

    /// Whether to change the chunks of this transfer: asked of the sender
    /// before the first, and told to the receiver. An error ends it, and says
    /// why: when the other device lacks what can't be done without, say.
    async fn begin(&self, _about: &About) -> Result<bool> {
        not_mine()
    }
    /// `None` leaves the chunk as it is.
    async fn pack(&self, _piece: &Piece, _data: &[u8]) -> Result<Option<Vec<u8>>> {
        not_mine()
    }
    async fn unpack(&self, _piece: &Piece, _data: &[u8]) -> Result<Vec<u8>> {
        not_mine()
    }

    /// Which of these chunks it has.
    async fn find(&self, _chunks: &[Hash]) -> Result<Vec<bool>> {
        not_mine()
    }
    async fn read(&self, _chunk: &Hash) -> Result<Option<Vec<u8>>> {
        not_mine()
    }
    /// A file arrived, and these chunks are in it: where each begins, how long
    /// it is, and its hash. Of a large file they come in several calls. It may
    /// be moved or changed after the last of them returns.
    async fn stored(&self, _file: &Path, _chunks: &[(u64, u32, Hash)]) -> Result<()> {
        not_mine()
    }
}

/// Those there are now. Shared by all of a device's identities.
pub struct Changers {
    all: RwLock<Vec<Arc<dyn Changer>>>,
    /// Whether those get what's received that may not be there right now.
    expected: RwLock<BTreeMap<String, bool>>,
    /// Counts what came and went.
    changed: watch::Sender<u64>,
}

impl Default for Changers {
    fn default() -> Self {
        Self {
            all: RwLock::default(),
            expected: RwLock::default(),
            changed: watch::channel(0).0,
        }
    }
}

impl Changers {
    /// Instead of one with the same name.
    pub fn add(&self, changer: Arc<dyn Changer>) {
        let mut all = self.all.write().unwrap();
        all.retain(|c| c.name() != changer.name());
        all.push(changer);
        all.sort_by(|a, b| (a.order(), a.name()).cmp(&(b.order(), b.name())));
        drop(all);
        self.changed.send_modify(|n| *n += 1);
    }

    pub fn remove(&self, name: &str) {
        self.all.write().unwrap().retain(|c| c.name() != name);
        self.changed.send_modify(|n| *n += 1);
    }

    /// This one gets what's received from now on, or no longer: also what comes
    /// while it isn't there.
    pub fn expect(&self, name: &str, gets: bool) {
        let before = self.expected.write().unwrap().insert(name.into(), gets);
        if before == Some(true) && !gets {
            self.changed.send_modify(|n| *n += 1);
        }
    }

    /// It isn't to get anything any more.
    fn refuses(&self, name: &str) -> bool {
        self.expected.read().unwrap().get(name) == Some(&false)
    }

    /// Who gets files that arrived.
    pub(super) fn getters(&self) -> Vec<String> {
        let there = self.all();
        let gets = |c: &&Arc<dyn Changer>| c.does().keep || c.does().after && c.always();
        let there = there.iter().filter(gets).map(|c| c.name().to_string());
        let expected = self.expected.read().unwrap();
        let expected = expected.iter().filter(|(_, gets)| **gets);
        let all = expected.map(|(name, _)| name.clone()).chain(there);
        BTreeSet::from_iter(all).into_iter().collect()
    }

    pub fn all(&self) -> Vec<Arc<dyn Changer>> {
        self.all.read().unwrap().clone()
    }

    pub fn get(&self, name: &str) -> Option<Arc<dyn Changer>> {
        let all = self.all.read().unwrap();
        all.iter().find(|c| c.name() == name).cloned()
    }

    pub fn watch(&self) -> watch::Receiver<u64> {
        self.changed.subscribe()
    }

    /// Files arrived: have those that want to change them do so. Where each is
    /// now, and what went wrong; the files stay as they are then.
    pub async fn after(&self, about: &About, files: Vec<PathBuf>) -> (Vec<PathBuf>, Vec<String>) {
        after_all(&self.all(), about, files).await
    }

    /// The names of those that change what's sent without choosing.
    pub fn usual(&self) -> Vec<String> {
        let all = self.all();
        let usual = all.iter().filter(|c| c.always() && !c.optional());
        usual.map(|c| c.name().to_string()).collect()
    }

    /// How other devices are told of them, in the Hello.
    pub(super) fn features(&self) -> Vec<String> {
        let all = self.all();
        let there = all.iter().filter(|c| c.does().pack).take(MAX_CHANGERS);
        there
            .map(|c| match c.name() {
                ZSTD => ZSTD.to_string(),
                name => {
                    let says: String = c.says().chars().take(MAX_SAYS).collect();
                    format!("{PACK}{name}={says}")
                }
            })
            .collect()
    }
}

/// In a Hello, before the name of a changer and `=` with what it says. The
/// one that was there first is just [`ZSTD`].
const PACK: &str = "pack:";

/// The changer in a peer's feature, and what it says.
pub(super) fn feature(f: &str) -> Option<(String, String)> {
    if f == ZSTD {
        return Some((ZSTD.into(), String::new()));
    }
    let (name, says) = f.strip_prefix(PACK)?.split_once('=')?;
    Some((name.into(), says.into()))
}

pub const ZSTD: &str = "zstd";

/// Compresses chunks that get smaller by it. Has a wire message of its own
/// (`ChunkZ`), which older versions know too.
pub struct Zstd;

impl Zstd {
    pub fn unpack_now(data: &[u8]) -> Result<Vec<u8>> {
        // Bounded: a chunk never decompresses past the largest chunk size.
        Ok(zstd::bulk::decompress(data, MAX_CHUNK_SIZE as usize)?)
    }
}

#[async_trait]
impl Changer for Zstd {
    fn name(&self) -> &str {
        ZSTD
    }
    fn does(&self) -> Does {
        Does {
            pack: true,
            ..Does::default()
        }
    }
    fn optional(&self) -> bool {
        true
    }
    async fn begin(&self, about: &About) -> Result<bool> {
        Ok(about.theirs.is_some())
    }
    async fn pack(&self, piece: &Piece, data: &[u8]) -> Result<Option<Vec<u8>>> {
        match precompressed(&piece.name) {
            true => Ok(None),
            false => smaller(data),
        }
    }
    async fn unpack(&self, _: &Piece, data: &[u8]) -> Result<Vec<u8>> {
        Self::unpack_now(data)
    }
}

/// Only if that saves a meaningful amount.
pub(super) fn smaller(data: &[u8]) -> Result<Option<Vec<u8>>> {
    let z = zstd::bulk::compress(data, 3)?;
    Ok((z.len() + z.len() / 16 < data.len()).then_some(z))
}

/// Formats that are already compressed: not worth trying zstd on.
pub(super) fn precompressed(path: &str) -> bool {
    const EXT: &[&str] = &[
        "jpg", "jpeg", "png", "gif", "webp", "heic", "heif", "avif", "jxl", "mp4", "m4v", "mov",
        "mkv", "webm", "avi", "mp3", "m4a", "aac", "ogg", "oga", "opus", "flac", "zip", "gz",
        "tgz", "bz2", "xz", "txz", "zst", "7z", "rar", "jar", "apk", "aab", "ipa", "dmg", "br",
        "lz4", "lzma", "docx", "xlsx", "pptx", "odt", "ods", "odp", "epub", "woff", "woff2", "pkg",
        "deb", "rpm", "cab", "msi",
    ];
    path.rsplit_once('.')
        .is_some_and(|(_, e)| EXT.iter().any(|x| e.eq_ignore_ascii_case(x)))
}

/// What went wrong in a changer, with its name.
fn of(c: &dyn Changer) -> impl Fn(Error) -> Error + '_ {
    |e| Error::Other(format!("{}: {e}", c.name()))
}

impl Node {
    pub fn changers(&self) -> &Arc<Changers> {
        &self.inner.changers
    }

    pub(super) fn hello(&self) -> Msg {
        // The first of them only for FileShare 0.2, which asks for them.
        let ours = [
            "resume",
            "pause",
            "pause-why",
            "pause-failed",
            "file-failed",
            "profile",
            "have",
            FEATURE_CDC,
            FEATURE_0_3,
        ];
        let mut features = ours.map(String::from).to_vec();
        #[cfg(test)]
        if self.inner.cfg.agent == super::OLD {
            features.pop();
        }
        features.extend(self.inner.changers.features());
        Msg::Hello {
            version: PROTOCOL_VERSION,
            agent: self.inner.cfg.agent.clone(),
            features,
        }
    }

    /// Tell the others when changers come and go.
    pub(super) fn watch_changers(&self) {
        let (node, mut changed) = (self.clone(), self.inner.changers.watch());
        self.hand_over_owed();
        let mut shutdown = self.inner.shutdown.subscribe();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown.wait_for(|s| *s) => return,
                    c = changed.changed() => if c.is_err() { return },
                }
                let peers: Vec<PeerId> = {
                    let mut st = node.inner.st.lock().unwrap();
                    st.transfers.going_mut().for_each(|t| t.begun.clear());
                    for s in st.sessions.values().flatten() {
                        s.ctl.send(node.hello());
                    }
                    st.sessions.keys().copied().collect()
                };
                peers.into_iter().for_each(|p| node.agree_anew(p));
                node.hand_over_owed();
            }
        });
    }

    /// One of the changers, once it's there: modules start with FileShare, and
    /// again after a crash.
    async fn changer(&self, name: &str) -> Result<Arc<dyn Changer>> {
        let mut changed = self.inner.changers.watch();
        let there = async {
            loop {
                if let Some(c) = self.inner.changers.get(name) {
                    return c;
                }
                if changed.changed().await.is_err() {
                    std::future::pending::<()>().await;
                }
            }
        };
        let missing = |_| Error::Other(format!("the module {name:?} isn't running here"));
        timeout(self.inner.cfg.request_timeout, there)
            .await
            .map_err(missing)
    }

    /// The changers `peer` has, and what they say.
    fn theirs(&self, peer: &PeerId) -> HashMap<String, String> {
        let st = self.inner.st.lock().unwrap();
        let known = st.sessions(peer).iter().rev();
        known.fold(HashMap::new(), |mut all, s| {
            all.extend(s.feats.changers.lock().unwrap().clone());
            all
        })
    }

    /// Which of the changers `names` change the chunks of a transfer to a
    /// device that's connected, in order.
    pub(super) async fn agree(
        &self,
        mut about: About,
        names: &[String],
    ) -> Result<Vec<Arc<dyn Changer>>> {
        let theirs = about.peer.map(|p| self.theirs(&p)).unwrap_or_default();
        let mut all = self.inner.changers.all();
        all.retain(|c| c.optional() && c.does().pack);
        for name in names {
            all.push(self.changer(name).await?);
        }
        all.sort_by(|a, b| (a.order(), a.name()).cmp(&(b.order(), b.name())));
        let mut chain = Vec::new();
        for c in all {
            about.theirs = theirs.get(c.name()).cloned();
            if c.begin(&about).await.map_err(of(&*c))? {
                if about.theirs.is_none() {
                    let why = "the other device doesn't have this module".into();
                    return Err(of(&*c)(Error::Unsupported(why)));
                }
                chain.push(c);
            }
        }
        Ok(chain)
    }

    /// What changes the chunks of a transfer from here.
    pub(super) async fn chain(&self, id: &TransferId) -> Result<Vec<Arc<dyn Changer>>> {
        let changed = self.inner.changers.watch();
        let (about, names, anew) = {
            let st = self.inner.st.lock().unwrap();
            let gone = || Error::NotFound(format!("transfer {id}"));
            let t = st.transfers.get(id).ok_or_else(gone)?;
            if let Some(chain) = &t.chain {
                return Ok(chain.clone());
            }
            let about = About::of(&t.manifest, Role::Sender, t.rec.peer);
            (about, t.rec.modules.clone(), t.anew)
        };
        let chain = self.agree(about, &names).await?;
        if let Some(t) = self.inner.st.lock().unwrap().transfers.get_mut(id) {
            // Unless it's out of date again.
            let same = t.anew == anew && matches!(changed.has_changed(), Ok(false));
            t.chain = same.then(|| chain.clone());
        }
        Ok(chain)
    }

    /// What either side can do is different now, or just became known.
    pub(super) fn agree_anew(&self, peer: PeerId) {
        let mut st = self.inner.st.lock().unwrap();
        let there = st.knows(&peer);
        let ours = |t: &&mut super::Transfer| {
            t.rec.peer == peer && t.rec.role == Role::Sender && !t.rec.status.is_terminal()
        };
        for t in st.transfers.going_mut().filter(ours) {
            t.chain = None;
            t.anew += 1;
            if there {
                self.agree_now(t);
            }
        }
    }

    /// Fail before it's accepted there, or as soon as possible, if the other
    /// device lacks what it takes. Asked once at a time: that one can change its
    /// mind as it likes.
    pub(super) fn agree_now(&self, t: &mut super::Transfer) {
        if t.rec.modules.is_empty() || std::mem::replace(&mut t.agreeing, true) {
            return;
        }
        let (node, id) = (self.clone(), t.rec.id);
        tokio::spawn(async move {
            loop {
                let anew = node.with(&id, |t| t.anew);
                let agreed = node.chain(&id).await;
                let again = node.with(&id, |t| {
                    t.agreeing = Some(t.anew) != anew;
                    t.agreeing
                });
                if again == Some(true) {
                    continue;
                }
                if let Err(e) = agreed {
                    node.fail(&id, e.to_string());
                }
                return;
            }
        });
    }

    /// A chunk that changers have to undo. They may take their time.
    pub(super) fn on_packed(&self, ctx: &SessCtx, id: TransferId, packed: Packed) {
        let at = packed.at();
        let mut st = self.inner.st.lock().unwrap();
        st.arrived(ctx, &id, [at].into_iter(), packed.data.len() as u64);
        let all = st.full();
        let Some(t) = st.transfers.get_mut(&id) else {
            return;
        };
        let wanted = t.rec.peer == ctx.peer && t.misses(at.0, at.1);
        let Some((_, len, _)) = t.chunk(at.0 as usize, at.1).filter(|_| wanted) else {
            return;
        };
        // It takes up as much as it is now, or will be.
        let size = u64::from(len).max(packed.data.len() as u64);
        let asked = t.inflight.get(&at).map_or(0, |of| of.len);
        let stays = all.takes(t.load(), asked, size);
        t.inflight.remove(&at);
        t.stalls = false;
        if t.comes(&at) || !stays {
            return;
        }
        if let Some(goes) = t.line.unpack(packed, size) {
            drop(st);
            let (node, ctx) = (self.clone(), ctx.clone());
            tokio::spawn(async move { node.unpack_all(&ctx, id, goes).await });
        }
    }

    /// Have what waits for that changed back, until nobody waits for it.
    async fn unpack_all(&self, ctx: &SessCtx, id: TransferId, goes: watch::Receiver<()>) {
        let next = || self.with(&id, |t| t.line.next_packed(&goes)).flatten();
        while let Some(packed) = next() {
            let ((file, index), wire) = (packed.at(), packed.data.len());
            let mut over = goes.clone();
            let undone = tokio::select! {
                undone = self.unpack(ctx, id, packed) => undone,
                _ = over.changed() => return,
            };
            match undone {
                Ok(data) => {
                    let len = data.len() as u32;
                    let one = vec![OneOf { file, index, len }];
                    self.on_chunks(ctx, id, one, data, wire, Some(&goes));
                }
                Err(e) => {
                    let waits = self.with(&id, |t| t.line.is_unpacked(&(file, index), &goes));
                    if waits == Some(true) {
                        self.fail(&id, e.to_string());
                    }
                }
            }
        }
    }

    async fn unpack(&self, ctx: &SessCtx, id: TransferId, packed: Packed) -> Result<Vec<u8>> {
        let Packed {
            file,
            index,
            by,
            mut data,
        } = packed;
        let of_it = |t: &mut super::Transfer| {
            let name = t.manifest.files.get(file as usize)?.path.clone();
            Some((name, t.begins.clone()))
        };
        let (name, begins) = self.with(&id, of_it).flatten().ok_or_else(no_transfer)?;
        let piece = Piece {
            id,
            file,
            index,
            name,
        };
        for name in by.iter().rev() {
            let c = match name.as_str() {
                ZSTD => Arc::new(Zstd),
                name => self.changer(name).await?,
            };
            // Told only once of all the files, before the first chunk.
            let begun = || self.with(&id, |t| t.begun.contains(name)) == Some(true);
            if !begun() {
                let _one = begins.lock().await;
                let about = self.with(&id, |t| {
                    let new = !t.begun.contains(name);
                    new.then(|| About::of(&t.manifest, Role::Receiver, ctx.peer))
                });
                if let Some(mut about) = about.flatten() {
                    about.theirs = self.theirs(&ctx.peer).remove(name);
                    if !c.begin(&about).await.map_err(of(&*c))? {
                        let why = "it doesn't take part here".into();
                        return Err(of(&*c)(Error::Unsupported(why)));
                    }
                    self.with(&id, |t| t.begun.insert(name.clone()));
                }
            }
            data = c.unpack(&piece, &data).await.map_err(of(&*c))?;
            if data.len() > MAX_PACKED {
                return Err(of(&*c)(Error::malformed("the chunk grew too large")));
            }
        }
        Ok(data)
    }

    /// Where modules put the files they make for a transfer: next to where
    /// received files go, as they can be large.
    pub(super) fn made(&self, id: &TransferId) -> PathBuf {
        self.download_dir().join(format!(".fileshare-made-{id}"))
    }

    /// Have the chosen changers change the files of a send. The names of those
    /// that will change its chunks as well.
    pub(super) async fn change_first(
        &self,
        id: TransferId,
        progress: &Arc<HashProgress>,
    ) -> Result<Vec<String>> {
        let (pending, mut sources) = {
            let mut st = self.inner.st.lock().unwrap();
            let p = st.prep(&id, progress).ok_or_else(stopped)?;
            (p.pending.clone(), p.sources.clone())
        };
        let made = self.made(&id);
        {
            // What was made before may be on its way out.
            let _alone = self.inner.making.lock().unwrap();
            let _ = std::fs::remove_dir_all(&made);
        }
        let chosen = pending.modules;
        let mut packs = Vec::new();
        let mut changed = false;
        for name in chosen.unwrap_or_else(|| self.inner.changers.usual()) {
            let c = self.changer(&name).await?;
            if c.does().pack && !c.optional() {
                packs.push(name.clone());
            }
            if !c.does().before {
                continue;
            }
            let mut about = About {
                id,
                role: Role::Sender,
                peer: Some(pending.peer),
                files: Vec::new(),
                theirs: self.theirs(&pending.peer).remove(&name),
            };
            let cancelled = async {
                while !progress.cancel.load(Ordering::Relaxed) {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            };
            let given = sources.clone();
            let new = tokio::select! {
                new = before(&*c, &mut about, sources, &made) => new,
                // What it made went with that.
                () = cancelled => return Err(stopped()),
            };
            let new = match new {
                Ok(new) => new,
                Err(e) => {
                    let drives = self.inner.drives.only(&pending.drives);
                    return Err(self.if_unread(drives, given, e).await);
                }
            };
            changed = true;
            sources = new;
        }
        let _ = std::fs::remove_dir(&made);
        if let Some(p) = self.inner.st.lock().unwrap().prep(&id, progress) {
            if changed {
                let listed = |s: &SourceFile| {
                    let size = std::fs::metadata(&s.path).map_or(0, |m| m.len());
                    (s.rel.clone(), s.path.clone(), size)
                };
                p.files = sources.iter().map(listed).collect();
                p.sources = sources;
            }
        }
        if changed {
            self.emit_update(&id);
        }
        Ok(packs)
    }

    /// A module failed with `e`. If one of the files can't be read, that's why.
    async fn if_unread(&self, drives: Arc<Drives>, files: Vec<SourceFile>, e: Error) -> Error {
        let node = self.clone();
        let read = tokio::task::spawn_blocking(move || {
            let why = |s: SourceFile| super::reads(&s.path).err().map(|e| (s.path, e));
            let first = files.into_iter().find_map(why);
            first.map(|(path, e)| node.unreadable(&drives, path, e))
        });
        read.await.ok().flatten().unwrap_or(e)
    }

    /// Those that weren't there when files arrived, or weren't done with them
    /// before the end, may have them now.
    pub(super) fn hand_over_owed(&self) {
        let mut st = self.inner.st.lock().unwrap();
        let owed = st.transfers.going_mut().filter(|t| !t.rec.owed.is_empty());
        owed.for_each(|t| self.hand_over(t));
    }

    /// All files of a transfer arrived: those who are to get them may have them
    /// now. Part of the same step, as the next part may take its place right
    /// after.
    pub(super) fn hand_over(&self, t: &mut super::Transfer) {
        let over = t.rec.status.is_final() || t.rec.status == Status::PartDone;
        if t.handing || !over || t.rec.role != Role::Receiver {
            return;
        }
        let owed = t.rec.owed.len();
        t.rec.owed.retain(|n| !self.inner.changers.refuses(n));
        if t.rec.owed.len() < owed {
            t.touch(self.inner.store.as_ref());
        }
        let mut who = self.inner.changers.all();
        who.retain(|c| t.rec.owed.iter().any(|n| n == c.name()));
        if who.is_empty() {
            return;
        }
        t.handing = true;
        let store = self.inner.store.as_ref();
        let mut about = About::of(&t.manifest, Role::Receiver, t.rec.peer);
        let keepers: Vec<_> = who.iter().filter(|c| c.does().keep).cloned().collect();
        let keeps = !keepers.is_empty();
        let mut files = Vec::new();
        for i in 0..t.rec.finished.len() {
            let Some(at) = t.rec.finished[i].clone() else {
                continue;
            };
            let chunks = keeps.then(|| t.chunks(i as u32, store)).flatten();
            files.push((i, at, chunks.unwrap_or_default()));
        }
        let node = self.clone();
        let mut shutdown = self.inner.shutdown.subscribe();
        tokio::spawn(async move {
            // It may be a while since they came.
            let there = tokio::task::spawn_blocking(move || {
                files.retain(|(_, at, _)| at.exists());
                files
            });
            let Ok(there) = there.await else { return };
            about.files = there
                .iter()
                .map(|(i, ..)| about.files[*i].clone())
                .collect();
            let (mut at, mut files, mut chunks) = (Vec::new(), Vec::new(), Vec::new());
            for (i, path, of) in there {
                at.push(i);
                files.push(path);
                chunks.push(of);
            }
            let done = async {
                // As they were sent, before anything changes them.
                for (path, chunks) in files.iter().zip(&chunks) {
                    let chunks: Vec<_> = chunks.iter().collect();
                    for some in chunks.chunks(AT_ONCE) {
                        for k in &keepers {
                            if let Err(e) = k.stored(path, some).await {
                                tracing::warn!("{}: {e}", k.name());
                            }
                        }
                    }
                }
                after_all(&who, &about, files.clone()).await
            };
            let (now, problems) = tokio::select! {
                done = done => done,
                // They get them again after the next start.
                _ = shutdown.wait_for(|s| *s) => return,
            };
            for message in problems {
                node.emit(super::Event::Warning {
                    id: Some(about.id),
                    peer: about.peer,
                    message,
                });
            }
            // One that stopped meanwhile gets them again. But if that's what
            // makes it stop, not forever.
            let there = node.inner.changers.all();
            let stopped = |c: &Arc<dyn Changer>| !there.iter().any(|t| Arc::ptr_eq(t, c));
            node.with(&about.id, |t| {
                t.handing = false;
                t.handed += 1;
                let again = |c| t.handed < 3 && stopped(c);
                let done = |n: &str| who.iter().any(|c| c.name() == n && !again(c));
                t.rec.owed.retain(|n| !done(n));
                for (&i, path) in at.iter().zip(&now) {
                    t.rec.finished[i] = Some(path.clone());
                }
                t.touch(node.inner.store.as_ref());
            });
            if now != files {
                node.emit_update(&about.id);
            }
            // Of those that came meanwhile.
            node.hand_over_owed();
        });
    }

    /// Files whose chunks just became known: those someone here has needn't
    /// be sent.
    pub(super) fn seek(&self, id: &TransferId) {
        let mut keepers = self.inner.changers.all();
        keepers.retain(|c| c.does().keep);
        let (id, peer, missing) = {
            let mut st = self.inner.st.lock().unwrap();
            let Some(t) = st.transfers.get_mut(id) else {
                return;
            };
            let files = std::mem::take(&mut t.seek);
            if keepers.is_empty() || files.is_empty() {
                return;
            }
            let of = |f: u32| {
                let here = &t.files.get(f as usize)?.as_ref()?.bitmap;
                let all = (0..).zip(t.chunks.get(f as usize)?.as_ref()?.list());
                let missing = all.filter(|(i, _)| !here.get(*i));
                Some(missing.map(move |(i, (_, h))| ((f, i), *h)))
            };
            let missing: Vec<_> = files.into_iter().filter_map(of).flatten().collect();
            t.kept.extend(missing.iter().map(|(at, _)| *at));
            (*id, t.rec.peer, missing)
        };
        let node = self.clone();
        tokio::spawn(async move {
            // Of many small files as many at a time as of a large one.
            for some in missing.chunks(AT_ONCE) {
                let (mut missing, mut found) = (some.to_vec(), Vec::new());
                for k in &keepers {
                    let hashes: Vec<Hash> = missing.iter().map(|(_, h)| *h).collect();
                    let has = match timeout(FOUND_WITHIN, k.find(&hashes)).await {
                        Ok(Ok(has)) if has.len() == hashes.len() => has,
                        _ => continue,
                    };
                    let mut has = has.into_iter();
                    missing.retain(|c| {
                        let has = has.next() == Some(true);
                        if has {
                            found.push((k.clone(), *c));
                        }
                        !has
                    });
                }
                node.let_go(&id, missing.iter().map(|(at, _)| *at));
                node.pump_peer(&peer);
                for (k, ((f, i), h)) in found {
                    let data = timeout(FOUND_WITHIN, k.read(&h)).await;
                    let data = data.ok().and_then(Result::ok).flatten();
                    if let Some(data) = data.filter(|d| chunk_hash(d) == h) {
                        node.found(&id, f, i, &data);
                    }
                    node.let_go(&id, [(f, i)]);
                }
                node.pump_peer(&peer);
            }
        });
    }

    /// Have these chunks sent after all, unless they're here by now.
    fn let_go(&self, id: &TransferId, chunks: impl IntoIterator<Item = (u32, u64)>) {
        if let Some(t) = self.inner.st.lock().unwrap().transfers.get_mut(id) {
            for at in chunks {
                t.kept.remove(&at);
            }
        }
    }

    /// A chunk that didn't have to be sent.
    fn found(&self, id: &TransferId, file: u32, index: u64, data: &[u8]) {
        let expected = {
            let mut st = self.inner.st.lock().unwrap();
            let t = st.transfers.get_mut(id);
            t.map(|t| t.expects(file, index))
        };
        if let Some(Ok(Some(w))) = expected {
            meter().add(Io::DiskRead, data.len());
            self.fill(id, w, data);
        }
    }
}

/// The folder with what modules make of files, next to received ones. Nobody
/// needs it once FileShare ended.
pub const MADE: &str = ".fileshare-made-for-modules";

/// Have a changer change files that will be sent. What it makes goes into a
/// folder in `made`.
pub async fn before(
    c: &dyn Changer,
    about: &mut About,
    sources: Vec<SourceFile>,
    made: &Path,
) -> Result<Vec<SourceFile>> {
    let out = made.join(c.name());
    std::fs::create_dir_all(&out)?;
    let named = |s: &SourceFile| Named {
        name: s.rel.clone(),
        size: std::fs::metadata(&s.path).map_or(0, |m| m.len()),
    };
    about.files = sources.iter().map(named).collect();
    let new = c.before(about, sources.clone(), &out).await;
    let new = new.map_err(of(c))?;
    check(&new, &sources, &out).map_err(of(c))?;
    // If it made nothing.
    let _ = std::fs::remove_dir(&out);
    Ok(new)
}

/// Have changers change files that arrived. The files that are there then, and
/// what went wrong.
async fn after_all(
    all: &[Arc<dyn Changer>],
    about: &About,
    mut files: Vec<PathBuf>,
) -> (Vec<PathBuf>, Vec<String>) {
    let mut problems = Vec::new();
    for c in all.iter().filter(|c| c.does().after && c.always()) {
        if let Err(e) = after(&**c, about, &mut files).await {
            problems.push(of(&**c)(e).to_string());
        }
    }
    (files, problems)
}

/// Have a changer change files that arrived.
async fn after(c: &dyn Changer, about: &About, files: &mut [PathBuf]) -> Result<()> {
    let Some(dir) = files.first().and_then(|f| f.parent()) else {
        return Ok(());
    };
    let dir = dir.to_path_buf();
    let made = dir.join(MADE);
    let out = made.join(format!("{}-{}", about.id, c.name()));
    // Of the last time, if FileShare ended before it was done.
    let _ = std::fs::remove_dir_all(&out);
    // The one it's in may just be deleted, as nothing else was in it.
    while let Err(e) = std::fs::create_dir_all(&out) {
        if e.kind() != std::io::ErrorKind::NotFound {
            return Err(e.into());
        }
    }
    let new = c.after(about, files.to_vec(), &out).await;
    let done = new.and_then(|new| put(new, files, &out, &dir));
    let _ = std::fs::remove_dir_all(&out);
    // Unless another one is in there.
    let _ = std::fs::remove_dir(&made);
    done
}

/// Put what's in `out` in its place.
fn put(new: Vec<PathBuf>, files: &mut [PathBuf], out: &Path, dir: &Path) -> Result<()> {
    let real = std::fs::canonicalize(out)?;
    let made = |f: &Path| std::fs::canonicalize(f).is_ok_and(|f| f != real && f.starts_with(&real));
    let known = |(new, old): (&PathBuf, &PathBuf)| (new == old && old.exists()) || made(new);
    if new.len() != files.len() || !new.iter().zip(&*files).all(known) {
        return Err(Error::Other("it lost track of the files".into()));
    }
    // What arrived was made safe. So is this, before it takes its place.
    fsio::sync_all_in(out)?;
    let mut replaced = Vec::new();
    for (new, old) in new.into_iter().zip(files) {
        let Some(name) = new.file_name().filter(|_| new != *old) else {
            continue;
        };
        if old.file_name() == Some(name) && !new.is_dir() {
            std::fs::rename(&new, &*old)?;
            continue;
        }
        let to = place(&new, &old.with_file_name(name))?;
        replaced.push(std::mem::replace(old, to));
    }
    for left in std::fs::read_dir(out)?.flatten() {
        place(&left.path(), &dir.join(left.file_name()))?;
    }
    let dirs: BTreeSet<_> = replaced.iter().filter_map(|old| old.parent()).collect();
    dirs.into_iter().for_each(fsio::sync_dir);
    // Unless the module moved it.
    for old in replaced.iter().filter(|old| old.exists()) {
        std::fs::remove_file(old)?;
    }
    Ok(())
}

/// A module may only have files sent that it was given, or made.
fn check(new: &[SourceFile], given: &[SourceFile], out: &Path) -> Result<()> {
    if new.is_empty() {
        return Err(Error::NotFound("nothing is left to send".into()));
    }
    let out = std::fs::canonicalize(out)?;
    let given: super::HashSet<_> = given.iter().map(|g| &g.path).collect();
    for f in new {
        validate_rel_path(&f.rel)?;
        if given.contains(&f.path) {
            continue;
        }
        let real = std::fs::canonicalize(&f.path)?;
        if !real.starts_with(&out) || !real.is_file() {
            let why = format!("{} isn't a file it made", f.path.display());
            return Err(Error::Other(why));
        }
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::engine::disk;

    /// What a module made of a file only takes its place once a power cut can't
    /// take it any more, and nothing else that's there is lost.
    #[test]
    fn what_modules_made_is_safe() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let out = dir.join(MADE).join("one");
        std::fs::create_dir_all(&out).unwrap();
        disk::put(dir);
        let write = |at: &Path, what: &str| std::fs::write(at, what).unwrap();
        let mut files = ["a", "b.gz", "c"].map(|name| dir.join(name));
        files.iter().for_each(|at| write(at, "came"));
        write(&dir.join("b"), "was here");
        let new = [out.join("a"), out.join("b"), files[2].clone()];
        for at in new[..2].iter().chain([&out.join("more")]) {
            write(at, "made");
            disk::wrote(at, 0, 4);
        }
        put(new.to_vec(), &mut files, &out, dir).unwrap();
        disk::power_cut(dir);
        let is = |name: &str| std::fs::read_to_string(dir.join(name)).ok();
        let is = ["a", "b.gz", "b", "b (1)", "c", "more"].map(|name| is(name).unwrap_or_default());
        assert_eq!(is, ["made", "", "was here", "made", "came", "made"]);
        assert_eq!(files, ["a", "b (1)", "c"].map(|name| dir.join(name)));
    }
}
