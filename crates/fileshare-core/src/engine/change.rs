//! What modules do to files that go from one FileShare device to another
//! (`docs/MODULES.md`): to whole files before they're sent, to each piece on
//! its way, and to what needn't be sent, as it's there already. FileShare's
//! own compression, [`Zstd`], is one of them.
//!
//! None of this can damage a file: what arrives is checked against what the
//! sender said of it after everything was undone.

use super::{
    deal::Transfer,
    fsio,
    get::{self, WINDOW},
    line::Goes,
    list::List,
    meter, no_transfer, place,
    rules::{End, Waits},
    take::place_of,
    Io, Node, SessCtx,
};
use crate::{
    id::PeerId,
    manifest::{chunk_hash, validate_rel_path, Hash, TransferId, MAX_CHUNK_SIZE},
    store::{path::One, Record},
    wire::{At, Msg, Role},
    Error, Result, PROTOCOL_OLDEST, PROTOCOL_VERSION,
};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, RwLock,
    },
    time::Duration,
};
use tokio::{sync::watch, time::timeout};

/// What a changed chunk may take up: some changes add a little.
pub const MAX_PACKED: usize = MAX_CHUNK_SIZE as usize + 64 * 1024;
/// How many a device tells others of, and how much of what each says.
const MAX_CHANGERS: usize = 32;
const MAX_SAYS: usize = 200;
/// After this, pieces someone may have here come from the sender after all.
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
    /// All of its files, if they're to be `named`: there can be many.
    fn of(t: &Transfer, named: bool) -> Self {
        let list = t.list.as_ref().filter(|_| named);
        let files = list.and_then(|list| list.some(0..list.files(), usize::MAX).ok());
        let named = |f: super::list::Listed| Named {
            name: f.entry.path,
            size: f.entry.size,
        };
        Self {
            id: t.rec.id,
            role: t.role(),
            peer: Some(t.rec.peer),
            files: files.into_iter().flatten().map(named).collect(),
            theirs: None,
        }
    }
}

/// A file to send, and the name it's sent under.
#[derive(Clone, Debug)]
pub struct SourceFile {
    pub path: PathBuf,
    pub rel: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Named {
    /// With its folders, and `/` between them.
    pub name: String,
    pub size: u64,
}

/// A piece of a file that's being sent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Piece {
    pub id: TransferId,
    pub file: u64,
    /// With all files of the transfer one after the other: where it begins. The same on both
    /// devices, and no other piece has it.
    pub index: u64,
    pub name: String,
}

/// A piece as it came, and by what it was changed.
pub(super) struct Packed {
    pub at: At,
    pub by: Vec<String>,
    pub data: Vec<u8>,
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

/// Those there are now.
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

/// Compresses pieces that get smaller by it.
pub struct Zstd;

impl Zstd {
    /// A piece as it was sent never gets larger than the largest there is.
    pub fn unpack_now(data: &[u8]) -> Result<Vec<u8>> {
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
    async fn pack(&self, _: &Piece, data: &[u8]) -> Result<Option<Vec<u8>>> {
        smaller(data)
    }
    async fn unpack(&self, _: &Piece, data: &[u8]) -> Result<Vec<u8>> {
        // Others may have made it longer first.
        Ok(zstd::bulk::decompress(data, MAX_PACKED)?)
    }
}

/// Only if that saves a meaningful amount.
pub(super) fn smaller(data: &[u8]) -> Result<Option<Vec<u8>>> {
    let z = zstd::bulk::compress(data, 3)?;
    Ok((z.len() + z.len() / 16 < data.len()).then_some(z))
}

/// What these make of a piece, and which of them did something to it. Those that needn't are only
/// asked if it's `worth` it.
pub(super) async fn pack(
    chain: &[Arc<dyn Changer>],
    piece: &Piece,
    data: Vec<u8>,
    worth: bool,
) -> Result<(Vec<u8>, Vec<String>)> {
    let mut it = Packed {
        at: (piece.index, data.len() as u32),
        by: Vec::new(),
        data,
    };
    for c in chain.iter().filter(|c| worth || !c.optional()) {
        let new = c.pack(piece, &it.data).await.map_err(of(&**c))?;
        it.changes(&**c, new)?;
    }
    Ok((it.data, it.by))
}

/// What went wrong in a changer, with its name.
fn of(c: &dyn Changer) -> impl Fn(Error) -> Error + '_ {
    |e| Error::Other(format!("{}: {e}", c.name()))
}

impl Packed {
    /// This one made that of it, if anything.
    fn changes(&mut self, c: &dyn Changer, new: Option<Vec<u8>>) -> Result<()> {
        if let Some(new) = new {
            // The other side takes no more either, whatever the next one makes of it.
            if new.len() > MAX_PACKED {
                return Err(of(c)(Error::malformed("the piece grew too large")));
            }
            self.data = new;
            self.by.push(c.name().to_string());
        }
        Ok(())
    }

    /// The last one that changed it gave that back.
    fn undoes(&mut self, c: &dyn Changer, old: Vec<u8>) -> Result<()> {
        self.data = old;
        self.by.pop();
        let fits = match self.by.is_empty() {
            true => self.data.len() == self.at.1 as usize,
            false => self.data.len() <= MAX_PACKED,
        };
        if !fits {
            let why = "what it gave back isn't as long as it was";
            return Err(of(c)(Error::Other(why.into())));
        }
        Ok(())
    }
}

impl Transfer {
    /// What either side can do is different now, or may be: what was agreed on, or is being, no
    /// longer counts. Whether someone has to find out, if the other device is `there`.
    fn agrees_anew(&mut self, there: bool) -> bool {
        self.chain = None;
        self.begun.clear();
        self.anew += 1;
        let asks = there && self.has_to_agree();
        // Whoever finds out says so. If nobody does, it's one of those that needn't.
        if !self.agreeing {
            self.rec.deal.wait(Waits::MODULE, false);
        }
        asks
    }

    /// Sender: that was found out `anew`, unless it's out of date again.
    fn agrees_on(&mut self, anew: u64, chain: &[Arc<dyn Changer>]) {
        self.chain = (self.anew == anew).then(|| chain.to_vec());
    }

    /// Receiver: this changer was told of it. One that takes its place since `anew` has yet to be.
    fn was_told(&mut self, anew: u64, name: &str) {
        if self.anew == anew {
            self.begun.insert(name.into());
        }
    }

    /// Whether someone has to find out if the other device has what it takes. Asked once at a time:
    /// that one can change its mind as it likes.
    fn has_to_agree(&mut self) -> bool {
        let takes = self.rec.listed && !self.rec.packs.is_empty();
        takes && !std::mem::replace(&mut self.agreeing, true)
    }

    /// It was agreed on `anew`, or can't be. Whether that has to be done again, as something is
    /// different by now.
    fn is_agreed(&mut self, anew: u64, how: Result<()>) -> bool {
        self.agreeing = self.anew != anew;
        match how {
            _ if self.agreeing => {}
            Ok(()) => _ = self.rec.deal.wait(Waits::MODULE, false),
            Err(e) => self.lacks(e),
        }
        self.agreeing
    }

    /// A module doesn't do what it has to.
    pub(super) fn lacks(&mut self, e: Error) {
        if self.is_open() {
            self.rec.why = Some(format!("{e}."));
            self.rec.deal.wait(Waits::MODULE, true);
            self.look_later();
        }
    }
}

impl Node {
    pub fn changers(&self) -> &Arc<Changers> {
        &self.inner.changers
    }

    pub(super) fn hello(&self) -> Msg {
        Msg::Hello {
            version: PROTOCOL_VERSION,
            agent: self.inner.cfg.agent.clone(),
            features: self.inner.changers.features(),
            oldest: PROTOCOL_OLDEST,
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
                let peers: BTreeSet<PeerId> = {
                    let st = node.inner.st.lock().unwrap();
                    for s in st.sessions.values().flatten() {
                        s.ctl.send(node.hello());
                    }
                    st.transfers.going().map(|t| t.rec.peer).collect()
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

    /// Which changers change the chunks of a transfer to a device that's connected, in order: those
    /// with these `names`, and of `all` whichever needn't.
    async fn agree(
        &self,
        mut about: About,
        mut all: Vec<Arc<dyn Changer>>,
        names: &[String],
    ) -> Result<Vec<Arc<dyn Changer>>> {
        let theirs = about.peer.map(|p| self.theirs(&p)).unwrap_or_default();
        all.retain(|c| c.optional() && c.does().pack);
        for name in names {
            // Once, whatever it was when it was chosen.
            all.retain(|c| c.name() != name);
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

    /// What changes the pieces of a transfer from here.
    pub(super) async fn chain(&self, id: &TransferId) -> Result<Vec<Arc<dyn Changer>>> {
        let (all, about, names, anew) = {
            let st = self.inner.st.lock().unwrap();
            let t = st.transfers.get(id).ok_or_else(no_transfer)?;
            if let Some(chain) = &t.chain {
                return Ok(chain.clone());
            }
            let (all, names) = (self.inner.changers.all(), t.rec.packs.clone());
            // Only modules want to know about the files.
            let mut others = all.iter().filter(|c| c.optional() && c.does().pack);
            let others = others.any(|c| c.name() != ZSTD);
            let about = About::of(t, others || !names.is_empty());
            (all, about, names, t.anew)
        };
        let chain = self.agree(about, all, &names).await?;
        self.with(id, |t| t.agrees_on(anew, &chain));
        Ok(chain)
    }

    /// What either side can do is different now, or just became known.
    pub(super) fn agree_anew(&self, peer: PeerId) {
        let (there, all) = {
            let st = self.inner.st.lock().unwrap();
            let all = st.transfers.going();
            let all = all.filter(|t| t.rec.peer == peer && t.is_open());
            (st.knows(&peer), all.map(|t| t.rec.id).collect::<Vec<_>>())
        };
        for id in all {
            if self.deals(&id, |t| t.agrees_anew(there)) == Some(true) {
                self.find_out(id);
            }
        }
    }

    /// What a module wouldn't do may work by now.
    pub(super) fn agree_once_more(&self, id: &TransferId) {
        if self.deals(id, |t| !t.agreeing && t.agrees_anew(true)) == Some(true) {
            self.find_out(*id);
        }
    }

    /// Say so before it's accepted there, or as soon as possible, if the other
    /// device lacks what it takes.
    pub(super) fn agree_now(&self, t: &mut Transfer) {
        if t.has_to_agree() {
            self.find_out(t.rec.id);
        }
    }

    fn find_out(&self, id: TransferId) {
        let node = self.clone();
        tokio::spawn(async move {
            while let Some(anew) = node.with(&id, |t| t.anew) {
                let agreed = node.chain(&id).await.map(drop);
                if node.deals(&id, |t| t.is_agreed(anew, agreed)) != Some(true) {
                    return;
                }
            }
        });
    }

    /// A piece that changers have to undo. They may take their time.
    pub(super) fn on_packed(&self, ctx: &SessCtx, id: TransferId, packed: Packed) {
        let mut st = self.inner.st.lock().unwrap();
        st.arrived(ctx, packed.data.len() as u64);
        let all = st.full();
        let t = st.transfers.get_mut(&id);
        let Some(t) = t.filter(|t| t.rec.peer == ctx.peer && t.takes()) else {
            return;
        };
        if let Some(goes) = t.comes_packed(packed, &all) {
            drop(st);
            let (node, ctx) = (self.clone(), ctx.clone());
            tokio::spawn(async move { node.unpack_all(&ctx, id, goes).await });
        }
    }

    /// Have what waits for that changed back, until nobody waits for it.
    async fn unpack_all(&self, ctx: &SessCtx, id: TransferId, goes: Goes) {
        let next = || self.with(&id, |t| t.line.next_packed(&goes)).flatten();
        while let Some(packed) = next() {
            let ((at, _), wire) = (packed.at, packed.data.len());
            let mut over = goes.clone();
            let undone = tokio::select! {
                undone = self.unpack(ctx, id, packed) => undone,
                _ = over.changed() => return,
            };
            match undone {
                Ok(data) => {
                    let what = vec![(at, data.len() as u32)];
                    self.came(ctx, id, what, data, wire, Some(&goes));
                }
                Err(e) => {
                    let waits = self.with(&id, |t| t.stays_packed(at, &goes));
                    if waits == Some(true) {
                        self.lacks(&id, e);
                    }
                }
            }
        }
    }

    async fn unpack(&self, ctx: &SessCtx, id: TransferId, mut it: Packed) -> Result<Vec<u8>> {
        let at = it.at;
        let of_it = |t: &mut Transfer| t.list.as_ref()?.at(at.0).ok();
        let of_it = self.with(&id, of_it).flatten().ok_or_else(no_transfer)?;
        let piece = Piece {
            id,
            file: of_it.index,
            index: at.0,
            name: of_it.entry.path,
        };
        let by = it.by.join(", ");
        while let Some(name) = it.by.last() {
            let c = self.begun(ctx, &id, name).await?;
            let old = c.unpack(&piece, &it.data).await.map_err(of(&*c))?;
            it.undoes(&*c, old)?;
        }
        // It may have been changed by one that has another in its place now. Then it's right the next
        // time. In any case that's not because of the file.
        let hash = self.with(&id, |t| t.get.pieces.hash(at.0)).flatten();
        if hash.is_some_and(|hash| hash != crate::manifest::chunk_hash(&it.data)) {
            let why = "what it gave back isn't what was sent";
            return Err(Error::Other(format!("{by}: {why}")));
        }
        Ok(it.data)
    }

    /// The changer that undoes something in a transfer. It's told only once of all the files,
    /// before the first chunk.
    async fn begun(&self, ctx: &SessCtx, id: &TransferId, name: &str) -> Result<Arc<dyn Changer>> {
        if name == ZSTD {
            return Ok(Arc::new(Zstd));
        }
        let mut c = self.changer(name).await?;
        let begun = || self.with(id, |t| t.begun.contains(name)) == Some(true);
        if begun() {
            return Ok(c);
        }
        let begins = self
            .with(id, |t| t.begins.clone())
            .ok_or_else(no_transfer)?;
        let _one = begins.lock().await;
        let about = self.with(id, |t| {
            let new = !t.begun.contains(name);
            new.then(|| (About::of(t, true), t.anew))
        });
        if let Some((mut about, anew)) = about.flatten() {
            // It may be another one by now.
            c = self.changer(name).await?;
            about.theirs = self.theirs(&ctx.peer).remove(name);
            if !c.begin(&about).await.map_err(of(&*c))? {
                let why = "it doesn't take part here".into();
                return Err(of(&*c)(Error::Unsupported(why)));
            }
            self.with(id, |t| t.was_told(anew, name));
        }
        Ok(c)
    }

    /// Where modules put the files they make for a transfer: next to where
    /// received files go, as they can be large.
    pub(super) fn made(&self, id: &TransferId) -> PathBuf {
        self.download_dir().join(format!(".fileshare-made-{id}"))
    }

    /// Of the changers that were chosen for a send: those that change its files before, and the
    /// names of those that change its pieces.
    pub(super) async fn chosen(
        &self,
        names: &[String],
    ) -> Result<(Vec<Arc<dyn Changer>>, Vec<String>)> {
        let (mut before, mut packs) = (Vec::new(), Vec::new());
        for name in names {
            let c = self.changer(name).await?;
            if c.does().pack && !c.optional() {
                packs.push(name.clone());
            }
            if c.does().before {
                before.push(c);
            }
        }
        Ok((before, packs))
    }

    /// Have these change the files of a send, unless it `stops`.
    pub(super) async fn change_first(
        &self,
        rec: &Record,
        all: Vec<Arc<dyn Changer>>,
        mut files: Vec<SourceFile>,
        stops: &AtomicBool,
    ) -> Result<Vec<SourceFile>> {
        let made = self.made(&rec.id);
        // Of the last time.
        let _ = std::fs::remove_dir_all(&made);
        for c in all {
            let mut about = About {
                id: rec.id,
                role: Role::Sender,
                peer: Some(rec.peer),
                files: Vec::new(),
                theirs: self.theirs(&rec.peer).remove(c.name()),
            };
            let stopped = async {
                while !stops.load(Ordering::Relaxed) {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            };
            files = tokio::select! {
                new = before(&*c, &mut about, files, &made) => new?,
                // What it made goes with that.
                () = stopped => return Err(Error::Cancelled("it was stopped".into())),
            };
        }
        let _ = std::fs::remove_dir(&made);
        Ok(files)
    }

    /// Those that weren't there when files arrived, or weren't done with them
    /// before the end, may have them now.
    pub(super) fn hand_over_owed(&self) {
        let mut st = self.inner.st.lock().unwrap();
        let owed = st.transfers.going_mut().filter(|t| !t.rec.owed.is_empty());
        owed.for_each(|t| self.hand_over(t));
    }

    /// All files of a transfer arrived: those who are to get them may have them now.
    pub(super) fn hand_over(&self, t: &mut Transfer) {
        if t.handing || t.sends() || t.rec.deal.end() != Some(End::Complete) {
            return;
        }
        let owed = t.rec.owed.len();
        t.rec.owed.retain(|n| !self.inner.changers.refuses(n));
        t.stale |= t.rec.owed.len() < owed;
        let mut who = self.inner.changers.all();
        who.retain(|c| t.rec.owed.iter().any(|n| n == c.name()));
        if who.is_empty() {
            return;
        }
        t.handing = true;
        let (rec, got) = (t.rec.clone(), t.get.got.clone());
        let mut about = About::of(t, false);
        let keepers: Vec<_> = who.iter().filter(|c| c.does().keep).cloned().collect();
        let (node, how) = (self.clone(), self.inner.cfg.cut);
        let mut shutdown = self.inner.shutdown.subscribe();
        tokio::spawn(async move {
            // It may be a while since they came.
            let at = node.inner.store.list(&rec.id);
            let there = tokio::task::spawn_blocking(move || -> Result<Vec<_>> {
                let list = List::open(at, Some(rec.files))?;
                let folder = rec.dest.unwrap_or_default();
                let mut all = Vec::new();
                for files in got.placed.iter() {
                    for of in list.some(files, usize::MAX)? {
                        let place = place_of(&folder, &got, &of);
                        all.extend(place.filter(|at| at.exists()).map(|at| (of, at)));
                    }
                }
                Ok(all)
            });
            let there = match super::joined(there.await) {
                Ok(there) => there,
                Err(e) => {
                    tracing::warn!("what arrived with {} isn't handed on yet: {e}", about.id);
                    node.with(&about.id, |t| t.handing = false);
                    return;
                }
            };
            let named = |(of, _): &(super::list::Listed, PathBuf)| Named {
                name: of.entry.path.clone(),
                size: of.entry.size,
            };
            about.files = there.iter().map(named).collect();
            let (at, files): (Vec<_>, Vec<_>) =
                there.into_iter().map(|(of, at)| (of.index, at)).unzip();
            let done = async {
                // As they were sent, before anything changes them.
                if !keepers.is_empty() {
                    for path in &files {
                        tell_stored(&keepers, path, how).await;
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
                for ((file, new), old) in at.iter().zip(&now).zip(&files) {
                    if new != old {
                        t.get.got.names.insert(*file, One(new.clone()));
                        t.get.changed = true;
                    }
                }
                let _ = t.save(&node.inner.store);
            });
            if now != files {
                node.emit_update(&about.id);
            }
            // Of those that came meanwhile.
            node.hand_over_owed();
        });
    }

    /// Pieces that just became known: those someone here has needn't be sent.
    pub(super) fn seek(
        &self,
        id: TransferId,
        keepers: Vec<Arc<dyn Changer>>,
        mut missing: Vec<get::Piece>,
    ) {
        let node = self.clone();
        tokio::spawn(async move {
            let mut found = Vec::new();
            for k in &keepers {
                let hashes: Vec<Hash> = missing.iter().map(|p| p.hash).collect();
                let has = match timeout(FOUND_WITHIN, k.find(&hashes)).await {
                    Ok(Ok(has)) if has.len() == hashes.len() => has,
                    _ => continue,
                };
                let mut has = has.into_iter();
                missing.retain(|p| {
                    let has = has.next() == Some(true);
                    if has {
                        found.push((k.clone(), *p));
                    }
                    !has
                });
            }
            node.not_here(&id, &missing);
            for (k, piece) in found {
                let data = timeout(FOUND_WITHIN, k.read(&piece.hash)).await;
                let data = data.ok().and_then(Result::ok).flatten();
                if let Some(data) = data.filter(|d| chunk_hash(d) == piece.hash) {
                    meter().add(Io::DiskRead, data.len());
                    node.found(&id, piece.at, &data);
                }
                node.not_here(&id, &[piece]);
            }
        });
    }

    /// Have these sent after all, unless they're here by now.
    pub(super) fn not_here(&self, id: &TransferId, pieces: &[get::Piece]) {
        if pieces.is_empty() {
            return;
        }
        self.with(id, |t| t.not_here(pieces));
        self.pump_of(id);
    }
}

/// Say what's in a file that arrived.
async fn tell_stored(keepers: &[Arc<dyn Changer>], path: &Path, how: crate::cdc::How) {
    let mut from = 0;
    loop {
        let at = path.to_path_buf();
        let read = tokio::task::spawn_blocking(move || {
            let file = std::fs::File::open(at)?;
            let size = file.metadata()?.len();
            let mut data = vec![0; size.saturating_sub(from).min(WINDOW) as usize];
            fsio::read_at(&file, &mut data, from)?;
            meter().add(Io::DiskRead, data.len());
            Ok::<_, std::io::Error>((how.cut(size).bytes(&data), size))
        });
        let Ok(Ok((cuts, size))) = read.await else {
            return;
        };
        let pieces = cuts.into_iter().scan(from, |at, (len, hash)| {
            let piece = (*at, len, hash);
            *at += u64::from(len);
            Some(piece)
        });
        let pieces: Vec<_> = pieces.collect();
        for k in keepers {
            if let Err(e) = k.stored(path, &pieces).await {
                tracing::warn!("{}: {e}", k.name());
            }
        }
        from += WINDOW;
        if from >= size {
            return;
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
    dirs.into_iter().try_for_each(fsio::sync_dir)?;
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

#[cfg(kani)]
mod proofs {
    use super::*;
    use crate::engine::{
        rules::{Deal, Says},
        whole, Step,
    };
    use std::mem::ManuallyDrop;

    const NAMES: [&str; 3] = ["a", "b", "c"];

    /// A piece, or what someone made of one: which one it is and how long, as nobody here looks at
    /// what's in it. It's told apart by where it would be, and nothing is there.
    type What = (usize, usize);

    fn data((which, len): What) -> Vec<u8> {
        unsafe { Vec::from_raw_parts(which as *mut u8, len, 0) }
    }

    fn what(data: &Vec<u8>) -> What {
        (data.as_ptr() as usize, data.len())
    }

    fn anything() -> What {
        let len = kani::any_where(|len| *len <= 2 * MAX_PACKED);
        (kani::any_where(|which| 0 < *which && *which < 16), len)
    }

    /// What one of them did to the piece, and how it is where that's undone.
    #[derive(Clone, Copy)]
    struct Did {
        was: What,
        made: What,
        /// It isn't there, or doesn't work.
        gone: bool,
        /// It's another one there, with another key, say: it makes of it what it likes.
        other: bool,
    }

    static mut DID: [Option<Did>; 3] = [None; 3];

    fn did(n: usize) -> &'static mut Option<Did> {
        unsafe { &mut (*std::ptr::addr_of_mut!(DID))[n] }
    }

    /// The one whose name was asked for last: what goes wrong is said with it.
    static mut NAMED: usize = 3;

    struct One(usize);

    impl Changer for One {
        fn name(&self) -> &str {
            unsafe { NAMED = self.0 };
            NAMES[self.0]
        }
        fn does(&self) -> Does {
            Does::default()
        }
    }

    impl One {
        fn packs(&self, data: &Vec<u8>) -> Vec<u8> {
            let made = anything();
            *did(self.0) = Some(Did {
                was: what(data),
                made,
                gone: kani::any(),
                other: kani::any(),
            });
            self::data(made)
        }

        fn unpacks(&self, data: &Vec<u8>) -> Vec<u8> {
            let did = did(self.0).unwrap();
            let its = !did.other && did.made == what(data);
            self::data(if its { did.was } else { anything() })
        }
    }

    fn text(_: std::fmt::Arguments<'_>) -> String {
        String::new()
    }

    /// No names yet, with room for some in one place: that's less to prove than if it grows.
    fn names() -> Vec<String> {
        static mut ROOM: [std::mem::MaybeUninit<String>; 3] =
            [const { std::mem::MaybeUninit::uninit() }; 3];
        unsafe { Vec::from_raw_parts(std::ptr::addr_of_mut!(ROOM).cast(), 0, 3) }
    }

    /// Without freeing what's in it: Kani would look for all there could be.
    fn fails(how: Result<()>) -> bool {
        ManuallyDrop::new(how).is_err()
    }

    macro_rules! changed {
        ($(#[$about:meta])* fn $name:ident() by $($n:literal)*) => {
            $(#[$about])*
            #[kani::proof]
            #[kani::unwind(5)]
            #[kani::stub(std::fmt::format, text)]
            #[kani::stub(<std::vec::Vec<u8> as std::ops::Drop>::drop, crate::engine::crash::left_all)]
            fn $name() {
                changed([$($n),*])
            }
        };
    }

    changed! {
        /// If one is another one by the time it's to undo what it did, the hash shows it, or it's
        /// said that one doesn't work. Which name is which doesn't matter: so that's any order.
        fn what_two_changed_is_changed_back() by 0 2
    }
    changed! { fn what_one_changed_is_changed_back() by 1 }

    /// Whatever others did to a piece before, however many: once this one undid what it did, it's
    /// just as it was before that. So all of them together undo all of it.
    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::stub(std::fmt::format, text)]
    #[kani::stub(<std::vec::Vec<u8> as std::ops::Drop>::drop, crate::engine::crash::left_all)]
    fn each_undoes_its_own() {
        let (was, len) = (anything(), kani::any_where(|len| *len <= MAX_CHUNK_SIZE));
        let mut it = Packed {
            at: (0, len),
            by: names(),
            data: data(was),
        };
        let before = kani::any_where(|n| *n <= 2);
        (0..before).for_each(|n| it.by.push(NAMES[n].into()));
        kani::assume(was.1 <= MAX_PACKED && (before > 0 || was.1 == len as usize));
        let new = One(2).packs(&it.data);
        if fails(it.changes(&One(2), Some(new))) {
            assert!(did(2).unwrap().made.1 > MAX_PACKED);
            return std::mem::forget(it);
        }
        assert!(it.by.len() == before + 1);
        let done = !fails(it.undoes(&One(2), data(was)));
        assert!(done && what(&it.data) == was && it.by.len() == before);
        kani::cover!(before == 0, "it was the first");
        kani::cover!(before == 2, "two came before");
        std::mem::forget(it);
    }

    /// These change it. The others leave it as it is.
    fn changed<const SOME: usize>(some: [usize; SOME]) {
        let sent = anything();
        kani::assume(0 < sent.1 && sent.1 <= MAX_CHUNK_SIZE as usize);
        let mut it = Packed {
            at: (0, sent.1 as u32),
            by: names(),
            data: data(sent),
        };
        for n in 0..3 {
            let new = some.contains(&n).then(|| One(n).packs(&it.data));
            if fails(it.changes(&One(n), new)) {
                assert!(unsafe { NAMED } == n && did(n).unwrap().made.1 > MAX_PACKED);
                kani::cover!(true, "it's too much for the other side");
                return std::mem::forget(it);
            }
        }
        assert!(it.by.len() == SOME && it.data.len() <= MAX_PACKED);
        let mut others = false;
        for n in some.into_iter().rev() {
            // The last one is asked first.
            let its = it
                .by
                .last()
                .is_some_and(|name| name.as_bytes()[0] == NAMES[n].as_bytes()[0]);
            assert!(its);
            let did = did(n).unwrap();
            if did.gone {
                return std::mem::forget(it);
            }
            others |= did.other;
            let old = One(n).unpacks(&it.data);
            if fails(it.undoes(&One(n), old)) {
                assert!(unsafe { NAMED } == n && others);
                kani::cover!(true, "it says who doesn't work");
                return std::mem::forget(it);
            }
        }
        assert!(it.by.is_empty() && it.data.len() == sent.1);
        assert!(others || what(&it.data) == sent);
        kani::cover!(!others, "all are the same there");
        kani::cover!(
            what(&it.data) != sent,
            "one is another, and the hash is wrong"
        );
        std::mem::forget(it);
    }

    /// Someone finds out whether both have what it takes, or a module is told of the transfer.
    #[derive(Clone, Copy, kani::Arbitrary)]
    struct Asks {
        /// When it began, and when it looked at what both can do.
        anew: u64,
        since: u64,
        saw: u8,
        /// What came of it.
        works: bool,
    }

    /// A transfer, as far as modules go, and what goes on around it.
    struct Agreeing {
        t: ManuallyDrop<Transfer>,
        /// What this device and, as it knows, the other one can do: another number each time that
        /// changes. And whether that's what this transfer takes.
        can: u8,
        works: bool,
        /// That it changed is yet to be told to the transfer.
        news: bool,
        /// The other device is connected and said what it can do.
        there: bool,
        /// With what the chain was agreed on, and with what the module was told.
        chain: u8,
        told: u8,
        asks: Option<Asks>,
        tells: Option<Asks>,
    }

    impl Agreeing {
        /// It needn't take any, or isn't listed yet.
        fn takes(&self) -> bool {
            self.t.rec.listed && !self.t.rec.packs.is_empty()
        }

        fn waits(&self) -> bool {
            self.t.rec.deal.mine.waits.has(Waits::MODULE)
        }

        /// What was found out with this is so now, or it's about to be done again.
        fn counts(&self, saw: u8, since: u64) -> bool {
            saw == self.can || self.news || !self.there || since < self.t.anew
        }

        fn valid(&self) -> bool {
            let t = &self.t;
            let sound = |asks: &Asks| {
                asks.anew <= asks.since
                    && asks.since <= t.anew
                    && self.counts(asks.saw, asks.since)
                    && (asks.saw != self.can || asks.works == self.works)
            };
            let known = !self.news && self.there && !t.agreeing;
            t.is_open()
                && t.agreeing == self.asks.is_some()
                && self.asks.iter().chain(&self.tells).all(sound)
                // It's only changed by what both have now.
                && (t.chain.is_none() || self.counts(self.chain, t.anew))
                && (t.chain.is_none() || self.chain != self.can || self.works)
                && (!t.begun.contains(NAMES[0]) || self.counts(self.told, t.anew))
                // If they don't, it waits and says why.
                && (!known || !self.takes() || self.works || self.waits())
                && (!self.waits() || t.rec.why.is_some())
        }
    }

    /// One with anything in it. The rest of it has nothing to do with modules.
    fn transfer() -> ManuallyDrop<Transfer> {
        let mut t: ManuallyDrop<Transfer> = whole::anything();
        let packs = match kani::any() {
            true => vec![String::new()],
            false => Vec::new(),
        };
        let begun = kani::any::<bool>().then(|| NAMES[0].to_string());
        macro_rules! is {
            ($($at:ident).+, $what:expr) => {
                unsafe { std::ptr::addr_of_mut!(t.$($at).+).write($what) }
            };
        }
        is!(rec.deal, kani::any());
        is!(rec.listed, kani::any());
        is!(rec.packs, packs);
        is!(rec.why, kani::any::<bool>().then(String::new));
        is!(looked, kani::any_where(|n| *n < 1 << 30));
        is!(look_at, kani::any::<bool>().then(whole::now));
        is!(looking, kani::any());
        is!(list, None);
        is!(folder, kani::any());
        is!(chain, kani::any::<bool>().then(Vec::new));
        is!(anew, kani::any());
        is!(agreeing, kani::any());
        is!(begun, super::super::small::HashSet::of([begun, None, None]));
        // Neither says what only the other one can.
        let Deal { sends, mine, .. } = t.rec.deal;
        kani::assume(sends == (mine.says == Says::Gives));
        // It doesn't change that often.
        kani::assume(mine.n < 1 << 60 && t.anew < 1 << 60);
        t
    }

    fn agreeing() -> Agreeing {
        let it = Agreeing {
            t: transfer(),
            can: kani::any(),
            works: kani::any(),
            news: kani::any(),
            there: kani::any(),
            chain: kani::any(),
            told: kani::any(),
            asks: kani::any(),
            tells: kani::any(),
        };
        kani::assume(it.valid());
        it
    }

    /// Whatever comes, goes or fails on either side, and whenever: a transfer is only changed by
    /// what both have now, and each module knows what the other side says now. If they don't have
    /// what it takes, it waits and says why, or it's about to.
    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::stub(std::fmt::format, text)]
    #[kani::stub(tokio::time::Instant::now, crate::engine::whole::now)]
    fn both_agree_on_what_is_there_now() {
        let mut it = agreeing();
        match kani::any() {
            0u8 => {
                // A module comes, goes, or says something else, here or there. Or they connect.
                let before = it.can;
                it.can = kani::any_where(|can| *can != before);
                (it.works, it.there, it.news) = (kani::any(), kani::any(), true);
                // It's another number than any before.
                let new = |asks: &Asks| asks.saw != it.can;
                kani::assume(it.asks.iter().chain(&it.tells).all(new));
                kani::assume(it.chain != it.can && it.told != it.can);
            }
            1 => it.there = false,
            2 => {
                it.news = false;
                if it.t.agrees_anew(it.there) {
                    it.begins();
                }
                kani::cover!(!it.waits(), "it goes on");
            }
            3 => {
                // It's tried again after a while.
                if !it.t.agreeing && it.t.agrees_anew(true) {
                    it.begins();
                }
            }
            4 => {
                // Its files are known now.
                kani::assume(it.t.sends() && !it.t.rec.listed);
                it.t.rec.listed = true;
                it.t.rec.deal.wait(Waits::MODULE, false);
                if it.there && it.t.has_to_agree() {
                    it.begins();
                }
            }
            5 => {
                let Some(asks) = &mut it.asks else { return };
                // If it's known, that's what comes of it.
                (asks.since, asks.saw, asks.works) = match it.t.chain {
                    Some(_) => (it.t.anew, it.chain, true),
                    None => (it.t.anew, it.can, it.works),
                };
            }
            6 => {
                let Some(asks) = it.asks.filter(|asks| asks.works) else {
                    return;
                };
                it.t.agrees_on(asks.since, &[]);
                it.chain = asks.saw;
                kani::cover!(it.t.chain.is_some(), "it's agreed");
                kani::cover!(it.t.chain.is_none(), "it's too late for that");
            }
            7 => {
                let Some(asks) = it.asks else { return };
                let how = if asks.works {
                    Ok(())
                } else {
                    Err(Error::Closed)
                };
                if it.t.is_agreed(asks.anew, how) {
                    it.begins();
                } else {
                    it.asks = None;
                }
                kani::cover!(!it.t.agreeing && it.waits(), "one is missing");
                kani::cover!(it.t.agreeing, "it's done again");
            }
            8 => it.t.lacks(Error::Closed),
            9 => {
                it.tells = Some(Asks {
                    anew: it.t.anew,
                    since: it.t.anew,
                    saw: it.can,
                    works: it.works,
                });
            }
            _ => {
                let Some(tells) = it.tells else { return };
                let before = it.t.begun.contains(NAMES[0]);
                it.t.was_told(tells.since, NAMES[0]);
                if it.t.anew == tells.since {
                    it.told = tells.saw;
                }
                kani::cover!(!before && it.t.begun.contains(NAMES[0]), "it was told");
            }
        }
        assert!(it.valid());
    }

    impl Agreeing {
        fn begins(&mut self) {
            self.asks = Some(Asks {
                anew: self.t.anew,
                since: self.t.anew,
                saw: self.can,
                works: self.works,
            });
        }
    }

    /// A transfer that waits for a module is looked at again before long, on both sides, whatever
    /// else it waits for. Then it goes on, or someone finds out whether it can.
    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::stub(std::fmt::format, text)]
    #[kani::stub(tokio::time::Instant::now, crate::engine::whole::now)]
    fn who_waits_for_a_module_tries_again() {
        let mut t = transfer();
        kani::assume(t.is_open());
        t.lacks(Error::Closed);
        assert!(t.rec.deal.mine.waits.has(Waits::MODULE) && t.rec.why.is_some());
        let at = t.look_at.unwrap();
        // Unless its user paused it, or hasn't said yet that they want it.
        kani::assume(!t.rec.deal.mine.waits.has(Waits::PAUSED) && !t.looking);
        kani::assume(t.sends() || t.rec.deal.mine.says == Says::Takes);
        let step = t.next_step(at);
        match t.sends() {
            true if t.rec.listed => {
                assert!(matches!(step, Some(Step::Agrees)));
                let asks = !t.agreeing && t.agrees_anew(true);
                assert!(asks || t.agreeing || !t.rec.deal.mine.waits.has(Waits::MODULE));
                kani::cover!(asks, "it's found out");
                kani::cover!(!t.agreeing, "it goes on");
            }
            true => {
                assert!(matches!(step, Some(Step::Lists)));
                kani::cover!(true, "its files are looked for again");
            }
            false => {
                assert!(matches!(step, Some(Step::Looks)));
                kani::cover!(true, "it's asked for again");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cdc::How,
        discovery::MemDiscovery,
        engine::{AcceptOptions, NodeBuilder, NodeConfig, Reason, SendOptions, Status},
        store::RateLimits,
        transport::MemNetwork,
        Identity,
    };
    use std::sync::atomic::AtomicU32;
    use tokio::sync::Semaphore;

    /// Locks each piece with its key, and opens it with the one the other side said it has.
    struct Lock {
        key: u8,
        /// The last one it was told, or 0.
        theirs: AtomicU32,
        /// It leaves this much out of what it opens.
        less: usize,
        /// It makes something else of it.
        wrong: u8,
        /// It's only told of a transfer once it may be.
        may: Semaphore,
        /// How often it was.
        told: AtomicU32,
    }

    impl Lock {
        fn new(key: u8) -> Self {
            Self {
                key,
                theirs: AtomicU32::default(),
                less: 0,
                wrong: 0,
                may: Semaphore::new(999),
                told: AtomicU32::default(),
            }
        }
    }

    #[async_trait]
    impl Changer for Lock {
        fn name(&self) -> &str {
            "lock"
        }
        fn does(&self) -> Does {
            Does {
                pack: true,
                ..Does::default()
            }
        }
        fn says(&self) -> String {
            self.key.to_string()
        }
        async fn begin(&self, about: &About) -> Result<bool> {
            self.told.fetch_add(1, Ordering::SeqCst);
            self.may.acquire().await.unwrap().forget();
            let theirs = about.theirs.as_deref().map(|key| key.parse().unwrap());
            self.theirs.store(theirs.unwrap_or(0), Ordering::SeqCst);
            Ok(theirs.is_some())
        }
        async fn pack(&self, _: &Piece, data: &[u8]) -> Result<Option<Vec<u8>>> {
            Ok(Some(data.iter().map(|b| b ^ self.key).collect()))
        }
        async fn unpack(&self, _: &Piece, data: &[u8]) -> Result<Vec<u8>> {
            let key = self.theirs.load(Ordering::SeqCst) as u8 ^ self.wrong;
            let data = &data[self.less.min(data.len())..];
            Ok(data.iter().map(|b| b ^ key).collect())
        }
    }

    /// Ann and Bob with these modules, and a file that Bob takes from Ann, slowly.
    async fn sent(dir: &Path, [one, other]: [Option<Arc<Lock>>; 2]) -> ([Node; 2], TransferId) {
        let (net, found) = (MemNetwork::new(), MemDiscovery::default());
        let start = async |name: &'static str, lock: Option<Arc<Lock>>| {
            let at = dir.join(name);
            let mut cfg = NodeConfig::new(at.join("state"), at.join("got"));
            (cfg.cut, cfg.tick) = (How::Each(16 << 10), Duration::from_millis(25));
            cfg.request_timeout = Duration::from_secs(1);
            let node = NodeBuilder::new(Identity::generate(), cfg)
                .transport(Arc::new(net.transport(name)))
                .discovery(Arc::new(found.clone()));
            let node = node.start().await.unwrap();
            if let Some(lock) = lock {
                node.changers().add(lock);
            }
            node.announce().await;
            node
        };
        let (ann, bob) = (start("ann", one).await, start("bob", other).await);
        slowly(&ann, Some(100_000));
        let file = dir.join("file");
        let mut data = vec![0; 1 << 20];
        blake3::Hasher::new().finalize_xof().fill(&mut data);
        std::fs::write(&file, data).unwrap();
        let id = ann.send(bob.peer_id(), vec![file], SendOptions::default());
        let id = id.await.unwrap();
        let asks = || is(&bob, id, Status::AwaitingDecision);
        assert!(happens(asks).await);
        bob.accept(id, AcceptOptions::default()).unwrap();
        ([ann, bob], id)
    }

    fn slowly(node: &Node, upload: Option<u64>) {
        node.set_rate_limits(RateLimits {
            upload,
            ..RateLimits::default()
        });
    }

    fn is(node: &Node, id: TransferId, status: Status) -> bool {
        node.transfer(&id).is_some_and(|t| t.status == status)
    }

    fn some_came(node: &Node, id: TransferId) -> bool {
        node.transfer(&id).is_some_and(|t| t.bytes_done > 0)
    }

    /// It waits for a module, and says that it's this one.
    fn waits(node: &Node, id: TransferId) -> bool {
        let t = node.transfer(&id).unwrap();
        let mut all = t.waits.iter();
        all.any(|w| w.mine && w.reason == Reason::Module && w.text.contains("lock"))
    }

    async fn happens(it: impl Fn() -> bool) -> bool {
        let it = async {
            while !it() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        timeout(Duration::from_secs(20), it).await.is_ok()
    }

    /// A module that's started anew may say something else. The other side hears of that before it
    /// changes back what comes then.
    #[tokio::test(flavor = "multi_thread")]
    async fn both_are_told_when_one_says_something_else() {
        let dir = tempfile::tempdir().unwrap();
        let locks = [1, 2].map(|key| Some(Arc::new(Lock::new(key))));
        let ([ann, bob], id) = sent(dir.path(), locks).await;
        assert!(happens(|| some_came(&bob, id)).await);
        ann.changers().add(Arc::new(Lock::new(3)));
        slowly(&ann, None);
        let done = happens(|| is(&bob, id, Status::Completed)).await;
        assert!(done, "{:?}", bob.transfer(&id));
    }

    /// One that takes the place of another, while that one is told of a transfer, is told as well.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_new_one_is_told_too() {
        let dir = tempfile::tempdir().unwrap();
        let mut old = Lock::new(2);
        old.may = Semaphore::new(0);
        let old = Arc::new(old);
        let locks = [Some(Arc::new(Lock::new(1))), Some(old.clone())];
        let ([_ann, bob], id) = sent(dir.path(), locks).await;
        assert!(happens(|| old.told.load(Ordering::SeqCst) > 0).await);
        let new = Arc::new(Lock::new(2));
        bob.changers().add(new.clone());
        tokio::time::sleep(Duration::from_millis(300)).await;
        old.may.add_permits(999);
        assert!(happens(|| new.told.load(Ordering::SeqCst) > 0).await);
        assert!(happens(|| some_came(&bob, id)).await);
    }

    /// If one gives back something else, as long or not, it says which module does that, and goes on
    /// once that one works.
    #[tokio::test(flavor = "multi_thread")]
    async fn it_says_which_one_gives_back_something_else() {
        for (less, wrong) in [(1, 0), (0, 9)] {
            let dir = tempfile::tempdir().unwrap();
            let bad = Lock {
                less,
                wrong,
                ..Lock::new(2)
            };
            let locks = [Lock::new(1), bad].map(|lock| Some(Arc::new(lock)));
            let ([ann, bob], id) = sent(dir.path(), locks).await;
            assert!(happens(|| waits(&bob, id)).await);
            bob.changers().add(Arc::new(Lock::new(2)));
            slowly(&ann, None);
            assert!(happens(|| is(&bob, id, Status::Completed)).await);
        }
    }

    /// A connection may end long after the device at its other end was started anew, without one of
    /// its modules. From then on nothing is changed that it can't change back.
    #[tokio::test(flavor = "multi_thread")]
    async fn what_was_said_ends_with_its_connection() {
        let dir = tempfile::tempdir().unwrap();
        let ([ann, bob], id) = sent(dir.path(), [Some(Arc::new(Lock::new(1))), None]).await;
        assert!(happens(|| some_came(&bob, id)).await);
        {
            let mut st = ann.inner.st.lock().unwrap();
            let all = st.sessions.get_mut(&bob.peer_id()).unwrap();
            let mut old = all[0].clone();
            (old.id, old.feats) = (u64::MAX, Arc::default());
            old.feats
                .changers
                .lock()
                .unwrap()
                .insert("lock".into(), "2".into());
            all.push(old);
        }
        ann.agree_anew(bob.peer_id());
        assert_eq!(ann.chain(&id).await.unwrap().len(), 2);
        ann.on_session_down(bob.peer_id(), u64::MAX, "it's over".into(), true);
        slowly(&ann, None);
        assert_eq!(ann.chain(&id).await.unwrap().len(), 1);
        assert!(happens(|| is(&bob, id, Status::Completed)).await);
    }

    /// One that's chosen twice changes each piece once.
    #[tokio::test(flavor = "multi_thread")]
    async fn each_is_used_once() {
        let dir = tempfile::tempdir().unwrap();
        let locks = [1, 2].map(|key| Some(Arc::new(Lock::new(key))));
        let ([ann, bob], id) = sent(dir.path(), locks).await;
        ann.with(&id, |t| t.rec.packs.push("lock".into()));
        ann.agree_anew(bob.peer_id());
        let chain = ann.chain(&id).await.unwrap();
        let names: Vec<_> = chain.iter().map(|c| c.name()).collect();
        assert_eq!(names, ["lock", ZSTD]);
    }

    /// Makes every piece as long as that.
    struct Makes(usize);

    #[async_trait]
    impl Changer for Makes {
        fn name(&self) -> &str {
            "makes"
        }
        fn does(&self) -> Does {
            Does {
                pack: true,
                ..Does::default()
            }
        }
        async fn pack(&self, _: &Piece, _: &[u8]) -> Result<Option<Vec<u8>>> {
            Ok(Some(vec![7; self.0]))
        }
    }

    /// What goes out can be unpacked, whatever the others make of it before it's compressed.
    #[tokio::test]
    async fn what_is_packed_can_be_unpacked() {
        let piece = Piece {
            id: TransferId([1; 16]),
            file: 0,
            index: 0,
            name: "a".into(),
        };
        let pack = async |long| {
            let chain: Vec<Arc<dyn Changer>> = vec![Arc::new(Makes(long)), Arc::new(Zstd)];
            pack(&chain, &piece, vec![7; 9], true).await
        };
        let (data, by) = pack(MAX_PACKED).await.unwrap();
        assert_eq!(by, ["makes", ZSTD]);
        let before = Zstd.unpack(&piece, &data).await.unwrap();
        assert_eq!(before.len(), MAX_PACKED);
        assert!(pack(MAX_PACKED + 1).await.is_err());
    }
}
