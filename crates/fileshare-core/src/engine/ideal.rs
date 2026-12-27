//! Two devices and one transfer, in every state they can get into.
//!
//! The devices are real [`Node`]s. The test is the network between them, the
//! users, and time: it delivers each message or loses it, presses the buttons,
//! and restarts them, in every order. Out of that comes a graph of all states,
//! and [`check`] says what should be so in them, whatever the engine does.

use super::*;
use crate::{manifest::Part, store::PendingSend};
use std::{collections::BTreeMap, sync::atomic::AtomicU8};

mod liar;
mod shared;

// ---------------------------------------------------------------------------
// What isn't the engine
// ---------------------------------------------------------------------------

/// What's on a device's disk, and survives a crash.
#[derive(Default, Clone)]
struct Saved {
    transfers: BTreeMap<TransferId, (Option<TransferRecord>, Option<SignedManifest>)>,
    chunks: BTreeMap<(TransferId, u32), Chunks>,
    bitmaps: BTreeMap<(TransferId, u32), Bitmap>,
    peers: Vec<PeerEntry>,
    sending: BTreeMap<TransferId, PendingSend>,
    ended: Vec<TransferId>,
    closed: Vec<Partial>,
    drives: Vec<(PathBuf, bool)>,
    /// Nothing more can be saved.
    full: bool,
}

#[derive(Default, Clone)]
struct MemStore(Arc<Mutex<Saved>>, Dies, Arc<Hangs>, Arc<AtomicU64>);

/// A disk that does nothing while this is locked, and whether it's waited for.
#[derive(Default)]
struct Hangs(Mutex<()>, std::sync::atomic::AtomicBool);

impl Saved {
    /// It had to do with this one before, or its first Hello would be written
    /// down.
    fn of(who: &Identity) -> Self {
        let mut saved = Self::default();
        saved.peers.push(PeerEntry {
            peer: Some(who.peer_id()),
            cuts: true,
            ..Default::default()
        });
        saved
    }
}

/// How they send: each file in a part of its own, and small chunks in one message.
#[derive(Clone, Copy, Debug, Default)]
struct Sends {
    parts: bool,
    together: bool,
    /// What has happened already. What's far from the start isn't come across
    /// for a long time otherwise.
    after: &'static [Do],
}

impl std::convert::From<bool> for Sends {
    fn from(parts: bool) -> Self {
        Self {
            parts,
            ..Default::default()
        }
    }
}

/// When its device dies, if it's about to: 1 is before its next write to disk,
/// 2 right after that, 3 before the one that follows, and so on.
#[derive(Default, Clone)]
struct Dies(Arc<AtomicU8>);

impl Dies {
    fn now(&self) {
        let left = self.0.load(Ordering::Relaxed);
        self.0.store(left.saturating_sub(1), Ordering::Relaxed);
        if left == 1 {
            std::panic::resume_unwind(Box::new("dead"));
        }
    }
}

impl MemStore {
    fn write(&self, what: impl FnOnce(&mut Saved)) -> Result<()> {
        let full = self.0.lock().unwrap().full;
        if full {
            return Err(std::io::Error::from(std::io::ErrorKind::StorageFull).into());
        }
        self.free(what)
    }

    /// That's also possible when it's full.
    fn free(&self, what: impl FnOnce(&mut Saved)) -> Result<()> {
        self.3.fetch_add(1, Ordering::Relaxed);
        self.1.now();
        what(&mut self.0.lock().unwrap());
        self.1.now();
        Ok(())
    }
}

impl StateStore for MemStore {
    fn save_transfer(&self, rec: &TransferRecord) -> Result<()> {
        self.write(|s| s.transfers.entry(rec.id).or_default().0 = Some(rec.clone()))
    }
    fn save_manifest(&self, id: &TransferId, m: &SignedManifest) -> Result<()> {
        self.write(|s| s.transfers.entry(*id).or_default().1 = Some(m.clone()))
    }
    fn load_all(&self) -> Result<Vec<(TransferRecord, SignedManifest)>> {
        let all = self.0.lock().unwrap().transfers.clone();
        Ok(all.into_values().filter_map(|(r, m)| r.zip(m)).collect())
    }
    fn save_chunks(&self, id: &TransferId, file: u32, chunks: &Chunks) -> Result<()> {
        self.2 .1.store(true, Ordering::Relaxed);
        drop(self.2 .0.lock());
        self.write(|s| _ = s.chunks.insert((*id, file), chunks.clone()))
    }
    fn save_all_chunks(&self, id: &TransferId, files: &[Arc<Chunks>]) -> Result<()> {
        // They can be large.
        disk::waits();
        let mut all = (0..).zip(files);
        all.try_for_each(|(file, chunks)| self.save_chunks(id, file, chunks))
    }
    fn load_chunks(&self, id: &TransferId, file: u32) -> Result<Option<Chunks>> {
        Ok(self.0.lock().unwrap().chunks.get(&(*id, file)).cloned())
    }
    fn save_bitmap(&self, id: &TransferId, file: u32, bm: &Bitmap) -> Result<()> {
        self.2 .1.store(true, Ordering::Relaxed);
        drop(self.2 .0.lock());
        self.write(|s| _ = s.bitmaps.insert((*id, file), bm.clone()))
    }
    fn load_bitmap(&self, id: &TransferId, file: u32, len: u64) -> Result<Option<Bitmap>> {
        let there = self.0.lock().unwrap().bitmaps.get(&(*id, file)).cloned();
        there.filter(|b| b.len() == len).map(Ok).transpose()
    }
    fn delete_transfer(&self, id: &TransferId) -> Result<()> {
        self.free(|s| {
            s.transfers.remove(id);
            s.chunks.retain(|(t, _), _| t != id);
            s.bitmaps.retain(|(t, _), _| t != id);
        })
    }
    fn save_peers(&self, peers: &[PeerEntry]) -> Result<()> {
        self.write(|s| s.peers = peers.to_vec())
    }
    fn load_peers(&self) -> Result<Vec<PeerEntry>> {
        Ok(self.0.lock().unwrap().peers.clone())
    }
    fn save_pending_send(&self, p: &PendingSend) -> Result<()> {
        self.write(|s| _ = s.sending.insert(p.id, p.clone()))
    }
    fn load_pending_sends(&self) -> Result<Vec<PendingSend>> {
        Ok(self.0.lock().unwrap().sending.values().cloned().collect())
    }
    fn delete_pending_send(&self, id: &TransferId) -> Result<()> {
        self.free(|s| _ = s.sending.remove(id))
    }
    fn save_ended(&self, id: &TransferId) -> Result<()> {
        self.write(|s| s.ended.push(*id))
    }
    fn load_ended(&self) -> Result<Vec<TransferId>> {
        Ok(self.0.lock().unwrap().ended.clone())
    }
    fn save_drives(&self, all: &[(PathBuf, bool)]) -> Result<()> {
        self.write(|s| s.drives = all.to_vec())
    }
    fn load_drives(&self) -> Result<Vec<(PathBuf, bool)>> {
        Ok(self.0.lock().unwrap().drives.clone())
    }
    fn close(&self, all: Option<&[Partial]>) {
        self.0.lock().unwrap().closed = all.unwrap_or_default().to_vec();
    }
    fn reopen(&self) -> Vec<Partial> {
        std::mem::take(&mut self.0.lock().unwrap().closed)
    }
}

/// A connection, as one of the two devices has it.
struct End {
    ctx: SessCtx,
    ctl: mpsc::UnboundedReceiver<(Msg, Option<Due>)>,
    /// Said, and not there yet.
    said: VecDeque<Msg>,
}

struct Device {
    id: Identity,
    /// Each file is a part of its own.
    sends: Sends,
    dir: PathBuf,
    store: MemStore,
    node: Node,
    app: App,
    /// By connection.
    ends: [Option<End>; 2],
    /// Its disk takes its time.
    slow: bool,
    /// It died, and hasn't started again yet.
    off: bool,
}

/// An app that shows its user the transfers, as it was told of them.
struct App {
    told: broadcast::Receiver<Event>,
    shows: BTreeMap<TransferId, TransferSummary>,
}

/// How far what it shows is from what's so.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Shows {
    Right,
    /// It doesn't know how much is there by now, or what waits.
    Late,
    Wrong,
}

impl App {
    fn open(node: &Node) -> Self {
        let told = node.subscribe();
        let shows = node.transfers().into_iter().map(|t| (t.id, t)).collect();
        Self { told, shows }
    }

    /// Do what the apps do with what they're told.
    fn listen(&mut self, node: &Node) {
        let mut last = 0;
        while let Ok(e) = self.told.try_recv() {
            let as_of = match &e {
                Event::OfferReceived { transfer } | Event::TransferUpdated { transfer } => {
                    transfer.as_of
                }
                Event::TransferRemoved { as_of, .. } => *as_of,
                _ => last,
            };
            assert!(
                as_of >= last,
                "told of something older after something newer"
            );
            last = as_of;
            match e {
                Event::OfferReceived { transfer } | Event::TransferUpdated { transfer } => {
                    self.shows.insert(transfer.id, transfer);
                }
                Event::TransferRemoved { id, .. } => _ = self.shows.remove(&id),
                Event::Hashing { id, hashing } => {
                    if let Some(t) = self.shows.get_mut(&id) {
                        t.hashed(hashing);
                    }
                }
                Event::Progress { id, .. } | Event::FileCompleted { id, .. } => {
                    if let (Some(t), true) = (node.transfer(&id), self.shows.contains_key(&id)) {
                        self.shows.insert(id, t);
                    }
                }
                _ => {}
            }
        }
    }

    fn compare(&self, node: &Node) -> (Shows, String) {
        let is = node.transfers().into_iter();
        let all = |all: Vec<TransferSummary>, late: bool| {
            let words = all.into_iter().map(|mut t| {
                t.paths.clear();
                t.as_of = 0;
                if !late {
                    t.checking_progress = None;
                    t.bytes_done = 0;
                    for f in &mut t.files {
                        (f.bytes_done, f.waits) = (0, None);
                    }
                    if let Some(s) = &mut t.shared {
                        s.here = 0;
                    }
                }
                format!("{t:?}")
            });
            words.collect::<Vec<_>>()
        };
        let is: Vec<_> = BTreeMap::from_iter(is.map(|t| (t.id, t)))
            .into_values()
            .collect();
        let shows: Vec<_> = self.shows.values().cloned().collect();
        let differ = |late| all(is.clone(), late) != all(shows.clone(), late);
        let how = match (differ(false), differ(true)) {
            (true, _) => Shows::Wrong,
            (_, true) => Shows::Late,
            _ => return (Shows::Right, String::new()),
        };
        // In words that are the same for the same state of another world.
        let words = shows.iter().map(|t| {
            let files = t.files.iter();
            let files = files.map(|f| (f.accepted, f.complete, f.bytes_done, &f.failed, &f.waits));
            format!(
                "{how:?} {:?} {} {} {} {:?} {:?} {} {} {:?} {:?}",
                t.status,
                t.checking,
                t.paused_local,
                t.paused_remote,
                t.remote_pause,
                t.paused_reason,
                t.waiting_for_unmetered,
                t.bytes_done,
                files.collect::<Vec<_>>(),
                t.shared.map(|s| s.here),
            )
        });
        let words: Vec<_> = words.collect();
        (how, format!(" the app shows {words:?}"))
    }
}

/// Which of the two: who sends the files, or who gets them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Who {
    From,
    To,
}
use Who::*;

impl Who {
    fn other(self) -> Self {
        match self {
            From => To,
            To => From,
        }
    }
}

/// What can happen.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Do {
    /// The next message of this one on this connection arrives.
    Hear(usize, Who),
    /// The connection breaks, with all that's on the way.
    Lose(usize),
    Join(usize),
    /// Nothing happens for a long time.
    Wait,
    Accept,
    /// Only the last of two files.
    AcceptLast,
    Reject,
    /// The receiver doesn't want the first file after all, or does again.
    Skip,
    Pause(Who),
    Resume(Who),
    Cancel(Who),
    Retry(Who),
    Remove(Who),
    /// It ends without warning and starts again.
    Crash(Who),
    /// It ends properly and starts again. Someone may have changed what it has
    /// of the files meanwhile.
    Quit(Who),
    /// The receiver's disk does this one of the things it was to do. When that
    /// has got to this place, something else happens.
    During(usize, usize, &'static Do),
    /// It ends without warning, and only starts again once that's asked for.
    Off(Who),
    On(Who),
    /// Its computer has no power any more: what the disk hadn't been asked to
    /// keep is lost. Then it starts again. With this, it dies like that too.
    PowerCut(Who),
    /// It ends properly, only then the power is cut, and it starts again.
    TurnOff(Who),
    /// The receiver's disk can't write any more, also what it was given since
    /// it was last asked to keep it. Or it can again.
    DiskFails,
    /// It loses what's in the next file that it's to write, and only says so to who
    /// has it do that. Or it won't.
    DiskDrops,
    /// It's on mobile data now, or no longer, and waits for something better.
    Metered(Who),
    /// The last file to send disappears, or is back.
    File,
    /// All of them do.
    Files,
    /// The first one does, for good.
    First,
    /// The sender waits for the last one, and there's another now that's called
    /// the same.
    Another,
    /// The drive they're on is removed, or is back.
    Drive,
    /// The same, but there's an empty folder where it was.
    Share,
    /// The one that they're received on is pulled out, or is back.
    Unplug,
    /// The same, but there's an empty folder where it was.
    Unmount,
    /// Nothing more fits on the receiver's disk, or it does again.
    DiskFull,
    /// The last file can't be read any more, as nobody but its owner may. Or it
    /// can again.
    Lock,
    /// Reading it gives an error that may be about any of them. Or no more.
    Broken,
    /// It can't be saved at the receiver, as its name is too long. Or it can.
    Bar,
    /// Someone deletes the folder with what hasn't got its place yet, or only
    /// one of the files in it.
    Swept(bool),
    /// The receiver's user takes the first file that's in its place elsewhere.
    Taken,
    /// The sender loses all it has noted: FileShare is installed anew there.
    Forget,
    /// The sender has got the next part ready.
    Prepare,
    /// The receiver looks into its mailbox, where the sender left all of it.
    Mail,
    /// The receiver's disk is done with one of the things it was to do. Only
    /// if this is looked at it takes its time, and does them in any order.
    Disk(usize),
    /// The sender's next message arrives in the middle of something, and the
    /// receiver's disk does all that comes of it.
    Heard,
}

impl Do {
    /// What it's about, if it's in the middle of something.
    fn itself(self) -> Self {
        match self {
            Do::During(.., what) => *what,
            what => what,
        }
    }

    /// Whose user does it, if one does.
    fn by(self) -> Option<Who> {
        Some(match self {
            Do::Hear(_, who) => who.other(),
            Do::Accept | Do::AcceptLast | Do::Reject | Do::Skip | Do::DiskFull => To,
            Do::Pause(who) | Do::Resume(who) | Do::Cancel(who) => who,
            Do::Retry(who) | Do::Remove(who) | Do::Metered(who) => who,
            _ => return None,
        })
    }
}

/// Something that happens, and which device dies meanwhile, and when, as in
/// [`Dies`]. If it doesn't write that much, it doesn't.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Step(Do, Option<(Who, u8)>);

impl std::fmt::Debug for Step {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        self.0.fmt(f)?;
        match self.1 {
            None => Ok(()),
            Some((who, when)) => write!(f, " †{who:?} {when}"),
        }
    }
}

struct World {
    rt: tokio::runtime::Runtime,
    id: TransferId,
    first: Saved,
    /// All of it, as the sender leaves it in a mailbox.
    boxed: Vec<u8>,
    dir: PathBuf,
    from: Device,
    to: Device,
    /// They can have a second connection, once. Whether it's still to come.
    two: bool,
    second: bool,
    /// The receiver's disk takes its time.
    slow: bool,
    /// It can fail, or lose its power.
    fails: bool,
    /// What dies loses its power.
    cuts: bool,
    /// Someone may delete what it's receiving.
    swept: bool,
    /// They're received on a drive, which is there at the start.
    drive: bool,
    /// The one that's sent from can leave an empty folder.
    share: bool,
    /// Devices that die stay off for a while.
    off: bool,
    /// How long the files are.
    sizes: Vec<usize>,
    /// Each is a part of its own.
    sends: Sends,
    /// Nobody gives up on a file before its user says so.
    sound: bool,
    /// Only the last file is in trouble, and whether that may be so at the
    /// receiver.
    one: bool,
    bars: bool,
    got: Got,
    /// How many files were there when something happened in the middle of
    /// something else.
    there: Arc<Mutex<Option<usize>>>,
    /// What the receiver asked its user in the middle of the last step.
    amid: Arc<Mutex<Vec<TransferId>>>,
    ghost: Ghost,
    /// What's looked at.
    what: Vec<Do>,
    /// All that happened in it.
    did: Vec<Step>,
}

/// What the users did and saw, for the ideal to go by.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
struct Ghost {
    /// They were asked.
    asked: bool,
    /// How many files they wanted.
    yes: usize,
    /// Who said no, or that they've had enough, while it was still going.
    no: Option<Who>,
    /// Who took it off their list.
    removed: (bool, bool),
    /// The receiver had all it could get.
    done: bool,
    /// The files that were there when `To` said no.
    then: Option<(usize, usize)>,
    /// Nothing's wrong with the receiver's disk, and the user has seen to it
    /// if there was.
    fine: bool,
    /// The receiver died with something there was no room to note.
    lost: bool,
    /// The sender knows nothing of it any more.
    forgot: bool,
    /// The user went on without a drive. If it's back, what was there may be
    /// there twice.
    without: bool,
    /// They just did, or gave up something else, and the disk is still at what
    /// came before that.
    leaves: bool,
    /// A part of it was deleted before.
    once: bool,
    /// Who was told of files that can't be read or saved wants to go on without
    /// them.
    anyway: bool,
}

impl Ghost {
    fn new() -> Self {
        Self {
            fine: true,
            ..Self::default()
        }
    }
}

/// Time stands still in it, except where the test lets it pass.
fn runtime() -> tokio::runtime::Runtime {
    let mut rt = tokio::runtime::Builder::new_current_thread();
    rt.enable_all().start_paused(true).build().unwrap()
}

/// A day ahead of the real time: a device that starts again gets a new one,
/// whose clock is behind and can be set to what it was here.
fn ahead() -> tokio::runtime::Runtime {
    let rt = runtime();
    rt.block_on(tokio::time::advance(24 * LONG));
    rt
}

/// All it was still doing dies with it.
fn start_over(rt: &mut tokio::runtime::Runtime) -> tokio::runtime::Handle {
    let now = {
        let _in = rt.enter();
        Instant::now()
    };
    std::mem::replace(rt, runtime()).shutdown_background();
    // It's later there, not earlier, and it takes a moment.
    let _in = rt.enter();
    let late = now.saturating_duration_since(Instant::now());
    rt.block_on(tokio::time::advance(late + Duration::from_millis(1)));
    rt.handle().clone()
}

const LONG: Duration = Duration::from_secs(3600);

/// At most as many places as this are in what the disk does at once.
const PLACES: usize = 12;

/// What can happen in the middle of that.
const AMID: &[Do] = &[
    Do::Disk(0),
    Do::Disk(1),
    Do::Disk(2),
    Do::Disk(3),
    Do::Disk(4),
    Do::Disk(5),
    Do::Hear(0, From),
    Do::Heard,
    Do::Lose(0),
    Do::Pause(To),
    Do::Resume(To),
    Do::Cancel(To),
    Do::Remove(To),
    Do::Quit(To),
];

/// Where received files can be; the last is a drive that isn't there.
const PLACES_OF_FILES: [&str; 3] = ["taken", "got", "away"];

/// What was received.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Got {
    /// Files that are there as they were sent.
    files: usize,
    /// Something else is there.
    wrong: bool,
    /// Parts of files are there.
    partial: bool,
}

fn work(node: &Node, n: usize) -> bool {
    let next = node.inner.apart.lock().unwrap().as_mut().unwrap().remove(n);
    next.map(|(_, what)| what(node)).is_some()
}

/// `what`, and then all that comes of it, before anything else.
fn whole(node: &Node, what: impl FnOnce()) {
    let later = || node.inner.apart.lock().unwrap();
    let rest = later().replace(Default::default());
    what();
    while later().as_ref().is_some_and(|all| !all.is_empty()) {
        work(node, 0);
    }
    *later() = rest;
}

/// The transfers that wait for their user's answer.
fn asks(node: &Node) -> Vec<TransferId> {
    let st = node.inner.st.lock().unwrap();
    let asks = st.transfers.values().filter(|t| {
        let paused = t.rec.paused_local && t.rec.paused_reason.is_some();
        // Or it's still looking whether it's so.
        let looks = t.folder == Folder::New || t.resumes;
        let waits = looks || t.rec.paused_reason == Some(t.is_away());
        t.rec.role == Role::Receiver && paused && !waits
    });
    asks.map(|t| t.rec.id).collect()
}

fn got(at: &Path, dirs: &[&str], sent: &[usize], without: bool) -> Got {
    let mut got = Got::default();
    let sent: Vec<_> = sent
        .iter()
        .enumerate()
        .map(|(f, n)| content(f, *n))
        .collect();
    let mut here = vec![false; sent.len()];
    let mut twice = vec![false; sent.len()];
    for &dir in dirs {
        // It may be on both drives.
        if dir == "away" {
            twice.fill(false);
        }
        for entry in std::fs::read_dir(at.join(dir)).into_iter().flatten() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                got.partial |= dir == "got";
                continue;
            }
            let is = std::fs::read(path).unwrap();
            // None of them twice, unless the user went on without the drive.
            match (0..sent.len()).find(|&n| (without || !twice[n]) && sent[n] == is) {
                Some(n) => {
                    twice[n] = true;
                    here[n] = true;
                }
                None => got.wrong = true,
            }
        }
    }
    got.files = here.into_iter().filter(|h| *h).count();
    got
}

/// What a user may ask for, if it's not too late.
fn ask(node: &Node, id: TransferId, what: Do) -> Result<()> {
    match what {
        Do::Pause(_) => node.pause(id),
        Do::Resume(_) => node.resume(id),
        Do::Cancel(_) => node.cancel(id, "enough"),
        Do::Retry(_) => node.retry(id),
        Do::Remove(_) => node.remove(id),
        _ => unreachable!(),
    }
}

/// A file to send, that always says that it's equally old.
fn put(at: &Path, what: Vec<u8>) {
    std::fs::write(at, what).unwrap();
    let file = std::fs::File::options().write(true).open(at).unwrap();
    let then = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    file.set_modified(then).unwrap();
}

/// No two chunks of these are the same, unless they're as long as a `TWIN`.
fn content(file: usize, size: usize) -> Vec<u8> {
    if [TWIN, TWINS].contains(&size) {
        return vec![7; size];
    }
    let n = |i: usize| (i / 65536 + i / 256 + i + 100 * file) as u8;
    (0..size).map(n).collect()
}

impl Device {
    fn start(id: &Identity, sends: Sends, dir: &Path, store: &MemStore) -> Node {
        let mut cfg = NodeConfig::new(dir.join("state"), dir.join("got"));
        cfg.cut = How::Each(manifest::MIN_CHUNK_SIZE);
        cfg.pause_on_metered = true;
        if sends.parts {
            cfg.part_list = 0;
        }
        // Or it'd never be seen what happens between two chunks.
        if !sends.together {
            cfg.together = 1;
        }
        let builder = NodeBuilder::new(id.clone(), cfg)
            .store(Arc::new(store.clone()))
            .changers(Arc::default());
        let node = builder.build().unwrap();
        *node.inner.apart.lock().unwrap() = Some(VecDeque::new());
        node
    }

    /// Do the `n`th of what it does apart from everything else.
    fn work(&self, n: usize) -> bool {
        self.store.3.fetch_add(1, Ordering::Relaxed);
        work(&self.node, n)
    }

    /// What of that is still to be done.
    fn busy(&self) -> Vec<String> {
        if self.off {
            return Vec::new();
        }
        let later = self.node.inner.apart.lock().unwrap();
        let later = later.as_ref().unwrap().iter();
        later.map(|(name, _)| name.clone()).collect()
    }

    fn new(id: &Identity, sends: impl Into<Sends>, dir: PathBuf, mut saved: Saved) -> Self {
        let sends = sends.into();
        // It has sent and received before.
        let drives = Drives::new(std::mem::take(&mut saved.drives), None);
        drives.note(&dir);
        drives.note(&dir.join("got"));
        saved.drives = drives.all();
        let store = MemStore(
            Arc::new(Mutex::new(saved)),
            Dies::default(),
            Arc::default(),
            Arc::default(),
        );
        let node = Self::start(id, sends, &dir, &store);
        Self {
            id: id.clone(),
            sends,
            app: App::open(&node),
            node,
            dir,
            store,
            ends: [None, None],
            slow: false,
            off: false,
        }
    }

    fn join(&mut self, link: usize, peer: PeerId) {
        let (ctl, ctl_rx) = Ctl::new();
        let asked = Arc::<Asked>::default();
        let feats = Arc::<Feats>::default();
        let ctx = SessCtx {
            peer,
            sid: link as u64,
            ctl: ctl.clone(),
            asked: asked.clone(),
            feats: feats.clone(),
            probe_ack: Arc::default(),
        };
        let sess = Sess {
            since: Instant::now(),
            id: link as u64,
            ctl,
            info: LinkInfo {
                transport: "test".into(),
                remote: String::new(),
                relayed: false,
                via: None,
            },
            close: watch::channel(false).0,
            asked,
            feats,
            probe_ack: Arc::default(),
            taken: Arc::default(),
            speed: Arc::default(),
            used: Instant::now(),
        };
        let mut st = self.node.inner.st.lock().unwrap();
        st.sessions.entry(peer).or_default().push(sess);
        st.peers.entry(peer).or_insert_with(|| PeerEntry {
            peer: Some(peer),
            added: Some(true),
            ..Default::default()
        });
        drop(st);
        self.node.on_session_up(&ctx);
        self.ends[link] = Some(End {
            ctx,
            ctl: ctl_rx,
            said: VecDeque::new(),
        });
    }

    fn lose(&mut self, link: usize) {
        if let Some(end) = self.ends[link].take() {
            self.node
                .on_session_down(end.ctx.peer, end.ctx.sid, "lost".into(), true);
        }
    }

    /// Do what it does by itself at once, and see what it said.
    fn settle(&mut self) {
        if self.off {
            return;
        }
        for n in 0.. {
            if self.slow || !self.work(0) {
                break;
            }
            assert!(n < 1000, "it never ends: {:?}", self.busy());
        }
        for end in self.ends.iter_mut().flatten() {
            while let Ok(req) = end.ctx.asked.next(|_| Duration::ZERO) {
                let (peer, asked) = (end.ctx.peer, &end.ctx.asked);
                let served = self.node.serve(peer, req, &end.ctx.feats, asked);
                let served = futures::FutureExt::now_or_never(served).expect("nothing to wait for");
                let chunks = served.chunks.map(|(m, _)| m);
                served.said.into_iter().chain(chunks).for_each(|m| {
                    end.ctx.ctl.send(m);
                });
            }
            let mut said = Vec::new();
            while let Ok((m, _)) = end.ctl.try_recv() {
                let there = Msg::decode(&m.clone().encode().unwrap()).unwrap();
                assert_eq!(there, m);
                said.push(m);
            }
            // Which file it asks for first is up to chance.
            let asks = |m: &Msg| match m {
                Msg::Request { file, .. } | Msg::GetChunkMap { file, .. } => Some(*file),
                _ => None,
            };
            for run in said.chunk_by_mut(|a, b| asks(a).is_some() && asks(b).is_some()) {
                run.sort_by_key(asks);
            }
            end.said.extend(said);
        }
        if !self.slow && self.work(0) {
            return self.settle();
        }
        self.app.listen(&self.node);
        let st = self.node.inner.st.lock().unwrap();
        // How fast one was before doesn't matter here.
        for s in st.sessions.values().flatten() {
            *s.speed.lock().unwrap() = Default::default();
        }
        // With thousands of files, saving each would take minutes.
        for t in st.transfers.values() {
            let mut files = t.files.iter().zip(&t.rec.finished);
            let saves = files
                .any(|(f, at)| at.is_some() && f.as_ref().is_some_and(|f| !f.fresh.is_empty()));
            assert!(!saves, "there's more to save of a file that's in its place");
            let known = t.open.as_ref().is_none_or(|open| *open == t.to_get());
            assert!(known, "it looks for the wrong files");
        }
    }

    /// A chunk counts as here, but something else is in its place.
    fn lacks(&self, id: &TransferId) -> bool {
        let st = self.node.inner.st.lock().unwrap();
        let t = st.transfers.get(id).filter(|_| !self.off);
        t.is_some_and(|t| {
            let mut files = t.files.iter().enumerate();
            files.any(|(f, file)| {
                let there = t.part_path(f as u32).and_then(|at| std::fs::read(at).ok());
                let (Some(file), Some(there)) = (file, there) else {
                    return false;
                };
                let mut here = file.bitmap.ones();
                here.any(|n| {
                    t.span(f, n).is_some_and(|s| {
                        let is = there.get(s.at as usize..s.at as usize + s.len as usize);
                        is.is_none_or(|is| manifest::chunk_hash(is) != s.hash)
                    })
                })
            })
        })
    }

    fn has_first(&self, sent: &[usize]) -> bool {
        let first = std::fs::read(self.dir.join("got/0"));
        first.is_ok_and(|is| is == content(0, sent[0]))
    }

    /// What's in the folder for received files, when these were `sent`.
    fn got(&self, sent: &[usize], without: bool) -> Got {
        got(&self.dir, &PLACES_OF_FILES, sent, without)
    }

    /// Forget what makes no difference any more.
    fn tidy(&self) {
        disk::tidy(&self.dir);
        // How often it was lost doesn't matter then. One that died with it in
        // its hands is about to start again.
        let st = self.busy().is_empty().then(|| self.node.inner.st.lock());
        if let Some(Ok(mut st)) = st {
            let files = st.transfers.values_mut().flat_map(|t| &mut t.files);
            files.flatten().for_each(|f| f.lost = 0);
        }
    }

    /// All that decides what it does next, in words.
    fn state(&self, id: &TransferId) -> String {
        if self.off {
            return " off".to_owned() + &self.saved(id);
        }
        let mut out = self.about(id);
        let st = self.node.inner.st.lock().unwrap();
        let over = st.over.values().flatten().map(|over| nth(id, over));
        let mut over: Vec<_> = over.collect();
        over.sort();
        over.dedup();
        let mut links: Vec<_> = st.sessions.values().flatten().map(|s| s.id).collect();
        links.sort();
        let ready = |p: &Prep| p.ready.as_ref().map(|r| r.rec.failed.clone());
        let ready: Vec<_> = st.preparing.values().map(ready).collect();
        let mail = self.node.sealed_path(id).exists();
        let mail = (mail, st.ended.contains(id));
        out += &format!(" over {over:?} links {links:?} next {ready:?} mail {mail:?}");
        // Whose they are too: one for the last part does nothing to the next.
        let mut busy = format!(" busy {:?} left {:?}", self.busy(), st.left);
        for n in 0..4 {
            busy = busy.replace(&Part::id(*id, n).to_string(), &n.to_string());
        }
        out += &busy;
        let cuts = st.peers.values().filter(|p| !p.cuts).count();
        let saved = self.store.0.lock().unwrap();
        out += &format!(
            " new {cuts} {}",
            saved.peers.iter().filter(|p| !p.cuts).count()
        );
        drop(saved);
        if self.node.inner.policy.metered() {
            out += " metered";
        }
        drop(st);
        out + &self.app.compare(&self.node).1
    }

    /// By name, so that none is forgotten: two states that aren't the same would
    /// be taken for one.
    fn rec(r: &TransferRecord) -> String {
        let TransferRecord {
            id: _,
            role: _,
            peer: _,
            // Where all that is stays the same.
            sources: _,
            dest_dir,
            created_at: _,
            updated_at: _,
            status,
            paused_local,
            paused_remote,
            remote_pause,
            accepted,
            finished,
            failed,
            notify_pending,
            removed,
            paused_reason,
            // Only the speed.
            rate_limit: _,
            allow_metered,
            priority,
            // Modules have their own.
            modules: _,
            made: _,
            owed: _,
            there,
            staged,
            unplaced,
            went_on,
            asked,
            // As it was from the start.
            picked: _,
            drives,
            lost,
            away,
            before,
            next,
        } = r;
        let finished = finished.iter().map(|at| at.as_ref()?.file_name());
        let finished: Vec<_> = finished.collect();
        let next = next.as_ref().map(|n| n.part.as_ref().map(|n| n.part.nth));
        let mut out = format!(
            "{status:?} pause {paused_local} {paused_remote} {remote_pause:?} {paused_reason:?} accepted {accepted:?} {priority:?} finished {finished:?} failed {failed:?} owes {notify_pending} removed {removed} {before:?} {next:?} {}",
            dest_dir.is_some()
        );
        for (is, what) in [
            (*there, " there"),
            (*allow_metered, " anywhere"),
            (*went_on, " went on"),
            (*asked, " asked"),
        ] {
            out += if is { what } else { "" };
        }
        out += &staged.map_or(String::new(), |s| format!(" staged {s}"));
        out += &format!(" waits for {drives:?} {lost:?} {away:?}");
        if !unplaced.is_empty() {
            out += &format!(" unplaced {unplaced:?}");
        }
        out
    }

    /// The part of it that's about one transfer.
    fn about(&self, id: &TransferId) -> String {
        let mut out = String::new();
        let st = self.node.inner.st.lock().unwrap();
        for t in st.transfers.values().filter(|t| t.shown() == *id) {
            let part = nth(id, &t.rec.id);
            out += &format!("{part:?} {}", self.all_of(t));
        }
        drop(st);
        out + &self.saved(id)
    }

    /// All that there is of a transfer in memory, as [`Self::rec`].
    fn all_of(&self, t: &Transfer) -> String {
        let Transfer {
            rec,
            // They don't change.
            manifest: _,
            signed: _,
            digest: _,
            place: _,
            // As they're saved.
            chunks,
            // Only the speed, or for people to read.
            zstats: _,
            bucket: _,
            turn: _,
            had: _,
            wire_bytes: _,
            raw_bytes: _,
            deduped: _,
            dedup_bytes: _,
            looked: _,
            // Modules have their own.
            chain: _,
            anew: _,
            agreeing: _,
            begun: _,
            begins: _,
            handing: _,
            handed: _,
            // It goes on from where `rec.next` says.
            walk: _,
            files,
            sent,
            bad,
            ready,
            finished_at: _,
            unsettled,
            aside,
            settled_at: _,
            open,
            seek,
            kept,
            acked,
            peer_acks,
            unreported,
            have_at,
            far,
            copies,
            inflight,
            // Only with limits.
            stalls: _,
            writing,
            line,
            hash_inflight,
            late_lists,
            last_progress,
            untold,
            others_wait,
            pause_reassert,
            held,
            checking,
            anyway,
            told_unread,
            away,
            cut,
            check_progress,
            // Only how soon.
            look_next: _,
            // Only while its user tries it once more.
            again: _,
            later,
            unsaved,
            keeping,
            finishing,
            moving,
            folder,
            tried,
            resumes,
            staging,
            copying,
            stale,
            save_at,
            swarm,
        } = t;
        if let Some(open) = open {
            let all = t.to_get();
            let some = all.iter().filter(|f| !open.contains(f));
            let some: Vec<_> = some.filter(|f| t.files[**f as usize].is_some()).collect();
            assert!(some.is_empty(), "nobody would ask for {some:?}");
        }
        fn sorted<T: Ord>(all: impl IntoIterator<Item = T>) -> Vec<T> {
            Vec::from_iter(std::collections::BTreeSet::from_iter(all))
        }
        let bits = |b: &Option<Bitmap>| b.as_ref().map(|b| b.ones().collect::<Vec<_>>());
        let is = |b: &std::sync::atomic::AtomicBool| b.load(Ordering::SeqCst);
        let Staging {
            over,
            made,
            there,
            drives,
            volume,
        } = &**staging;
        let last = volume.lock().unwrap().upgrade();
        let says = |v: Option<Arc<Volume>>| {
            let is_last = |v: &Arc<Volume>| last.as_ref().is_some_and(|last| Arc::ptr_eq(last, v));
            v.map(|v| (v.state(), is_last(&v)))
        };
        let mut out = Self::rec(rec);
        out += &swarm.as_ref().map_or(String::new(), |s| s.words());
        out += &format!(" drives {:?}", drives.all());
        let with = check_progress.as_ref().map(|(with, ..)| Arc::as_ptr(with));
        let anyway = (anyway, told_unread, away, save_at.is_some());
        out += &format!(" checks {with:?} {anyway:?} writes {:?}", sorted(writing));
        for came in &line.waits {
            out += &format!(" waits {:?} {:?}", came.from, came.expected);
        }
        if later.is_some() {
            out += if t.prepares() { " later due" } else { " later" };
        }
        if *aside != Default::default() {
            out += &format!(" aside {aside:?}");
        }
        if !seek.is_empty() || !kept.is_empty() || far.is_some() || *bad > 0 || !cut.is_empty() {
            out += &format!(" {seek:?} {:?} {far:?} {bad} {cut:?}", sorted(kept));
        }
        let inflight = sorted(inflight.iter().map(|(at, c)| (at, c.sess)));
        out += &format!(
            " ready {ready} {} new {unsaved:?} copy {copies:?} {keeping} {finishing} {copying} {moving:?} {folder:?} {:?} held {held} told {} {untold} {others_wait} inflight {inflight:?} {:?} late {late_lists:?} again {} checking {:?} unreported {:?} sent {:?} acks {peer_acks} {:?} unsettled {unsettled:?} {} from {:?}",
            t.finishes_now(),
            (is(made), is(there), is(over), (tried, resumes), stale),
            last_progress.is_some_and(|p| p.elapsed() < TELL_EVERY),
            sorted(hash_inflight.iter().map(|(f, of)| (f, of.1, of.2 == KEPT))),
            pause_reassert.is_some(),
            sorted(checking),
            sorted(unreported),
            sent.iter().map(bits).collect::<Vec<_>>(),
            acked.iter().map(bits).collect::<Vec<_>>(),
            t.settles_now(),
            sorted(have_at.values()),
        );
        for (f, file) in files.iter().enumerate() {
            let Some(file) = file else { continue };
            let RecvFile {
                partial,
                listed,
                bitmap,
                // Each job of the disk notes what it's done with itself.
                noted: _,
                handle,
                fresh,
                // Never enough.
                came: _,
                again,
                volume,
                lost,
                since,
            } = file;
            let volumes = (says(volume.clone()), says(file.volume()));
            let of_open = says(handle.as_ref().and_then(|to| to.volume()));
            let long = unsaved.contains(&(f as u32)) && since.elapsed() > Duration::from_secs(2);
            let known = chunks[f].is_some();
            let open = handle.as_ref().map(|to| (Arc::as_ptr(to), to.state()));
            let ones: Vec<_> = bitmap.ones().collect();
            out += &format!(
                " [{known} {:?} {ones:?} {fresh:?} {again} {volumes:?} {of_open:?} {lost} {long} {open:?}]",
                &manifest::chunk_hash(format!("{partial:?} {listed:?}").as_bytes())[..8]
            );
        }
        out
    }

    /// What there will be of it after a restart.
    fn saved(&self, id: &TransferId) -> String {
        let mut out = String::new();
        let saved = self.store.0.lock().unwrap();
        for (t, (r, m)) in &saved.transfers {
            if let (Some(part), Some(r)) = (nth(id, t), r) {
                let m = m.is_some();
                out += &format!(" | saved {part} {m} {}", Self::rec(r));
            }
        }
        for ((t, f), b) in &saved.bitmaps {
            if let Some(part) = nth(id, t) {
                out += &format!(" {part} {f}:{:?}", b.ones().collect::<Vec<_>>());
            }
        }
        for (t, f) in saved.chunks.keys() {
            out += &nth(id, t).map_or(String::new(), |part| format!(" #{part} {f}"));
        }
        let closed = saved.closed.iter();
        let closed = closed.filter_map(|(t, f, _)| Some((nth(id, t)?, f)));
        out += &format!(" closed {:?}", closed.collect::<Vec<_>>());
        out += &format!(" ended {:?}", saved.ended.contains(id));
        out += &format!(" drives {:?}", saved.drives);
        out
    }

    /// What there is of files that aren't in their place, on a disk that loses
    /// some of it.
    fn parts_there(&self, id: &TransferId) -> String {
        let folders = ["got", "away"].map(|dir| self.dir.join(dir));
        let there = folders.iter().filter_map(|dir| std::fs::read_dir(dir).ok());
        let staging = there.flatten().map(|e| e.unwrap().path());
        let staging: std::collections::BTreeSet<_> = staging.filter(|at| at.is_dir()).collect();
        // Whose it is, and on which drive.
        let of = |at: &PathBuf| {
            let name = at.file_name().unwrap().to_string_lossy().into_owned();
            let is = |n: &u32| name.ends_with(&Part::id(*id, *n).to_string());
            (at.starts_with(&folders[0]), (0..4).find(is))
        };
        let parts = |at: &PathBuf| {
            let parts = std::fs::read_dir(at).unwrap().map(|part| {
                let part = part.unwrap();
                let there = std::fs::read(part.path()).unwrap();
                (part.file_name(), manifest::chunk_hash(&there)[..4].to_vec())
            });
            (of(at), std::collections::BTreeSet::from_iter(parts))
        };
        format!(
            " folders {:?}",
            staging.iter().map(parts).collect::<Vec<_>>()
        )
    }

    /// What the files on its drives are called: the next one with the same name
    /// is called something else.
    fn names(&self) -> String {
        let of = |dir| {
            let there = std::fs::read_dir(self.dir.join(dir)).into_iter().flatten();
            let there = there.map(|e| e.unwrap());
            let files = there.filter(|e| e.file_type().unwrap().is_file());
            std::collections::BTreeSet::from_iter(files.map(|e| e.file_name()))
        };
        format!(" named {:?}", ["got", "away"].map(of))
    }

    /// The folder with what hasn't got its place yet.
    fn staging(&self) -> Option<PathBuf> {
        let all = std::fs::read_dir(self.dir.join("got")).ok()?;
        all.map(|e| e.unwrap().path()).find(|at| at.is_dir())
    }

    /// Whether its user chose not to get the first file.
    fn skips(&self, id: &TransferId) -> bool {
        let st = self.node.inner.st.lock().unwrap();
        let mut all = st.transfers.values().filter(|t| t.shown() == *id);
        all.any(|t| t.priority(0) == FilePriority::Skip)
    }

    /// The first file in it.
    fn part(&self) -> Option<PathBuf> {
        let all = std::fs::read_dir(self.staging()?).ok()?;
        all.map(|e| e.unwrap().path()).min()
    }

    /// It couldn't save something yet that should be.
    fn unsaved(&self) -> bool {
        if self.off {
            return false;
        }
        let st = self.node.inner.st.lock().unwrap();
        let mut all = st.transfers.values();
        all.any(|t| t.stale)
    }

    /// What it has said that only its user can do something about.
    fn asks(&self) -> Vec<TransferId> {
        match self.off {
            true => Vec::new(),
            false => asks(&self.node),
        }
    }

    /// Something's wrong with the disk it receives on.
    fn trouble(&self) -> bool {
        disk::trouble(&self.dir) || self.unplugged()
    }

    /// Chunks that are here, as far as it knows.
    fn here(&self) -> std::collections::BTreeSet<(TransferId, u32, u64)> {
        if self.off {
            return Default::default();
        }
        let st = self.node.inner.st.lock().unwrap();
        let gets = st.transfers.values();
        let gets = gets.filter(|t| t.rec.role == Role::Receiver && !t.rec.status.is_final());
        let of = |t: &Transfer| {
            let id = t.rec.id;
            let files = (0..).zip(&t.files).zip(&t.rec.finished);
            let here = files.flat_map(move |((f, rf), at)| {
                // It needn't know the list of a file it has.
                let each = u64::from(manifest::MIN_CHUNK_SIZE);
                let all = 0..t.manifest.files[f as usize].size.div_ceil(each);
                let some = rf.iter().flat_map(|rf| rf.bitmap.ones());
                let here: Vec<_> = match at {
                    Some(_) => all.collect(),
                    None => some.collect(),
                };
                here.into_iter().map(move |i| (id, f, i))
            });
            here.collect::<Vec<_>>()
        };
        gets.flat_map(of).collect()
    }

    /// What's noted as safe is there, and isn't asked for again, unless its
    /// user leaves it.
    fn keeps(&self, leaves: bool, did: &[Step]) {
        let st = self.node.inner.st.lock().unwrap();
        let saved = self.store.0.lock().unwrap();
        for t in st
            .transfers
            .values()
            .filter(|t| t.rec.role == Role::Receiver)
        {
            for f in 0..t.manifest.files.len() as u32 {
                let noted = saved.bitmaps.get(&(t.rec.id, f));
                let there = t.part_path(f).and_then(|at| std::fs::read(at).ok());
                let (Some(noted), Some(there)) = (noted, there) else {
                    continue;
                };
                let nth = t.manifest.part.as_ref().map_or(0, |p| p.nth) as usize;
                let size = t.manifest.files[f as usize].size as usize;
                let all = content(nth + f as usize, size);
                let each = manifest::MIN_CHUNK_SIZE as usize;
                for i in noted.ones() {
                    let (at, should) = (i as usize * each, all.chunks(each).nth(i as usize));
                    let is = there.get(at..(at + each).min(size));
                    let same = is.is_some() && is == should;
                    assert!(
                        same,
                        "chunk {i} of {f} is noted as safe, and isn't there, after {did:?}"
                    );
                    let asked = t.inflight.contains_key(&(f, i));
                    assert!(
                        !asked || leaves,
                        "chunk {i} of {f} is there, and asked for again, after {did:?}"
                    );
                }
            }
        }
    }

    /// Nothing has been put where the drive was.
    fn is_empty(&self) -> bool {
        let there = std::fs::read_dir(self.dir.join("got"));
        there.is_ok_and(|mut there| there.next().is_none())
    }

    /// Its user goes on without something that was there.
    fn goes_without(&self) -> bool {
        if self.off {
            return false;
        }
        let st = self.node.inner.st.lock().unwrap();
        let mut all = st.transfers.values();
        all.any(|t| t.folder == Folder::Without || t.anyway)
    }

    /// Why it's paused, if that's not what its user wanted.
    fn reason(&self) -> Option<String> {
        if self.off {
            let saved = self.store.0.lock().unwrap();
            let mut all = saved.transfers.values().filter_map(|(rec, _)| rec.as_ref());
            return all.find_map(|rec| rec.paused_reason.clone());
        }
        let st = self.node.inner.st.lock().unwrap();
        let mut all = st.transfers.values();
        all.find_map(|t| t.rec.paused_reason.clone().filter(|_| t.rec.paused_local))
    }

    /// The drive with what it received is somewhere else.
    fn unplugged(&self) -> bool {
        self.dir.join("away").exists()
    }

    /// Chunks that are noted as safe, and really there, wherever their drive is.
    fn noted(&self, first: &TransferId) -> std::collections::BTreeSet<(TransferId, u32, u64)> {
        let saved = self.store.0.lock().unwrap();
        let some = |data: &[u8]| data.iter().any(|b| *b != 0);
        let mut all = std::collections::BTreeSet::new();
        for ((id, f), here) in &saved.bitmaps {
            let of = saved.transfers.get(id).and_then(|(rec, _)| rec.as_ref());
            let Some(rec) = of.filter(|rec| !rec.status.is_final()) else {
                continue;
            };
            let part = format!(".fileshare-{first}/{f}.part");
            let at = ["got", "away"].map(|dir| self.dir.join(dir).join(&part));
            let there: Vec<_> = at.iter().flat_map(std::fs::read).collect();
            let placed = rec.finished.get(*f as usize).is_some_and(|at| at.is_some());
            // Someone may have deleted it, and it's a new one.
            let is = |i: &u64| {
                let is = |all: &Vec<u8>| all.chunks(4096).nth(*i as usize).is_some_and(some);
                placed || there.iter().any(is)
            };
            all.extend(here.ones().filter(is).map(|i| (*id, *f, i)));
        }
        all
    }

    /// Some of what's noted it will get once more all the same.
    fn doubts(&self, id: &TransferId) -> bool {
        let noted = self.noted(id);
        if self.off || noted.is_empty() {
            return false;
        }
        let st = self.node.inner.st.lock().unwrap();
        noted.iter().any(|(id, f, i)| {
            let files = st.transfers.get(id).map(|t| &t.files);
            let file = files.and_then(|all| all.get(*f as usize)?.as_ref());
            file.is_some_and(|rf| !rf.bitmap.get(*i))
        })
    }

    /// It's paused because it can't do what it should.
    fn waits(&self, id: &TransferId) -> bool {
        if self.off {
            return false;
        }
        let st = self.node.inner.st.lock().unwrap();
        let t = st.transfers.get(&self.node.now(*id));
        t.is_some_and(|t| !t.rec.status.is_terminal() && t.rec.paused_reason.is_some())
    }

    /// It looks for the other one.
    fn wants(&self, id: &TransferId) -> bool {
        if self.off {
            return false;
        }
        let st = self.node.inner.st.lock().unwrap();
        let t = st.transfers.get(&self.node.now(*id));
        t.is_some_and(|t| t.wants_connection())
    }

    /// There's a next part, and it isn't being prepared.
    fn due(&self) -> bool {
        if self.off {
            return false;
        }
        let st = self.node.inner.st.lock().unwrap();
        let mut all = st.transfers.values();
        all.any(|t| {
            let going = matches!(t.rec.status, Status::Active | Status::PartDone);
            let next = t.rec.next.as_ref().filter(|_| going && t.prepares());
            next.is_some_and(|n| !st.preparing.contains_key(&n.id))
        })
    }

    /// If it's off, what it would be if it started now.
    fn view(&self, id: &TransferId) -> Option<View> {
        let node = match self.off {
            true => {
                let saved = self.store.0.lock().unwrap().clone();
                let store = MemStore(
                    Arc::new(Mutex::new(saved)),
                    Dies::default(),
                    Arc::default(),
                    Arc::default(),
                );
                Self::start(&self.id, self.sends, &self.dir, &store)
            }
            false => self.node.clone(),
        };
        let st = node.inner.st.lock().unwrap();
        let t = st.transfers.get(&node.now(*id));
        let t = t.filter(|t| !t.rec.removed)?;
        let before = t.rec.before.clone().unwrap_or_default();
        let yes = !t.rec.accepted.is_empty() || before.files > 0;
        let skips = t.to_get().is_empty() && t.live_files().next().is_some();
        Some(View {
            unheard: t.rec.status == Status::Offered && !t.rec.asked,
            status: t.shown_status(),
            paused: t.local_paused(),
            theirs: t.rec.paused_remote,
            why: t.rec.remote_pause,
            taken: match t.manifest.part {
                Some(_) if yes => t.totals().0 as usize,
                _ => t.rec.accepted.len(),
            },
            failed: before.failed as usize + t.rec.failed.len(),
            skips,
        })
    }
}

/// Where something is doesn't matter, but whether it's the same.
fn same(state: &str) -> String {
    let mut all = Vec::new();
    let mut parts = state.split("0x");
    let mut out = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        let end = part.find(|c: char| !c.is_ascii_hexdigit());
        let (at, rest) = part.split_at(end.unwrap_or(part.len()));
        let nth = all.iter().position(|a| *a == at).unwrap_or(all.len());
        if nth == all.len() {
            all.push(at);
        }
        out += &format!("#{nth}{rest}");
    }
    out
}

/// Which part of a transfer this is, if it's one.
fn nth(first: &TransferId, id: &TransferId) -> Option<u32> {
    (0..4).find(|n| Part::id(*first, *n) == *id)
}

/// What a user sees of the transfer.
#[derive(Clone, Debug, PartialEq)]
struct View {
    status: Status,
    /// The sender doesn't know that anyone was asked.
    unheard: bool,
    paused: bool,
    theirs: bool,
    why: Option<PauseWhy>,
    /// Files that were wanted, as far as it knows.
    taken: usize,
    failed: usize,
    /// Its user wants none of those that are left.
    skips: bool,
}

fn brief(first: &TransferId, m: &Msg) -> String {
    let id = match m {
        Msg::Offer { manifest } => Some(manifest.open().unwrap().transfer_id),
        Msg::OfferReply { id, .. }
        | Msg::GetChunkMap { id, .. }
        | Msg::ChunkMap { id, .. }
        | Msg::Request { id, .. }
        | Msg::Chunk { id, .. }
        | Msg::Several { id, .. }
        | Msg::Control { id, .. }
        | Msg::Resume { id, .. }
        | Msg::Done { id }
        | Msg::FileFailed { id, .. }
        | Msg::Later { id, .. }
        | Msg::Have { id, .. } => Some(*id),
        Msg::Error { id, .. } => *id,
        _ => None,
    };
    let part = id.and_then(|id| nth(first, &id)).unwrap_or(0);
    let said = match m {
        Msg::Offer { .. } => "Offer".into(),
        Msg::Chunk { file, index, .. } => format!("Chunk {file} {index}"),
        Msg::Several { chunks, .. } => {
            let all: Vec<_> = chunks.iter().map(|c| (c.file, c.index)).collect();
            format!("Several {all:?}")
        }
        Msg::ChunkMap { file, chunks, .. } => format!("Chunks {file} {}", chunks.len()),
        Msg::Resume { role, paused, .. } => format!("Resume {role:?} {paused}"),
        Msg::OfferReply { reply, .. } => format!("{reply:?}"),
        Msg::Control { control, .. } => format!("{control:?}"),
        Msg::GetChunkMap { file, .. } => format!("GetChunks {file}"),
        Msg::Request { file, ranges, .. } => format!("Request {file} {ranges:?}"),
        Msg::Have { file, ranges, .. } => format!("Have {file} {ranges:?}"),
        Msg::Error { code, .. } => format!("Error {code:?}"),
        Msg::Done { .. } => "Done".into(),
        m => format!("{m:?}"),
    };
    match part {
        0 => said,
        n => format!("{said} of {n}"),
    }
}

/// How many messages may be on the way from one before nothing else happens.
const ON_THE_WAY: usize = 2;

impl World {
    fn new(dir: PathBuf, sizes: &[usize], sends: impl Into<Sends>) -> Self {
        let sends = sends.into();
        let rt = ahead();
        let _in = rt.enter();
        let ids = [Identity::generate(), Identity::generate()];
        let paths: Vec<_> = (0..sizes.len())
            .map(|f| dir.join(format!("from/{f}")))
            .collect();
        std::fs::create_dir_all(dir.join("from")).unwrap();
        for (f, path) in paths.iter().enumerate() {
            put(path, content(f, sizes[f]));
        }
        let from = Device::new(&ids[0], sends, dir.join("from"), Saved::of(&ids[1]));
        let sent = from
            .node
            .send(ids[1].peer_id(), paths, SendOptions::default());
        let id = rt.block_on(sent).unwrap();
        let first = from.store.0.lock().unwrap().clone();
        let boxed = match sends.parts {
            true => Vec::new(),
            false => rt.block_on(from.node.seal_outgoing(id, 1 << 20)).unwrap(),
        };
        drop(_in);
        let to = {
            let _in = rt.enter();
            Device::new(&ids[1], sends, dir.join("to"), Saved::of(&ids[0]))
        };
        Self {
            rt,
            id,
            first,
            boxed,
            dir,
            from,
            to,
            two: false,
            second: false,
            slow: false,
            fails: false,
            cuts: false,
            swept: false,
            drive: false,
            share: false,
            off: false,
            sizes: sizes.to_vec(),
            sends,
            sound: true,
            one: false,
            bars: false,
            got: Got::default(),
            there: Arc::default(),
            amid: Arc::default(),
            ghost: Ghost::new(),
            what: Vec::new(),
            did: Vec::new(),
        }
    }

    /// Another one like it, to go elsewhere with.
    fn copy(
        dir: PathBuf,
        sizes: &[usize],
        sends: Sends,
        id: TransferId,
        (first, boxed): (Saved, Vec<u8>),
        ids: [Identity; 2],
    ) -> Self {
        let rt = ahead();
        let _in = rt.enter();
        std::fs::create_dir_all(dir.join("from")).unwrap();
        // The files to send, by their new place.
        let mut first = first;
        let paths = (0..sizes.len()).map(|f| dir.join(format!("from/{f}")));
        let paths: Vec<_> = paths.collect();
        for (f, path) in paths.iter().enumerate() {
            put(path, content(f, sizes[f]));
        }
        for (rec, _) in first.transfers.values_mut() {
            let rec = rec.as_mut().unwrap();
            let here = rec.sources.len();
            rec.sources = paths[..here].to_vec();
            if let Some(next) = &mut rec.next {
                next.paths = paths.clone();
            }
        }
        let from = Device::new(&ids[0], sends, dir.join("from"), first.clone());
        let to = Device::new(&ids[1], sends, dir.join("to"), Saved::of(&ids[0]));
        drop(_in);
        Self {
            rt,
            id,
            first,
            boxed,
            dir,
            from,
            to,
            two: false,
            second: false,
            slow: false,
            fails: false,
            cuts: false,
            swept: false,
            drive: false,
            share: false,
            off: false,
            sizes: sizes.to_vec(),
            sends,
            sound: true,
            one: false,
            bars: false,
            got: Got::default(),
            there: Arc::default(),
            amid: Arc::default(),
            ghost: Ghost::new(),
            what: Vec::new(),
            did: Vec::new(),
        }
    }

    /// For all of `what`, over one connection or `two`.
    fn prepare(&mut self, two: bool, what: &[Do]) {
        let has = |some: &[Do]| some.iter().any(|d| what.contains(d));
        self.two = two;
        self.what = what.to_vec();
        self.slow = has(&[Do::Disk(0)]);
        self.cuts = has(&[Do::PowerCut(To)]);
        self.swept = has(&[Do::Swept(true), Do::Swept(false)]);
        self.drive = has(&[Do::Unplug, Do::Unmount]);
        self.share = has(&[Do::Share]);
        self.off = has(&[Do::Off(From), Do::Off(To)]);
        let bad = has(&[Do::DiskFails, Do::DiskDrops, Do::DiskFull, Do::Bar]);
        let bad = bad || has(&[Do::During(0, 0, &Do::Quit(To))]);
        self.one = has(&[Do::Lock, Do::Bar, Do::File, Do::Broken]);
        self.bars = has(&[Do::Lock, Do::Bar]) && (bad || self.drive || self.swept || self.cuts);
        // Of many files, those that can't be read or saved are left out.
        let some = self.one || has(&[Do::Files, Do::First]);
        self.sound = !(self.sends.parts && some) && !has(&[Do::Skip]);
        self.fails = self.cuts || self.swept || self.drive || bad;
        self.restart();
    }

    /// As it was when the files were just sent, or after what comes first.
    fn restart(&mut self) {
        // Nothing of what came before goes on.
        self.ends(From);
        self.ends(To);
        let runtime = self.rt.handle().clone();
        let _in = runtime.enter();
        let _ = std::fs::remove_dir_all(self.dir.join("to"));
        if self.drive {
            std::fs::create_dir_all(self.dir.join("to/got")).unwrap();
            put(&self.dir.join("to/got.drive"), Vec::new());
        }
        if self.away() {
            self.happen(Do::Drive);
        }
        if self.share {
            put(&self.dir.join("from.drive"), Vec::new());
        }
        if self.locked() {
            self.happen(Do::Lock);
        }
        if self.last().1.is_symlink() {
            self.happen(Do::Broken);
        }
        for (f, size) in self.sizes.iter().enumerate() {
            put(&self.dir.join(format!("from/{f}")), content(f, *size));
        }
        let (sends, first) = (self.sends, self.first.clone());
        self.from = Device::new(&self.from.id, sends, self.dir.join("from"), first);
        let to = Saved::of(&self.from.id);
        self.to = Device::new(&self.to.id, sends, self.dir.join("to"), to);
        self.got = Got::default();
        self.ghost = Ghost::new();
        self.did.clear();
        self.second = self.two;
        self.to.slow = self.slow;
        if self.fails {
            disk::put(&self.to.dir);
        }
        for what in self.sends.after {
            self.act(Step(*what, None));
        }
        self.did.clear();
    }

    /// The last of the files to send.
    fn last(&self) -> (usize, PathBuf) {
        let last = self.sizes.len() - 1;
        let on = if self.away() { "away" } else { "from" };
        (last, self.dir.join(on).join(last.to_string()))
    }

    fn gone(&self) -> bool {
        !self.last().1.exists()
    }

    fn first_gone(&self) -> bool {
        let first = self.last().1.with_file_name("0");
        self.sizes.len() > 1 && !first.exists()
    }

    /// Whether the sender knows of all that's at the receiver while it's still
    /// going.
    fn knows(&self) -> bool {
        if self.from.off || self.to.off {
            return true;
        }
        let (from, to) = [&self.from, &self.to]
            .map(|d| d.node.inner.st.lock().unwrap())
            .into();
        let known = from.transfers.values().all(|t| {
            let going = |t: &&Transfer| t.rec.status == Status::Active;
            let Some(to) = to.transfers.get(&t.rec.id).filter(going) else {
                return true;
            };
            let acked = |f: usize, i| t.acked[f].as_ref().is_some_and(|b| b.get(i));
            !going(&t)
                || (0..t.manifest.files.len()).all(|f| {
                    let here = to.files[f].iter().flat_map(|rf| rf.bitmap.ones());
                    here.into_iter().all(|i| acked(f, i))
                })
        });
        known
    }

    fn locked(&self) -> bool {
        self.last().1.exists() && std::fs::File::open(self.last().1).is_err()
    }

    fn away(&self) -> bool {
        self.dir.join("away").exists()
    }

    /// Whether some of the files to send can't be read, though the drive is
    /// there.
    fn misses(&self) -> bool {
        self.gone() || self.locked() || self.first_gone() || self.other()
    }

    /// Whether the last one isn't what was sent.
    fn other(&self) -> bool {
        let (last, path) = self.last();
        let sent = content(last, self.sizes[last]);
        std::fs::read(path).is_ok_and(|there| there != sent)
    }

    fn device(&mut self, who: Who) -> &mut Device {
        match who {
            From => &mut self.from,
            To => &mut self.to,
        }
    }

    fn state(&self) -> String {
        let _in = self.rt.enter();
        let said = |d: &Device| {
            let said = |e: &End| {
                let said = e.said.iter().map(|m| brief(&self.id, m));
                said.collect::<Vec<_>>()
            };
            d.ends.each_ref().map(|e| e.as_ref().map(said))
        };
        let state = format!(
            "{}{}{}\n{:?}\n{}{}\n{:?}\n{:?} {:?} {}",
            self.from.state(&self.id),
            match self.first_gone() {
                true => " first gone",
                false => "",
            },
            match (self.away(), self.gone()) {
                (true, true) => " away gone",
                (true, false) => " away",
                (false, true) => " gone",
                _ if self.locked() => " locked",
                _ if self.other() => " another",
                _ => "",
            },
            said(&self.from),
            self.to.state(&self.id),
            disk::state(&self.to.dir)
                + match self.to.dir.join("taken").exists() {
                    true => " taken",
                    false => "",
                }
                + &if self.fails {
                    self.to.parts_there(&self.id)
                } else {
                    String::new()
                }
                + &if self.ghost.without {
                    self.to.names()
                } else {
                    String::new()
                }
                + match (self.to.unplugged(), self.to.dir.join("got").exists()) {
                    (true, true) if self.to.is_empty() => " unmounted",
                    (true, true) => " two drives",
                    (true, false) => " pulled out",
                    // Whether something's been deleted can't be told without it.
                    (false, false) if self.fails => " no folder",
                    _ => "",
                },
            said(&self.to),
            self.got,
            self.ghost,
            self.second
        )
        // Reasons name folders.
        .replace(&*self.dir.to_string_lossy(), "");
        same(&state)
    }

    fn seen(&self) -> Seen {
        let _in = self.rt.enter();
        let said = |d: &Device, link: usize| d.ends[link].as_ref().map(|e| e.said.len());
        let (from, to) = (self.from.view(&self.id), self.to.view(&self.id));
        let gives_up = |v: &View| v.failed > 0 || matches!(v.status, Status::Failed { .. });
        let given_up = [&from, &to].into_iter().flatten().any(gives_up);
        let given_up = self.sound && !self.ghost.anyway && given_up;
        Seen {
            from,
            to,
            on_the_way: [0, 1].map(|n| said(&self.from, n).zip(said(&self.to, n))),
            wanted: self.from.wants(&self.id) || self.to.wants(&self.id),
            due: self.from.due(),
            got: self.got,
            // A disk may lose what was there.
            lacks: !self.fails && self.to.lacks(&self.id),
            shown: [&self.from, &self.to].map(|d| match d.off {
                true => Shows::Right,
                false => d.app.compare(&d.node).0,
            }),
            off: [&self.from, &self.to].map(|d| d.off),
            waits: !self.away() && !self.misses() && self.from.waits(&self.id),
            stuck: self.ghost.fine && self.to.waits(&self.id),
            busy: self.to.busy().len(),
            held_up: self.one
                && !self.first_gone()
                && self.ghost.yes > 1
                && self.ghost.no.is_none()
                && !self.to.has_first(&self.sizes)
                && !self.to.skips(&self.id),
            given_up,
            bars: self.bars,
            unknown: !self.knows(),
            ghost: self.ghost.clone(),
        }
    }

    /// Until nobody has anything more to say.
    fn all_said(&mut self) -> Seen {
        for _ in 0..40 {
            let what = match self.seen().on_the_way[0] {
                None => Do::Join(0),
                Some((1.., _)) => Do::Hear(0, From),
                Some((_, 1..)) => Do::Hear(0, To),
                Some(_) => Do::Wait,
            };
            self.act(Step(what, None));
        }
        self.seen()
    }

    /// Whether it died of it.
    fn act(&mut self, Step(does, dies): Step) -> bool {
        self.did.push(Step(does, dies));
        let what = does.itself();
        *self.there.lock().unwrap() = None;
        self.amid.lock().unwrap().clear();
        let (before, trouble, here) = (self.seen(), self.to.trouble(), self.to.here());
        let has_lost = disk::has_lost(&self.to.dir);
        let (noted, without) = (self.to.noted(&self.id), self.to.goes_without());
        let unplugged = self.to.unplugged();
        // Or it was when something looked, and that's what is noted now.
        let looked = self
            .to
            .busy()
            .iter()
            .any(|job| job.contains("folder: false"));
        let mut reasons: Vec<_> = self.to.reason().into_iter().collect();
        {
            // What it would say after a crash.
            let saved = self.to.store.0.lock().unwrap();
            let all = saved.transfers.values().filter_map(|(rec, _)| rec.as_ref());
            reasons.extend(all.filter_map(|rec| rec.paused_reason.clone()));
        }
        let mut asked = self.to.asks();
        self.ghost.anyway |= match what {
            Do::Resume(From) => self.from.waits(&self.id),
            // Of parts, those before aren't sent again.
            Do::Resume(To) => (self.bars || self.sends.parts) && self.to.waits(&self.id),
            _ => false,
        };
        let unsaved = self.to.unsaved();
        let busy = !self.to.busy().is_empty();
        let runtime = self.rt.handle().clone();
        let _in = runtime.enter();
        let act = |w: &mut Self| {
            w.happen(does);
            w.settle();
        };
        let dead = match dies {
            Some((who, when)) => self.dies(who, when, act),
            None => {
                act(self);
                false
            }
        };
        if dead {
            self.settle();
        }
        asked.append(&mut self.amid.lock().unwrap());
        self.from.tidy();
        self.to.tidy();
        self.ghost.without |= self.to.goes_without() || unplugged && what == Do::Resume(To);
        self.got = self.to.got(&self.sizes, self.ghost.without);
        let done = |v: &Option<View>| v.as_ref().is_some_and(|v| v.status == Status::Completed);
        let anew = self.to.unplugged() && self.to.dir.join("got").exists() && !self.to.is_empty();
        if anew && !self.sends.parts && !done(&before.to) {
            // Going on without a drive means that nothing is only there, but for
            // earlier parts.
            let here = got(&self.to.dir, &PLACES_OF_FILES[..2], &self.sizes, true);
            let is = !done(&self.seen().to) || here.files == self.got.files;
            assert!(is, "some of it is only on the drive: {:?}", self.did);
        }
        let ends = matches!(what, Do::Quit(To) | Do::TurnOff(To));
        if ends && !dead && !trouble && !has_lost && !self.swept {
            let (was, is) = (here, self.to.here());
            let did = &self.did;
            // Whoever has all of it doesn't list it any more.
            let st = self.to.node.inner.st.lock().unwrap();
            let done = |id| st.transfers[id].rec.status == Status::Completed;
            let lost: Vec<_> = was.difference(&is).filter(|(id, ..)| !done(id)).collect();
            assert!(lost.is_empty(), "{lost:?} were here, not any more: {did:?}");
        }
        // What's safe stays, wherever it is, as long as someone wants it.
        let gives_up = without || self.to.goes_without() || matches!(what, Do::Swept(_));
        // The user was told that it means that.
        let told = reasons.iter().any(|why| why.contains("get once more"));
        let gives_up = gives_up || what == Do::Resume(To) && (unplugged || told);
        // And what the disk was still doing ends later. If it failed one thing
        // meanwhile, there's no telling whether it did what it said before.
        let leaves = gives_up || self.ghost.leaves || self.slow && busy && trouble;
        let ends = self.to.busy().is_empty() && !self.to.doubts(&self.id);
        self.ghost.leaves = leaves && !ends;
        let gives_up = leaves;
        // What's changed behind its back it can't know.
        if self.fails && !self.swept && !self.to.off {
            self.to.keeps(self.ghost.leaves, &self.did);
        }
        if self.fails && !gives_up {
            let now = self.to.noted(&self.id);
            let saved = self.to.store.0.lock().unwrap();
            let of = |id: &TransferId| saved.transfers.get(id)?.0.clone();
            let still = |(id, ..): &&(TransferId, u32, u64)| {
                of(id).is_some_and(|rec| !rec.status.is_final())
            };
            let gone: Vec<_> = noted.difference(&now).filter(still).collect();
            assert!(gone.is_empty(), "{gone:?} were safe: {:?}", self.did);
        }
        // It says what's so. Later that may be over.
        let new = self.to.reason().filter(|why| !reasons.contains(why));
        if let Some(why) = new {
            // Or it was deleted, which there was no room to note.
            let away = unplugged || self.to.unplugged() || self.swept;
            let away = away || unsaved || self.ghost.lost;
            // It may have been when it was looked at.
            let away = away || self.slow && self.drive;
            let is = away
                || !["isn't there", "keeps disappearing"]
                    .iter()
                    .any(|s| why.contains(s));
            assert!(is, "{why:?} after {:?}", self.did);
            let full = trouble || self.to.trouble() || !why.contains("Not enough");
            assert!(full, "{why:?} after {:?}", self.did);
        }
        // Nobody else answers that, nor what was still on its way.
        let ends = [
            Do::Off(To),
            Do::On(To),
            Do::Crash(To),
            Do::Quit(To),
            Do::PowerCut(To),
            Do::TurnOff(To),
        ];
        let user = what.by() == Some(To) && !matches!(what, Do::Hear(..));
        if !dead && !ends.contains(&what) && !user {
            let asks = self.to.asks();
            let forgot = |id: &TransferId| {
                let st = self.to.node.inner.st.lock().unwrap();
                // Unless it's about something else by now, that isn't there.
                let away = looked || unplugged || self.to.unplugged() || self.swept;
                let looks = |t: &Transfer| away && matches!(t.folder, Folder::Unknown(_));
                let still = |t: &Transfer| t.rec.status == Status::Active && !looks(t);
                !asks.contains(id) && st.transfers.get(id).is_some_and(still)
            };
            assert!(!asked.iter().any(forgot), "after {what:?}: {:?}", self.did);
        }
        let now = self.seen();
        let waits = self.to.waits(&self.id);
        // It gets one file again by itself, once.
        let again = self.ghost.once && what == Do::Swept(false);
        self.ghost.once |= what == Do::Swept(false);
        if self.to.trouble() || what == Do::Swept(true) || again {
            self.ghost.fine = false;
        } else if what == Do::Resume(To) || trouble {
            // What the disk is still at may have failed.
            let waits = waits || !self.to.busy().is_empty();
            self.ghost.fine = what == Do::Resume(To) || !waits;
        }
        self.ghost.forgot |= what == Do::Forget;
        self.ghost.asked |= matches!(&now.to, Some(v) if v.status == Status::AwaitingDecision);
        self.ghost.done |= matches!(&now.to, Some(v) if v.status == Status::Completed);
        // What a mailbox brought needs nobody else.
        let waits = |v: &View| v.status == Status::Active && !v.paused;
        let boxed = self.to.node.sealed_path(&self.id).exists();
        let boxed = boxed || what == Do::Mail && dies.is_none();
        assert!(
            !(boxed && now.busy == 0 && now.to.as_ref().is_some_and(waits)),
            "{:?}",
            self.did
        );
        // What a user said is said once it shows.
        let (was, is) = match what.by() {
            Some(To) => (&before.to, &now.to),
            _ => (&before.from, &now.from),
        };
        let failed = |v: &View| matches!(v.status, Status::Failed { .. });
        let going = |v: &View| !v.status.is_terminal() || failed(v);
        let ended = is.as_ref().is_none_or(refused);
        match what {
            Do::Accept | Do::AcceptLast => {
                if let Some(v) = is.as_ref().filter(|v| v.taken > 0) {
                    self.ghost.yes = v.taken;
                }
            }
            Do::Reject | Do::Cancel(_) | Do::Remove(_) if ended => {
                let who = what.by().unwrap();
                if was.as_ref().is_some_and(going) {
                    self.ghost.no.get_or_insert(who);
                    if who == To {
                        // What came just before that may still be taken away.
                        let least = before.got.files;
                        let most = self.there.lock().unwrap().unwrap_or(least);
                        self.ghost.then.get_or_insert((least, most));
                    }
                }
                match who {
                    From => self.ghost.removed.0 |= is.is_none(),
                    To => self.ghost.removed.1 |= is.is_none(),
                }
            }
            _ => {}
        }
        let ended = matches!(
            what,
            Do::Crash(To) | Do::PowerCut(To) | Do::Off(To) | Do::Quit(To) | Do::TurnOff(To)
        );
        // It tries once more before it ends properly.
        let quits = matches!(what, Do::Quit(To) | Do::TurnOff(To)) && !dead;
        let ended = ended && (!quits || self.to.store.0.lock().unwrap().full);
        self.ghost.lost |= unsaved && (ended || dead && matches!(dies, Some((To, _))));
        dead
    }

    fn settle(&mut self) {
        // It may be a new one since a crash.
        let runtime = self.rt.handle().clone();
        let _in = runtime.enter();
        self.from.settle();
        self.to.settle();
    }

    /// Do something in which a device dies, as in [`Dies`]. Whether it did.
    fn dies(&mut self, who: Who, dies: u8, what: impl FnOnce(&mut Self)) -> bool {
        let left = self.device(who).store.1.clone();
        left.0.store(dies, Ordering::Relaxed);
        let how = std::panic::AssertUnwindSafe(|| what(self));
        let how = std::panic::catch_unwind(how);
        left.0.store(0, Ordering::Relaxed);
        let Err(e) = how else { return false };
        if e.downcast_ref::<&str>() != Some(&"dead") {
            std::panic::resume_unwind(e);
        }
        self.crash(who);
        true
    }

    fn crash(&mut self, who: Who) {
        self.ends(who);
        if !self.off {
            self.starts(who);
        }
    }

    fn ends(&mut self, who: Who) {
        (0..2).for_each(|link| self.device(who.other()).lose(link));
        let runtime = start_over(&mut self.rt);
        let _in = runtime.enter();
        let cuts = self.cuts;
        let d = self.device(who);
        if cuts {
            disk::power_cut(&d.dir);
        }
        d.ends = [None, None];
        d.off = true;
        // The names it held for files are free again.
        let doing = d.node.inner.apart.lock().unwrap().replace(VecDeque::new());
        drop(doing);
    }

    fn starts(&mut self, who: Who) {
        let runtime = self.rt.handle().clone();
        let _in = runtime.enter();
        let d = self.device(who);
        d.off = false;
        d.node = Device::start(&d.id, d.sends, &d.dir, &d.store);
        d.node.recheck(None);
        d.app = App::open(&d.node);
    }

    fn happen(&mut self, what: Do) {
        let id = self.id;
        match what {
            Do::Hear(link, who) => {
                let end = self.device(who).ends[link].as_mut();
                let Some(m) = end.and_then(|end| end.said.pop_front()) else {
                    panic!("nothing to hear, after {:?}", self.did);
                };
                let there = self.device(who.other());
                let end = there.ends[link].as_ref().unwrap();
                // Nothing an honest device says ends a connection.
                there.node.on_msg(&end.ctx, m).unwrap();
            }
            Do::Lose(link) => {
                self.from.lose(link);
                self.to.lose(link);
            }
            Do::Join(link) => {
                self.second &= link == 0;
                let ids = [self.from.id.peer_id(), self.to.id.peer_id()];
                self.from.join(link, ids[1]);
                self.to.join(link, ids[0]);
                let hello = [self.from.node.hello(), self.to.node.hello()];
                let [from, to] = hello;
                let end = self.to.ends[link].as_ref().unwrap();
                self.to.node.on_msg(&end.ctx, from).unwrap();
                let end = self.from.ends[link].as_ref().unwrap();
                self.from.node.on_msg(&end.ctx, to).unwrap();
            }
            Do::Wait => {
                self.rt.block_on(tokio::time::advance(LONG));
                let on = [&self.from, &self.to].into_iter().filter(|d| !d.off);
                for node in on.map(|d| &d.node) {
                    node.tick();
                    let missing = node.missing().into_iter();
                    missing.for_each(|(id, what)| node.look_again(id, what));
                }
            }
            Do::Accept => self.to.node.accept(id, AcceptOptions::default()).unwrap(),
            Do::AcceptLast => {
                let opts = AcceptOptions {
                    files: Some(vec![1]),
                    ..Default::default()
                };
                self.to.node.accept(id, opts).unwrap()
            }
            Do::Reject => self.to.node.reject(id, "no").unwrap(),
            Do::Skip => {
                let how = match self.to.skips(&id) {
                    true => FilePriority::Normal,
                    false => FilePriority::Skip,
                };
                self.to.node.set_file_priority(id, &[0], how).unwrap()
            }
            Do::Pause(who) | Do::Resume(who) | Do::Cancel(who) | Do::Retry(who) => {
                ask(&self.device(who).node, id, what).unwrap()
            }
            // Always possible, whoever knows what.
            Do::Remove(who) => ask(&self.device(who).node, id, what).unwrap(),
            Do::Crash(who) | Do::Off(who) => self.crash(who),
            Do::On(who) => self.starts(who),
            Do::Forget => {
                *self.from.store.0.lock().unwrap() = Saved::default();
                self.crash(From);
            }
            Do::During(n, place, what) => {
                let node = self.to.node.clone();
                let other: Box<dyn FnOnce()> = match *what {
                    // It's told to end, and then waits for this.
                    Do::Quit(_) => Box::new(move || _ = node.inner.shutdown.send_replace(true)),
                    Do::Disk(n) => Box::new(move || _ = work(&node, n)),
                    Do::Hear(..) | Do::Heard => {
                        let link = matches!(*what, Do::Hear(1, _)) as usize;
                        let said = &mut self.from.ends[link].as_mut().unwrap().said;
                        let m = said.pop_front().unwrap();
                        let ctx = self.to.ends[link].as_ref().unwrap().ctx.clone();
                        let (all, amid) = (*what == Do::Heard, self.amid.clone());
                        Box::new(move || {
                            let hears = || node.on_msg(&ctx, m).unwrap();
                            if !all {
                                return hears();
                            }
                            whole(&node, hears);
                            *amid.lock().unwrap() = asks(&node);
                        })
                    }
                    Do::Lose(link) => {
                        self.from.lose(link);
                        let SessCtx { peer, sid, .. } = self.to.ends[link].take().unwrap().ctx;
                        Box::new(move || node.on_session_down(peer, sid, "lost".into(), true))
                    }
                    what => {
                        let (dir, sizes) = (self.to.dir.clone(), self.sizes.clone());
                        let (there, without) = (self.there.clone(), self.ghost.without);
                        Box::new(move || {
                            let is = got(&dir, &PLACES_OF_FILES, &sizes, without);
                            *there.lock().unwrap() = Some(is.files);
                            _ = ask(&node, id, what);
                        })
                    }
                };
                let amid = disk::meanwhile(place, other, || _ = self.to.work(n));
                assert!(!amid || place < PLACES, "there are more places");
                if *what == Do::Quit(To) {
                    self.happen(*what);
                }
            }
            Do::Quit(who) => {
                self.device(who).node.shutdown();
                self.device(who).store.0.lock().unwrap().closed.clear();
                self.crash(who);
            }
            Do::PowerCut(who) => self.crash(who),
            Do::TurnOff(who) => {
                self.device(who).node.shutdown();
                self.crash(who);
            }
            Do::DiskFails => disk::fail(&self.to.dir),
            Do::DiskDrops => disk::drop_next(&self.to.dir),
            Do::Lock => {
                use std::os::unix::fs::PermissionsExt;
                let mode = if self.locked() { 0o600 } else { 0 };
                std::fs::set_permissions(self.last().1, PermissionsExt::from_mode(mode)).unwrap();
            }
            Do::Broken => {
                let (last, path) = self.last();
                let broken = path.is_symlink();
                let _ = std::fs::remove_file(&path);
                match broken {
                    true => put(&path, content(last, self.sizes[last])),
                    // It leads to itself.
                    false => std::os::unix::fs::symlink(&path, &path).unwrap(),
                }
            }
            Do::Bar => disk::bar(&self.to.dir, &self.last().0.to_string()),
            Do::Metered(who) => {
                let node = &self.device(who).node;
                node.set_metered(!node.is_metered());
            }
            Do::File => {
                let (last, path) = self.last();
                match self.gone() || self.other() {
                    true => put(&path, content(last, self.sizes[last])),
                    false => std::fs::remove_file(path).unwrap(),
                }
            }
            Do::Another => {
                let (last, path) = self.last();
                put(&path, vec![9; self.sizes[last]]);
            }
            Do::First => std::fs::remove_file(self.dir.join("from/0")).unwrap(),
            Do::Taken => {
                let to = self.to.dir.join("taken");
                std::fs::create_dir_all(&to).unwrap();
                std::fs::rename(self.to.dir.join("got/0"), to.join("0")).unwrap();
            }
            Do::Files => {
                let gone = self.gone();
                for (f, size) in self.sizes.iter().enumerate() {
                    let path = self.dir.join(format!("from/{f}"));
                    match gone {
                        true => put(&path, content(f, *size)),
                        // Maybe only the last one is back.
                        false => _ = std::fs::remove_file(path),
                    }
                }
            }
            Do::Drive | Do::Share => {
                let [from, away] = ["from", "away"].map(|dir| self.dir.join(dir));
                match self.away() {
                    true => std::fs::rename(away, from).unwrap(),
                    false => {
                        std::fs::rename(&from, away).unwrap();
                        if self.share {
                            std::fs::create_dir(from).unwrap();
                        }
                    }
                }
            }
            Do::Unplug => {
                let [got, away] = ["got", "away"].map(|dir| self.to.dir.join(dir));
                match self.to.unplugged() {
                    true => std::fs::rename(away, got).unwrap(),
                    false => disk::pull(&got, &away),
                }
            }
            Do::Unmount => {
                let [got, away] = ["got", "away"].map(|dir| self.to.dir.join(dir));
                match self.to.unplugged() {
                    // An empty one is replaced.
                    true => std::fs::rename(away, got).unwrap(),
                    false => {
                        disk::pull(&got, &away);
                        std::fs::create_dir(got).unwrap();
                    }
                }
            }
            Do::DiskFull => {
                let mut saved = self.to.store.0.lock().unwrap();
                saved.full = !saved.full;
                drop(saved);
                disk::fill(&self.to.dir);
            }
            Do::Swept(all) => {
                let of = self.to.staging().unwrap();
                match all {
                    true => disk::delete(&of),
                    false => disk::delete(&self.to.part().unwrap()),
                }
            }
            Do::Mail => {
                let to = self.to.node.import_sealed(&self.boxed);
                // It stays in the mailbox until there's room for it.
                assert!(to.is_ok() || self.to.store.0.lock().unwrap().full);
            }
            Do::Disk(n) => _ = self.to.work(n),
            Do::Heard => unreachable!("only in the middle"),
            Do::Prepare => {
                for next in self.from.node.parts_due() {
                    self.rt.block_on(self.from.node.prepare_part(next));
                }
            }
        }
    }

    /// What can happen next, of `what` is looked at.
    fn possible(&self, what: &[Do]) -> Vec<Step> {
        let dies = [From, To].into_iter();
        let dies = dies.filter(|who| {
            if [&self.from, &self.to][(*who == To) as usize].off {
                return false;
            }
            let how = [Do::Crash(*who), Do::Off(*who), Do::PowerCut(*who)];
            how.iter().any(|how| what.contains(how))
        });
        let how: Vec<_> = dies.map(|who| Some((who, 1))).chain([None]).collect();
        let could = self.could(what).into_iter();
        could
            .flat_map(|d| how.iter().map(move |dies| Step(d, *dies)))
            .collect()
    }

    fn could(&self, what: &[Do]) -> Vec<Do> {
        let now = self.seen();
        let view = |who| if who == From { &now.from } else { &now.to };
        let is_off = |who| now.off[(who == To) as usize];
        let is = |who, f: &dyn Fn(&View) -> bool| !is_off(who) && view(who).as_ref().is_some_and(f);
        let ended = |v: &View| v.status.is_terminal();
        let going = |v: &View| !v.status.is_terminal();
        let busy = self.to.busy();
        let mut out: Vec<_> = (0..busy.len()).map(Do::Disk).collect();
        // Next to one of them another one, or something else that's possible.
        let amid = |d: &Do| matches!(d, Do::During(..)).then(|| d.itself());
        for what in what.iter().filter_map(amid) {
            let is = |d: &&Do| match what {
                Do::Disk(_) => matches!(d, Do::Disk(n) if n + 1 < busy.len()),
                what => **d == what,
            };
            let all: Vec<_> = AMID.iter().filter(is).collect();
            let could = match what {
                Do::Heard => Do::Hear(0, From),
                what => what,
            };
            if all.is_empty()
                || !matches!(what, Do::Disk(_)) && !self.could(&[could]).contains(&could)
            {
                continue;
            }
            let places = |n| (0..=PLACES).map(move |place| (n, place));
            let each = (0..busy.len()).flat_map(places);
            out.extend(each.flat_map(|(n, p)| all.iter().map(move |what| Do::During(n, p, what))));
        }
        for (link, on_the_way) in now.on_the_way.into_iter().enumerate() {
            let Some((from, to)) = on_the_way else {
                let may = !now.off[0] && !now.off[1];
                let may = may
                    && match link {
                        0 => now.on_the_way[1].is_none(),
                        _ => now.on_the_way[0].is_some() && self.second,
                    };
                out.extend(may.then_some(Do::Join(link)));
                continue;
            };
            out.push(Do::Lose(link));
            out.extend((from > 0).then_some(Do::Hear(link, From)));
            out.extend((to > 0).then_some(Do::Hear(link, To)));
        }
        let all = now.on_the_way.into_iter().flatten();
        // With two connections there are too many ways to go otherwise.
        let most = ON_THE_WAY - usize::from(self.two);
        if { all }.any(|(a, b)| a.max(b) > most) {
            return out;
        }
        out.push(Do::Wait);
        out.extend(now.due.then_some(Do::Prepare));
        let what = what.iter();
        let what = what
            .filter(|d| !matches!(d, Do::Disk(_) | Do::During(..) | Do::Hear(..) | Do::Lose(_)));
        out.extend(what.copied().filter(|d| match *d {
            Do::On(who) => is_off(who),
            Do::Forget => now.from.is_some(),
            Do::Mail if is_off(To) => false,
            Do::Crash(who) | Do::Off(who) | Do::Quit(who) if is_off(who) => false,
            Do::Metered(who) | Do::PowerCut(who) | Do::TurnOff(who) if is_off(who) => false,
            Do::Accept | Do::AcceptLast | Do::Reject => {
                is(To, &|v| v.status == Status::AwaitingDecision)
            }
            Do::Skip => is(To, &going),
            Do::Pause(who) => is(who, &|v| going(v) && !v.paused),
            Do::Resume(who) => is(who, &|v| going(v) && v.paused),
            Do::Cancel(who) => is(who, &going),
            Do::Retry(who) => is(who, &|v| matches!(v.status, Status::Failed { .. })),
            Do::Remove(who) => is(who, &ended),
            Do::DiskFull => true,
            Do::Swept(true) => self.to.staging().is_some(),
            Do::Swept(false) => self.to.part().is_some(),
            Do::Crash(_) | Do::Off(_) | Do::Quit(_) | Do::Metered(_) | Do::Mail | Do::Drive => true,
            Do::PowerCut(_) | Do::TurnOff(_) | Do::DiskFails | Do::DiskDrops => true,
            Do::Lock | Do::Bar => true,
            Do::File | Do::Files | Do::Broken => !self.away(),
            Do::Share => true,
            Do::Another => self.gone() && !self.away() && self.from.waits(&self.id),
            Do::First => self.dir.join("from/0").exists(),
            Do::Taken => self.to.dir.join("got/0").exists() && !self.to.dir.join("taken").exists(),
            // Nothing's back once they went on without it.
            Do::Unplug => self.to.unplugged() != self.to.dir.join("got").exists(),
            Do::Unmount => !self.to.unplugged() || self.to.is_empty(),
            _ => unreachable!(),
        }));
        out
    }
}

/// A state, as the users have it.
#[derive(Clone, Debug, PartialEq)]
struct Seen {
    from: Option<View>,
    to: Option<View>,
    /// For each connection: how much each has said that isn't there yet.
    on_the_way: [Option<(usize, usize)>; 2],
    /// One looks for the other.
    wanted: bool,
    /// The sender has a part to prepare.
    due: bool,
    /// The sender waits for files that are there.
    waits: bool,
    /// The receiver waits for the user, who has seen to it already.
    stuck: bool,
    /// The receiver counts a chunk that is not there.
    lacks: bool,
    /// The first file isn't there, and only the last one is in trouble.
    held_up: bool,
    /// The sender doesn't know of all that has arrived.
    unknown: bool,
    /// The receiver may be the one that can't save it.
    bars: bool,
    /// Files were given up on, and no user said so.
    given_up: bool,
    /// How much the receiver's disk still has to do.
    busy: usize,
    /// Whether the sender or the receiver is off.
    off: [bool; 2],
    got: Got,
    /// What the apps of both show.
    shown: [Shows; 2],
    ghost: Ghost,
}

// ---------------------------------------------------------------------------
// What should be so
// ---------------------------------------------------------------------------

/// The user of either said no, and this device knows.
fn refused(v: &View) -> bool {
    matches!(v.status, Status::Cancelled { .. } | Status::Rejected { .. })
}

/// In every state, whatever has happened.
fn always(s: &Seen) -> std::result::Result<(), &'static str> {
    let is = |b: bool, what| if b { Ok(()) } else { Err(what) };
    let ghost = &s.ghost;
    is(
        s.shown.iter().all(|s| *s != Shows::Wrong),
        "an app shows something that isn't so",
    )?;
    is(!s.got.wrong, "something came that wasn't sent, or twice")?;
    is(!s.lacks, "a chunk counts as here that isn't")?;
    is(!s.given_up, "a file was given up on, and nobody was asked")?;
    is(
        ghost.asked
            || s.from
                .as_ref()
                .is_none_or(|v| v.unheard || v.status != Status::Offered),
        "the sender takes someone for asked who wasn't",
    )?;
    // What was said while there was no room to note it may be forgotten.
    if ghost.lost {
        return Ok(());
    }
    is(s.got.files <= ghost.yes, "files came without a yes")?;
    is(
        ghost
            .then
            .is_none_or(|(least, most)| (least..=most).contains(&s.got.files)),
        "files came after a no",
    )?;
    is(
        s.from.is_none() || !ghost.removed.0,
        "it's back on the sender's list",
    )?;
    is(
        s.to.is_none() || !ghost.removed.1,
        "it's back on the receiver's list",
    )?;
    if let Some(to) = &s.to {
        is(
            ghost.no != Some(To) || refused(to),
            "the receiver's no is gone",
        )?;
        // What's on a drive they went on without counts as failed.
        let all = match s.got.files + to.failed {
            all if ghost.without => all >= ghost.yes,
            all => all == ghost.yes,
        };
        is(
            to.status != Status::Completed || all,
            "completed without all files",
        )?;
    }
    if let Some(from) = &s.from {
        let there = s.got.files + from.failed >= ghost.yes;
        is(
            from.status != Status::Completed || there,
            "the sender takes it for completed",
        )?;
    }
    Ok(())
}

/// Once the users leave it alone, and the devices have said all they wanted.
fn at_rest(s: &Seen) -> std::result::Result<(), &'static str> {
    let is = |b: bool, what| if b { Ok(()) } else { Err(what) };
    let ghost = &s.ghost;
    let done = |v: &View| v.status == Status::Completed;
    let failed = |v: &View| matches!(v.status, Status::Failed { .. });
    let (from, to) = (s.from.as_ref(), s.to.as_ref());
    is(
        s.shown == [Shows::Right; 2],
        "an app doesn't show all that's there",
    )?;
    is(!s.waits, "it waits for files that are there")?;
    is(!s.stuck, "it waits for something that's over")?;
    is(!s.held_up, "one file holds up the others")?;
    if ghost.lost {
        return Ok(());
    }
    is(
        !s.got.partial || to.is_some_and(|v| !v.status.is_final()),
        "parts of files are left lying around",
    )?;
    // All of it is there: both know, also if someone would have rather not.
    if ghost.done {
        is(
            from.is_none_or(done),
            "the sender doesn't know that it's all there",
        )?;
        return is(
            from.is_none_or(|v| v.taken == ghost.yes && s.got.files + v.failed == v.taken),
            "the sender doesn't know which files are there",
        );
    }
    if ghost.no.is_some() {
        is(
            from.is_none_or(refused),
            "the sender doesn't know of the no",
        )?;
        return is(
            to.is_none_or(refused),
            "the receiver doesn't know of the no",
        );
    }
    // If neither wants to go on, they don't look for each other to say so.
    let apart = s.on_the_way == [None, None];
    if ghost.forgot {
        // It hears of that once its user says yes.
        let asked = |v: &View| v.status == Status::AwaitingDecision;
        let over = to.is_none_or(|v| v.status.is_final() || apart && asked(v));
        return is(
            over,
            "the receiver waits for a sender that knows nothing of it",
        );
    }
    let from = from.ok_or("gone from the sender's list, and nobody said no")?;
    let Some(to) = to else {
        is(
            !ghost.removed.1,
            "off the receiver's list, and the sender doesn't know",
        )?;
        return is(from.paused, "the receiver was never asked");
    };
    is(
        !refused(from) && !refused(to),
        "it ended, and nobody said no",
    )?;
    is(
        apart || !s.unknown,
        "the sender doesn't know how much is there",
    )?;
    if failed(from) || failed(to) {
        // It's the sender's file that's missing, unless the receiver can't save
        // it. It doesn't know that the others aren't wanted.
        is(
            apart || failed(from) || to.skips || s.bars,
            "the sender tries again, and the receiver doesn't",
        )?;
        let knows = |v: &View| failed(v) || (v.theirs && v.why == Some(PauseWhy::Failed));
        return is(
            apart || knows(from) && knows(to),
            "one failed, and the other doesn't know",
        );
    }
    is(
        apart || from.theirs == to.paused,
        "the sender is wrong about a pause",
    )?;
    is(
        apart || to.theirs == from.paused,
        "the receiver is wrong about a pause",
    )?;
    if ghost.yes == 0 {
        let asking = from.status == Status::Offered && to.status == Status::AwaitingDecision;
        is(asking, "the receiver isn't asked")?;
        return is(
            apart || !from.unheard,
            "the sender doesn't know that they're asked",
        );
    }
    is(
        from.paused || to.paused || to.skips && s.got.files == 0,
        "it stands still, and nobody paused it",
    )
}

// ---------------------------------------------------------------------------
// Going everywhere
// ---------------------------------------------------------------------------

/// What goes everywhere: some devices, and what can happen to them.
trait Goes {
    type Step: Copy + PartialEq + std::fmt::Debug + Send;
    type Seen: std::fmt::Debug + Send;

    /// As it was in the beginning.
    fn restart(&mut self);
    /// Whether a device died of it.
    fn act(&mut self, step: Self::Step) -> bool;
    /// All that decides what comes next, in words.
    fn state(&self) -> String;
    fn seen(&self) -> Self::Seen;
    fn possible(&self) -> Vec<Self::Step>;
    /// The same, but if a device dies of it, it does so later.
    fn later(_: Self::Step) -> Option<Self::Step> {
        None
    }
    /// What the devices do by themselves: the first of these that changes
    /// anything.
    fn alone(seen: &Self::Seen) -> Vec<Self::Step>;
    /// Whether they do this by themselves: at any time, or only if there's
    /// nothing else to do.
    fn itself(step: Self::Step) -> Option<Itself>;
    /// What should be so in every state, and once nobody does anything any more.
    fn always(seen: &Self::Seen) -> std::result::Result<(), &'static str>;
    fn at_rest(seen: &Self::Seen) -> std::result::Result<(), &'static str>;
}

#[derive(Clone, Copy, PartialEq)]
enum Itself {
    AnyTime,
    AtLast,
}

struct Place<G: Goes> {
    /// All of it in words, for the first ones.
    state: String,
    seen: G::Seen,
    /// How it was first reached.
    after: Option<(usize, G::Step)>,
    left: Vec<G::Step>,
    then: Vec<(G::Step, usize)>,
}

struct Graph<G: Goes> {
    ids: HashMap<Hash, usize>,
    all: Vec<Place<G>>,
    todo: VecDeque<usize>,
    busy: usize,
    /// How often what came next was compared.
    compared: usize,
}

/// Where to go on from, what to do there, and how to get there first: from
/// here, or from the start.
enum Pick<S> {
    Go(usize, S, Vec<S>, bool),
    /// The others are still finding places.
    Later,
    Done,
}

/// How many places are looked at before starting over is the better way.
const NEAR: usize = 200;

impl<G: Goes> Graph<G> {
    /// On from here if possible, or else from the nearest place nobody has
    /// gone everywhere from.
    fn pick(&mut self, at: usize) -> Pick<G::Step> {
        // Every place near here, and the one before it on the way there.
        let mut near = vec![(at, 0, None)];
        let mut been = HashSet::from([at]);
        let mut n = 0;
        while n < near.len() {
            let at = near[n].0;
            if let Some(step) = self.all[at].left.pop() {
                self.busy += 1;
                let mut way = Vec::new();
                let mut back = n;
                while let (_, before, Some(how)) = near[back] {
                    way.push(how);
                    back = before;
                }
                way.reverse();
                return Pick::Go(at, step, way, false);
            }
            for &(how, next) in &self.all[at].then {
                if near.len() < NEAR && been.insert(next) {
                    near.push((next, n, Some(how)));
                }
            }
            n += 1;
        }
        while let Some(&next) = self.todo.front() {
            let Some(step) = self.all[next].left.pop() else {
                self.todo.pop_front();
                continue;
            };
            self.busy += 1;
            return Pick::Go(next, step, self.way(next), true);
        }
        match self.busy {
            0 => Pick::Done,
            _ => Pick::Later,
        }
    }

    fn add(&mut self, key: Hash, place: Place<G>) -> usize {
        let id = self.all.len();
        self.ids.insert(key, id);
        self.todo.push_back(id);
        self.all.push(place);
        id
    }

    fn way(&self, mut id: usize) -> Vec<G::Step> {
        let mut way = Vec::new();
        while let Some((before, how)) = self.all[id].after {
            way.push(how);
            id = before;
        }
        way.reverse();
        way
    }

    /// Remember the shortest way to each place.
    fn shorten(&mut self) {
        let mut been = HashSet::from([0]);
        let mut near = VecDeque::from([0]);
        while let Some(at) = near.pop_front() {
            for (how, next) in self.all[at].then.clone() {
                if been.insert(next) {
                    self.all[next].after = Some((at, how));
                    near.push_back(next);
                }
            }
        }
    }

    /// Where it comes to if only the devices do something. None if that wasn't
    /// looked at.
    fn next(&self, id: usize) -> Option<usize> {
        let s = &self.all[id];
        let mut all = Vec::new();
        for step in G::alone(&s.seen) {
            all.push(s.then.iter().find(|(how, _)| *how == step)?.1);
        }
        all.iter().find(|next| **next != id).or(all.last()).copied()
    }

    /// What was done next where this led, some of the times: it's done again to
    /// see that it leads to the same. If not, something that decides what comes
    /// next isn't in the words.
    fn again(&self, how: (usize, G::Step), to: usize) -> Option<(G::Step, usize)> {
        let key = manifest::chunk_hash(format!("{how:?}").as_bytes());
        let then = &self.all[to].then;
        let one = then.get(usize::from(key[1]) % then.len().max(1));
        one.filter(|_| key[0] % 8 == 0).copied()
    }

    /// Where the devices can come to by themselves, in any order. None if that
    /// wasn't looked at.
    fn alone(&self, id: usize) -> Option<Vec<usize>> {
        let s = &self.all[id];
        if s.left.iter().any(|step| G::itself(*step).is_some()) {
            return None;
        }
        let of = |when| {
            let its = s
                .then
                .iter()
                .filter(move |(how, _)| G::itself(*how) == Some(when));
            its.map(|(_, next)| *next)
                .filter(|next| *next != id)
                .collect()
        };
        let all: Vec<_> = of(Itself::AnyTime);
        Some(if all.is_empty() {
            of(Itself::AtLast)
        } else {
            all
        })
    }

    /// All places they stay among once they're there, whatever comes first: each
    /// leads to all others of its kind, and nowhere else (Tarjan's way).
    fn ends(&self) -> Vec<usize> {
        const NEW: usize = usize::MAX;
        let n = self.all.len();
        let (mut nth, mut low) = (vec![NEW; n], vec![NEW; n]);
        // Whether it leads to another kind, or that isn't known.
        let (mut on, mut out) = (vec![false; n], vec![false; n]);
        let (mut open, mut ends, mut count) = (Vec::new(), Vec::new(), 0);
        for start in 0..n {
            let mut way = Vec::<(usize, Vec<usize>)>::new();
            let mut to = Some(start).filter(|at| nth[*at] == NEW);
            loop {
                if let Some(at) = to.take() {
                    (nth[at], low[at], on[at]) = (count, count, true);
                    count += 1;
                    open.push(at);
                    let next = self.alone(at);
                    out[at] = next.is_none();
                    way.push((at, next.unwrap_or_default()));
                }
                let Some((at, next)) = way.last_mut() else {
                    break;
                };
                let at = *at;
                match next.pop() {
                    Some(next) if nth[next] == NEW => to = Some(next),
                    Some(next) if on[next] => low[at] = low[at].min(nth[next]),
                    Some(_) => out[at] = true,
                    None => {
                        way.pop();
                        let first = low[at] == nth[at];
                        if first {
                            let from = open.iter().rposition(|p| *p == at).unwrap();
                            let kind = open.split_off(from);
                            kind.iter().for_each(|p| on[*p] = false);
                            if !out[at] {
                                ends.extend(kind);
                            }
                        }
                        if let Some((before, _)) = way.last() {
                            low[*before] = low[*before].min(low[at]);
                            out[*before] |= first || out[at];
                        }
                    }
                }
            }
        }
        ends
    }
}

impl Goes for World {
    type Step = Step;
    type Seen = Seen;

    fn restart(&mut self) {
        self.restart()
    }
    fn act(&mut self, step: Step) -> bool {
        self.act(step)
    }
    fn state(&self) -> String {
        self.state()
    }
    fn seen(&self) -> Seen {
        self.seen()
    }
    fn possible(&self) -> Vec<Step> {
        self.possible(&self.what)
    }
    fn later(Step(what, dies): Step) -> Option<Step> {
        dies.map(|(who, when)| Step(what, Some((who, when + 1))))
    }
    fn alone(s: &Seen) -> Vec<Step> {
        let hear = |(link, n): (usize, &Option<_>)| match n {
            Some((1.., _)) => Some(Do::Hear(link, From)),
            Some((_, 1..)) => Some(Do::Hear(link, To)),
            _ => None,
        };
        let apart = s.on_the_way == [None, None];
        let step = match s.on_the_way.iter().enumerate().find_map(hear) {
            _ if s.off[0] => Do::On(From),
            _ if s.off[1] => Do::On(To),
            _ if s.busy > 0 => Do::Disk(0),
            Some(hear) => hear,
            None if s.due => Do::Prepare,
            None if apart && s.wanted => Do::Join(0),
            None => Do::Wait,
        };
        vec![Step(step, None)]
    }
    fn itself(Step(what, dies): Step) -> Option<Itself> {
        match what {
            _ if dies.is_some() => None,
            Do::Hear(..) | Do::Disk(_) | Do::Prepare | Do::Join(_) | Do::On(_) => {
                Some(Itself::AnyTime)
            }
            Do::Wait => Some(Itself::AtLast),
            _ => None,
        }
    }
    fn always(seen: &Seen) -> std::result::Result<(), &'static str> {
        always(seen)
    }
    fn at_rest(seen: &Seen) -> std::result::Result<(), &'static str> {
        at_rest(seen)
    }
}

/// One that panics takes the others with it.
struct Stop<'a>(&'a std::sync::atomic::AtomicBool);

impl Drop for Stop<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.store(true, Ordering::Relaxed);
        }
    }
}

/// The number of the place where `world` is.
fn place<G: Goes>(graph: &Mutex<Graph<G>>, world: &G, after: Option<(usize, G::Step)>) -> usize {
    // Also what the rules look at: they're asked once for each state.
    let seen = world.seen();
    let state = format!("{}\n{seen:?}", world.state());
    let key = manifest::chunk_hash(state.as_bytes());
    if let Some(id) = graph.lock().unwrap().ids.get(&key) {
        return *id;
    }
    // In another order everywhere: with less time than it takes, it gets around
    // all the same.
    let mut left = world.possible();
    left.sort_by_cached_key(|step| manifest::chunk_hash(format!("{step:?}{key:?}").as_bytes()));
    let mut new = Place {
        state,
        seen,
        after,
        left,
        then: Vec::new(),
    };
    let mut g = graph.lock().unwrap();
    if g.all.len() > 50_000 {
        new.state = String::new();
    }
    match g.ids.get(&key) {
        Some(id) => *id,
        None => g.add(key, new),
    }
}

/// Go everywhere with files this long, over one connection.
fn explore(sizes: &[usize], what: &[Do]) {
    explore_over(false, false, sizes, what);
}

/// With each of the files in a part of its own.
fn explore_parts(sizes: &[usize], what: &[Do]) {
    explore_over(false, true, sizes, what);
}

/// With all that's asked for at once in one message.
fn explore_together(sizes: &[usize], what: &[Do]) {
    let sends = Sends {
        together: true,
        ..Default::default()
    };
    explore_over(false, sends, sizes, what);
}

/// Go on until it's `there`, if nothing goes wrong.
fn go_on(world: &mut World, there: impl Fn(&World) -> bool) {
    let from = world.did.len();
    while !there(world) {
        assert!(
            world.did.len() < from + 100,
            "it doesn't get there: {:?}",
            world.did
        );
        let seen = world.seen();
        let asks = |v: &View| v.status == Status::AwaitingDecision;
        let next = match seen.on_the_way[0] {
            _ if seen.to.as_ref().is_some_and(asks) => Do::Accept,
            _ if seen.busy > 0 => Do::Disk(0),
            _ if !world.to.asks().is_empty() => Do::Resume(To),
            None => Do::Join(0),
            Some((_, 1..)) => Do::Hear(0, To),
            Some((1.., _)) => Do::Hear(0, From),
            Some(_) => Do::Wait,
        };
        world.act(Step(next, None));
    }
}

fn explore_over(two: bool, sends: impl Into<Sends>, sizes: &[usize], what: &[Do]) {
    let sends = sends.into();
    // Only one of a test's, if that's asked for.
    static NTH: AtomicU64 = AtomicU64::new(0);
    let nth = NTH.fetch_add(1, Ordering::Relaxed).to_string();
    if std::env::var("IDEAL_ONLY").is_ok_and(|only| only != nth) {
        return;
    }
    // In memory: a few hundred bytes, synced many thousands of times.
    let tmp = tempfile::tempdir_in("/dev/shm").unwrap();
    let first = World::new(tmp.path().join("first"), sizes, sends);
    let ids = [&first.from.id, &first.to.id];
    let (saved, first) = ((&first.first, &first.boxed), first.id);
    let new = |n: usize| {
        let (dir, ids) = (tmp.path().join(n.to_string()), ids.map(Clone::clone));
        let saved = (saved.0.clone(), saved.1.clone());
        let mut world = World::copy(dir, sizes, sends, first, saved, ids);
        world.prepare(two, what);
        world
    };
    go_everywhere(new, |all| {
        for how in what {
            let done = |p: &Place<World>| p.then.iter().any(|(s, _)| s.0 == *how);
            assert!(all.iter().any(done), "it never came to {how:?}");
        }
    });
}

/// With one of these for each processor. `then` is for all that was found, if
/// that's everything.
fn go_everywhere<G: Goes>(new: impl Fn(usize) -> G + Sync, then: impl FnOnce(&[Place<G>])) {
    let began = std::time::Instant::now();
    let graph = Mutex::new(Graph::<G> {
        ids: HashMap::new(),
        all: Vec::new(),
        todo: VecDeque::new(),
        busy: 0,
        compared: 0,
    });
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    // Only a look at a part of something big, if that's asked for.
    let secs = std::env::var("IDEAL_SECS").ok();
    let short = secs.is_some();
    let secs = secs.map_or(7200, |n| n.parse().unwrap());
    let stop = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        for n in 0..threads {
            let (graph, new, stop) = (&graph, &new, &stop);
            scope.spawn(move || {
                let mut world = new(n);
                place(graph, &world, None);
                let mut at = 0;
                let _stop = Stop(stop);
                while !stop.load(Ordering::Relaxed) && began.elapsed().as_secs() < secs {
                    let next = graph.lock().unwrap().pick(at);
                    let (from, step, way, again) = match next {
                        Pick::Go(from, step, way, again) => (from, step, way, again),
                        Pick::Later => {
                            std::thread::sleep(Duration::from_millis(1));
                            continue;
                        }
                        Pick::Done => return,
                    };
                    if again {
                        world.restart();
                    }
                    if again || !way.is_empty() {
                        way.iter().for_each(|how| _ = world.act(*how));
                        let there = place(graph, &world, None);
                        let now = world.state();
                        if there != from {
                            let g = graph.lock().unwrap();
                            let (then, first) = (&g.all[from].state, g.way(from));
                            let on = if again { "" } else { "going on, " };
                            panic!("{on}{way:?} leads to\n{now}\nand {first:?} did to\n{then}");
                        }
                    }
                    let died = world.act(step);
                    let to = place(graph, &world, Some((from, step)));
                    at = to;
                    let known = graph.lock().unwrap().again((from, step), to);
                    if let Some((step, to)) = known {
                        // Another way led here before: from now on it's the same.
                        world.act(step);
                        at = place(graph, &world, Some((at, step)));
                        let mut g = graph.lock().unwrap();
                        g.compared += 1;
                        if at != to {
                            let ways = [from, at].map(|at| g.way(at));
                            let [then, now] = [to, at].map(|at| &g.all[at].state);
                            panic!("{step:?} leads to\n{now}\nand to\n{then}\nafter {ways:?}");
                        }
                    }
                    let mut g = graph.lock().unwrap();
                    g.all[from].then.push((step, to));
                    // It may write more than that.
                    if let Some(later) = G::later(step).filter(|_| died) {
                        g.all[from].left.push(later);
                        g.todo.push_front(from);
                    }
                    g.busy -= 1;
                }
            });
        }
    });
    let mut g = graph.into_inner().unwrap();
    g.shorten();
    let mut wrong: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    let mut note = |what: std::result::Result<(), &'static str>, id: usize| {
        let Err(what) = what else { return };
        let (n, shortest) = wrong.entry(what).or_insert((0, id));
        *n += 1;
        if g.way(id).len() < g.way(*shortest).len() {
            *shortest = id;
        }
    };
    let mut rest = vec![false; g.all.len()];
    let mut round = vec![usize::MAX; g.all.len()];
    for start in 0..g.all.len() {
        note(G::always(&g.all[start].seen), start);
        // Where it ends up if nobody does anything: around in a circle.
        let mut at = start;
        while round[at] == usize::MAX {
            round[at] = start;
            match g.next(at) {
                Some(next) => at = next,
                None => break,
            }
        }
        while round[at] == start && !rest[at] {
            let Some(next) = g.next(at) else { break };
            rest[at] = true;
            note(G::at_rest(&g.all[at].seen), at);
            at = next;
        }
    }
    for at in g.ends() {
        rest[at] = true;
        note(G::at_rest(&g.all[at].seen), at);
    }
    let left = g.all.iter().filter(|p| !p.left.is_empty()).count();
    println!(
        "{} states, {left} unfinished, {} compared, {} at rest, {:?}",
        g.all.len(),
        g.compared,
        rest.iter().filter(|r| **r).count(),
        began.elapsed()
    );
    for (what, (n, id)) in &wrong {
        println!(
            "\n{what} ({n} states), after {:?}:\n{:?}",
            g.way(*id),
            g.all[*id].seen
        );
    }
    assert!(wrong.is_empty());
    if left > 0 {
        assert!(short, "there's more than could be seen in that time");
        return;
    }
    then(&g.all);
}

const SMALL: usize = 100;
/// Files of this length are all the same.
const TWIN: usize = SMALL + 1;
/// So are these, and both of their chunks are.
const TWINS: usize = 2 * manifest::MIN_CHUNK_SIZE as usize;
/// More than one chunk.
const LARGE: usize = manifest::MIN_CHUNK_SIZE as usize + SMALL;

/// The full ones go through every state, which takes a while. This one leaves
/// most of what users can do out, and goes with every test run.
#[test]
fn in_short() {
    use Do::*;
    explore(&[SMALL], &[Accept, Cancel(From), Crash(To)]);
    explore(&[SMALL], &[Accept, Pause(From)]);
    explore(&[SMALL], &[Accept, First]);
    explore(&[SMALL], &[Mail, Reject, Remove(To)]);
    explore_parts(&[0, 0], &[Accept, Cancel(To)]);
}

#[test]
#[ignore = "see formal/check.sh"]
fn answers() {
    use Do::*;
    let what = [
        Accept,
        Reject,
        Cancel(From),
        Cancel(To),
        Remove(From),
        Remove(To),
        Crash(From),
        Crash(To),
    ];
    explore(&[SMALL], &what);
}

#[test]
#[ignore = "see formal/check.sh"]
fn pauses() {
    use Do::*;
    explore(
        &[SMALL],
        &[Accept, Pause(From), Resume(From), Crash(From), Crash(To)],
    );
    let what = [Accept, Pause(To), Resume(To), Metered(To), Crash(To)];
    explore(&[SMALL], &what);
    let what = [Accept, Pause(From), Pause(To), Resume(From), Resume(To)];
    explore(&[LARGE], &what);
}

#[test]
#[ignore = "see formal/check.sh"]
fn failures() {
    use Do::*;
    let what = [
        Accept,
        File,
        Resume(From),
        Retry(From),
        Retry(To),
        Remove(From),
        Remove(To),
        Crash(To),
    ];
    explore(&[SMALL], &what);
    let what = [
        Accept,
        File,
        DiskFull,
        Resume(From),
        Resume(To),
        Retry(From),
        Retry(To),
        Remove(To),
        Crash(From),
    ];
    explore(&[SMALL], &what);
}

/// The drive with the files is removed, and may be put back.
#[test]
#[ignore = "see formal/check.sh"]
fn a_removed_drive() {
    use Do::*;
    let what = [Accept, Drive, Resume(From), Crash(From)];
    explore(&[SMALL, 0], &what);
    explore(&[SMALL], &[Accept, Drive, Pause(From), Resume(From), File]);
    explore(&[SMALL, 0], &[Accept, Share, Resume(From), Crash(From)]);
}

/// Files come back one by one, or others are there that are called the same.
#[test]
#[ignore = "see formal/check.sh"]
fn others_come_back() {
    use Do::*;
    explore(&[SMALL, SMALL], &[Accept, Files, File]);
    explore(&[SMALL], &[Accept, File, Another, Crash(From)]);
    explore(&[SMALL, SMALL], &[Accept, File, Another, Resume(From)]);
}

/// One file can't be read, as the disk is damaged there: it's waited for, until
/// the user goes on without it.
#[test]
#[ignore = "see formal/check.sh"]
fn a_broken_file() {
    use Do::*;
    explore(
        &[SMALL, SMALL],
        &[Accept, Broken, Resume(From), Crash(From)],
    );
    explore_parts(&[SMALL, SMALL], &[Accept, Broken, Resume(From), Crash(To)]);
}

/// One file can't be read any more, or not be saved: all others arrive, and both
/// know which didn't.
#[test]
#[ignore = "see formal/check.sh"]
fn one_bad_file() {
    use Do::*;
    let what = [Accept, Lock, Crash(From)];
    explore(&[SMALL, SMALL], &what);
    explore_parts(&[SMALL, SMALL], &what);
    explore(&[SMALL, SMALL], &[Accept, Lock, Resume(From), Crash(To)]);
    explore(&[SMALL, SMALL], &[Accept, Bar, Resume(To), Crash(To)]);
    let what = [Accept, Bar, Resume(To), Retry(To), Retry(From)];
    explore(&[SMALL], &what);
    explore(&[SMALL], &[Accept, Bar, Resume(To), Retry(To), Crash(To)]);
    explore_parts(&[SMALL, SMALL], &[Accept, Bar, Crash(To)]);
}

/// The sender loses its notes, at any time.
#[test]
#[ignore = "see formal/check.sh"]
fn a_sender_that_forgets() {
    use Do::*;
    let what = [Accept, Forget, Remove(To), Crash(To)];
    explore(&[SMALL], &what);
    explore_parts(&[SMALL, 0], &what);
}

/// The drive with the files is removed while there are still parts to prepare.
#[test]
#[ignore = "see formal/check.sh"]
fn parts_from_a_drive() {
    use Do::*;
    explore_parts(&[SMALL, SMALL], &[Accept, Drive, Crash(From)]);
    let what = [Accept, Drive, Pause(From), Resume(From)];
    explore_parts(&[SMALL, SMALL], &what);
}

/// While files are read, the apps are only told how far that is: there may be
/// thousands of them.
#[test]
fn reading_is_told_in_a_few_words() {
    let tmp = tempfile::tempdir().unwrap();
    let mut world = World::new(tmp.path().join("w"), &[SMALL; 2], false);
    let runtime = world.rt.handle().clone();
    let _in = runtime.enter();
    let (node, to) = (world.from.node.clone(), world.to.id.peer_id());
    let files = vec![world.dir.join("from")];
    let sent = node.register_send(node.pending_send(to, files, SendOptions::default()));
    let id = world.rt.block_on(sent).unwrap();
    let (app, mut told) = (&mut world.from.app, node.subscribe());
    app.listen(&node);
    let progress = node.inner.st.lock().unwrap().preparing[&id]
        .progress
        .clone();
    for (bytes, files) in [(50, 0), (150, 1), (200, 2)] {
        progress.bytes.store(bytes, Ordering::Relaxed);
        progress.files_done.store(files, Ordering::Relaxed);
        node.tick();
        app.listen(&node);
        assert_eq!(app.compare(&node).0, Shows::Right);
        assert_eq!(app.shows[&id].hashing().unwrap().bytes_done, bytes);
        assert!(matches!(told.try_recv(), Ok(Event::Hashing { .. })));
        assert!(told.try_recv().is_err());
    }
}

/// Cancelled and tried again at once: whoever still reads the files for the
/// first time has nothing to do with that any more.
#[test]
fn trying_again_is_something_new() {
    let tmp = tempfile::tempdir().unwrap();
    let world = World::new(tmp.path().join("w"), &[SMALL; 2], false);
    let runtime = world.rt.handle().clone();
    let _in = runtime.enter();
    let (node, to) = (world.from.node.clone(), world.to.id.peer_id());
    let files = vec![world.dir.join("from")];
    let pending = node.pending_send(to, files, SendOptions::default());
    let id = world.rt.block_on(node.register_send(pending)).unwrap();
    let progress = || {
        let st = node.inner.st.lock().unwrap();
        st.preparing.get(&id).map(|p| p.progress.clone())
    };
    let first = progress().unwrap();
    node.cancel(id, "").unwrap();
    let again = node.prep_again(&id, None).unwrap();
    node.prep_failed(&id, &first, &stopped());
    let old = world.rt.block_on(node.hash_and_offer(id, &first));
    assert!(matches!(old, Err(Error::Cancelled(_))));
    assert_eq!(node.transfer(&id).unwrap().status, Status::Offered);
    // Its files are only listed when it was cancelled, or they're gone.
    let old = world
        .rt
        .block_on(node.list_send(again.clone(), Some(&first)));
    assert!(matches!(old, Err(Error::Cancelled(_))));
    world.rt.block_on(node.run_send(again));
    assert!(progress().is_none(), "it's offered");
    assert_eq!(node.transfer(&id).unwrap().files.len(), 2);
}

/// The other device may say as often as it likes what it can do. Modules are
/// asked what that means only if it's something else, and once at a time.
#[test]
fn modules_are_asked_once_at_a_time() {
    struct Slow(Arc<AtomicU8>);
    #[async_trait::async_trait]
    impl Changer for Slow {
        fn name(&self) -> &str {
            "slow"
        }
        fn does(&self) -> change::Does {
            change::Does {
                pack: true,
                ..Default::default()
            }
        }
        async fn begin(&self, _: &About) -> Result<bool> {
            self.0.fetch_add(1, Ordering::Relaxed);
            tokio::time::sleep(Duration::from_secs(1)).await;
            Ok(true)
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    let mut world = World::new(tmp.path().join("w"), &[SMALL], false);
    let runtime = world.rt.handle().clone();
    let _in = runtime.enter();
    let (node, id, asked) = (world.from.node.clone(), world.id, Arc::default());
    node.inner.changers.add(Arc::new(Slow(Arc::clone(&asked))));
    node.with(&id, |t| t.rec.modules = vec!["slow".into()]);
    world.act(Step(Do::Join(0), None));
    let hear = |with: String| {
        let mut hello = world.to.node.hello();
        let Msg::Hello { features, .. } = &mut hello else {
            unreachable!()
        };
        features.push(with);
        let end = world.from.ends[0].as_ref().unwrap();
        node.on_msg(&end.ctx, hello).unwrap();
        world
            .rt
            .block_on(tokio::time::sleep(Duration::from_millis(1)));
    };
    for n in 0..100 {
        hear(format!("pack:slow={n}"));
    }
    assert_eq!(asked.load(Ordering::Relaxed), 1);
    world
        .rt
        .block_on(tokio::time::sleep(Duration::from_secs(5)));
    assert_eq!(asked.load(Ordering::Relaxed), 2);
    assert_eq!(node.with(&id, |t| t.chain.as_ref().unwrap().len()), Some(1));
    for _ in 0..100 {
        hear("pack:slow=99".into());
    }
    world
        .rt
        .block_on(tokio::time::sleep(Duration::from_secs(5)));
    assert_eq!(asked.load(Ordering::Relaxed), 2);
}

/// What the other device can do changes just before it's offered something that
/// takes it: that's noticed at once, and not only once it's accepted.
#[test]
fn a_module_that_goes_meanwhile_is_missed() {
    struct Strict(Mutex<Option<Box<dyn FnOnce() + Send>>>);
    #[async_trait::async_trait]
    impl Changer for Strict {
        fn name(&self) -> &str {
            "strict"
        }
        fn does(&self) -> change::Does {
            change::Does {
                pack: true,
                ..Default::default()
            }
        }
        async fn begin(&self, about: &About) -> Result<bool> {
            let there = about.theirs.is_some();
            if let Some(meanwhile) = self.0.lock().unwrap().take() {
                meanwhile();
            }
            there.then_some(true).ok_or(Error::Closed)
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    let mut world = World::new(tmp.path().join("w"), &[SMALL], false);
    let runtime = world.rt.handle().clone();
    let _in = runtime.enter();
    let node = world.from.node.clone();
    world.act(Step(Do::Join(0), None));
    let ctx = world.from.ends[0].as_ref().unwrap().ctx.clone();
    let hello = |with: &[&str]| {
        let mut hello = world.to.node.hello();
        let Msg::Hello { features, .. } = &mut hello else {
            unreachable!()
        };
        features.extend(with.iter().map(|w| w.to_string()));
        hello
    };
    node.on_msg(&ctx, hello(&["pack:strict=1"])).unwrap();
    let (goes, there) = (hello(&[]), node.clone());
    let meanwhile = Box::new(move || there.on_msg(&ctx, goes).unwrap());
    let strict = Strict(Mutex::new(Some(meanwhile)));
    node.inner.changers.add(Arc::new(strict));
    let how = SendOptions {
        modules: Some(vec!["strict".into()]),
        ..Default::default()
    };
    let (to, files) = (world.to.id.peer_id(), vec![world.dir.join("from")]);
    let id = world.rt.block_on(node.send(to, files, how)).unwrap();
    let soon = tokio::time::sleep(Duration::from_millis(1));
    world.rt.block_on(soon);
    let status = node.transfer(&id).unwrap().status;
    assert!(matches!(status, Status::Failed { .. }), "{status:?}");
}

/// Someone who's found in two ways, which name their addresses in another
/// order, isn't news each time.
#[test]
fn the_same_addresses_are_no_news() {
    let tmp = tempfile::tempdir().unwrap();
    let world = World::new(tmp.path().join("w"), &[SMALL], false);
    let (node, peer) = (&world.from.node, world.to.id.peer_id());
    let mut told = node.subscribe();
    let mut addresses = ["tcp://1.2.3.4:5", "tcp://1.2.3.4:6"].map(|a| a.parse().unwrap());
    for _ in 0..5 {
        node.add_peer_record(&PeerRecord {
            peer,
            seq: 0,
            expires_at: u64::MAX,
            name: None,
            handle: None,
            addresses: addresses.to_vec(),
        });
        addresses.reverse();
    }
    let news = std::iter::from_fn(|| told.try_recv().ok());
    assert_eq!(news.count(), 1);
}

/// What a device says of itself last is what counts, also if its clock was hours
/// ahead before.
#[test]
fn the_last_record_counts() {
    let tmp = tempfile::tempdir().unwrap();
    let world = World::new(tmp.path().join("w"), &[SMALL], false);
    let node = &world.from.node;
    let seq = || node.signed_record().unwrap().verify(0).unwrap().seq;
    let ahead = crate::store::now_millis() + 3 * 3_600_000;
    assert!(seq() < seq());
    *node.inner.said.lock().unwrap() = ahead;
    assert!(ahead < seq() && seq() < seq());
    // Also after a restart, whether it was put back before that or not.
    let store = crate::store::FsStore::open(tmp.path().join("said")).unwrap();
    assert_eq!(store.load_said(), 0);
    store.save_said(ahead).unwrap();
    assert_eq!(store.load_said(), ahead);
}

/// One transfer for each of these, that many chunks long, and a bit.
fn several(dir: PathBuf, chunks: &[usize]) -> (World, Vec<TransferId>) {
    let long = |n: usize| n * manifest::MIN_CHUNK_SIZE as usize + SMALL;
    let world = World::new(dir, &[long(chunks[0])], false);
    let mut all = vec![world.id];
    for (n, chunks) in chunks.iter().enumerate().skip(1) {
        let path = world.dir.join(format!("from/more {n}"));
        std::fs::write(&path, content(0, long(*chunks))).unwrap();
        let (node, to) = (&world.from.node, world.to.id.peer_id());
        let sent = node.send(to, vec![path], SendOptions::default());
        all.push(world.rt.block_on(sent).unwrap());
    }
    (world, all)
}

/// Several transfers share what one connection, or the speed limit, allows.
#[test]
fn each_gets_its_turn() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut world, all) = several(tmp.path().join("w"), &[8; 5]);
    let runtime = world.rt.handle().clone();
    let _in = runtime.enter();
    let chunk = manifest::MIN_CHUNK_SIZE as u64;
    world.to.node.set_rate_limits(RateLimits {
        download: Some(chunk),
        upload: None,
    });
    world.act(Step(Do::Join(0), None));
    let mut done = vec![0; all.len()];
    while done.iter().any(|done| *done < 8 * chunk) {
        match world.seen().on_the_way[0] {
            Some((1.., _)) => _ = world.act(Step(Do::Hear(0, From), None)),
            Some((_, 1..)) => _ = world.act(Step(Do::Hear(0, To), None)),
            _ => {
                let second = tokio::time::advance(Duration::from_secs(1));
                world.rt.block_on(second);
                world.to.node.tick();
                world.settle();
            }
        }
        for (t, done) in all.iter().zip(&mut done) {
            let Some(t) = world.to.node.transfer(t) else {
                continue;
            };
            if t.status == Status::AwaitingDecision {
                world.to.node.accept(t.id, Default::default()).unwrap();
            }
            *done = t.bytes_done;
        }
        let far = done.iter().max().unwrap() - done.iter().min().unwrap();
        assert!(far <= 4 * chunk, "{done:?}");
        assert!(world.did.len() < 2000);
    }
}

/// What was here before a restart is read again, the least of it first. But
/// not if it ended properly, and nobody has touched it since.
#[test]
fn what_is_checked_after_a_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut world, mut all) = several(tmp.path().join("w"), &[1, 2, 3, 4, 5]);
    let runtime = world.rt.handle().clone();
    let _in = runtime.enter();
    world.act(Step(Do::Join(0), None));
    // All that there is of them, but for the last chunk of each.
    let there = |w: &World| {
        let there = |(n, t): (u64, &_)| {
            let t = w.to.node.transfer(t);
            t.is_some_and(|t| t.bytes_done == (n + 1) * manifest::MIN_CHUNK_SIZE as u64)
        };
        (0..).zip(&all).all(there)
    };
    while !there(&world) {
        let what = match world.seen().on_the_way[0] {
            Some((1.., _)) => Do::Hear(0, From),
            Some((_, 1..)) => Do::Hear(0, To),
            _ => Do::Wait,
        };
        world.act(Step(what, None));
        assert!(world.did.len() < 300, "some of them never come");
        for t in world.to.node.transfers() {
            if t.status == Status::AwaitingDecision {
                world.to.node.accept(t.id, Default::default()).unwrap();
            }
        }
        let last = |t: &_| all.iter().position(|a| a == t).unwrap() as u64 + 1;
        let said = &mut world.from.ends[0].as_mut().unwrap().said;
        said.retain(|m| !matches!(m, Msg::Chunk { id, index, .. } if *index == last(id)));
    }
    world.to.node.pause(all[0]).unwrap();
    all.rotate_left(1);
    all.iter().for_each(|t| world.to.node.save_chunks(*t, true));
    world.settle();

    world.crash(To);
    while world.to.work(0) {}
    let mut order = Vec::new();
    while let Ok(e) = world.to.app.told.try_recv() {
        match e {
            Event::TransferUpdated { transfer: t } if !t.checking => order.push(t.id),
            _ => {}
        }
    }
    order.dedup();
    assert_eq!(order, all);

    // Who reads it finds that it isn't what it was. An older one, from a
    // backup, say, has to be read, but not one that nobody has touched.
    let mut found = |older: Option<TransferId>| {
        world.to.node.shutdown();
        for id in &all {
            let part = world.dir.join(format!("to/got/.fileshare-{id}/0.part"));
            let part = File::options().write(true).open(part).unwrap();
            let mut at = part.metadata().unwrap().modified().unwrap();
            fsio::write_at(&part, b"not this", 0).unwrap();
            if older == Some(*id) {
                at -= Duration::from_secs(3600);
            }
            part.set_modified(at).unwrap();
        }
        let d = &mut world.to;
        d.node = Device::start(&d.id, d.sends, &d.dir, &d.store);
        let had = |d: &Device| {
            let had = all.iter().map(|t| d.node.transfer(t).unwrap().bytes_done);
            had.collect::<Vec<_>>()
        };
        let before = had(d);
        d.node.recheck(None);
        d.settle();
        let left = all.iter().zip(before.into_iter().zip(had(d)));
        let found = left.filter(|(_, (before, now))| now < before);
        found.map(|(id, _)| *id).collect::<Vec<_>>()
    };
    assert_eq!(found(None), []);
    assert_eq!(found(Some(all[2])), [all[2]]);
}

/// The disk fails twice, the second time while it goes on after the first: what
/// the user is asked then stays.
#[test]
fn a_question_in_the_middle_stays() {
    for place in 0..=PLACES {
        let tmp = tempfile::tempdir().unwrap();
        let mut world = World::new(tmp.path().join("w"), &[SMALL, 9 * 4096], false);
        world.prepare(false, &[Do::Disk(0), Do::DiskFails]);
        let is = |w: &World, what: &str| {
            let busy = w.to.busy().into_iter().enumerate();
            let is = busy.filter(|(_, job)| job.contains(what));
            is.map(|(n, _)| n).collect::<Vec<_>>()
        };
        let goes = |world: &mut World, but: &str| {
            let seen = world.seen();
            let asked = seen
                .to
                .is_some_and(|v| v.status == Status::AwaitingDecision);
            let busy = world.to.busy();
            let other = busy.iter().position(|job| !job.starts_with(but));
            let next = match (seen.on_the_way[0], other) {
                _ if asked => Do::Accept,
                (_, Some(n)) => Do::Disk(n),
                (None, _) => Do::Join(0),
                (Some((1.., _)), _) => Do::Hear(0, From),
                (Some((_, 1..)), _) => Do::Hear(0, To),
                _ => Do::Wait,
            };
            world.act(Step(next, None));
        };
        const WRITE: &str = "(\"write\"";
        let comes = |w: &World| {
            let said = w.from.ends[0].as_ref().map(|end| &end.said);
            said.is_some_and(|said| matches!(said.front(), Some(Msg::Chunk { .. })))
        };
        while is(&world, WRITE).is_empty() || !comes(&world) {
            goes(&mut world, WRITE);
        }
        world.act(Step(Do::DiskFails, None));
        world.act(Step(Do::Disk(is(&world, WRITE)[0]), None));
        while is(&world, "found").is_empty() {
            goes(&mut world, WRITE);
        }
        assert!(comes(&world) && is(&world, "found") == [0]);
        world.act(Step(Do::During(0, place, &Do::Heard), None));
        while world.to.asks().is_empty() || !world.to.busy().is_empty() {
            assert!(world.did.len() < 200, "{place}: nobody's asked");
            goes(&mut world, "-");
        }
    }
}

/// The folder is looked at while something of it changes: what was found then
/// says nothing any more.
#[test]
fn an_older_look() {
    let is = |w: &World, what: &str| w.to.busy().iter().position(|job| job.contains(what));
    let done = |w: &World| {
        let to = w.to.view(&w.id);
        to.is_some_and(|v| v.status == Status::Completed) && w.to.busy().is_empty()
    };
    let tmp = tempfile::tempdir().unwrap();
    let new = |name: String, what| {
        let mut world = World::new(tmp.path().join(name), &[SMALL; 2], false);
        world.prepare(false, &[Do::Disk(0), what]);
        // They finish together, unless time passes in between.
        go_on(&mut world, |w| {
            w.to.here().len() == 1 && w.to.busy().is_empty()
        });
        world.act(Step(Do::Wait, None));
        world
    };
    for place in 0..=PLACES {
        // The first is moved to its place, after the second couldn't be written.
        let mut world = new(format!("moved {place}"), Do::DiskFails);
        go_on(&mut world, |w| is(w, "Move {").is_some());
        world.act(Step(Do::Hear(0, From), None));
        world.act(Step(Do::DiskFails, None));
        for what in ["\"write\"", "\"wrote\""] {
            let next = is(&world, what).unwrap();
            world.act(Step(Do::Disk(next), None));
        }
        world.act(Step(Do::DiskFails, None));
        assert_eq!(
            (is(&world, "Move {"), is(&world, "\"look\"")),
            (Some(0), Some(1))
        );
        world.act(Step(Do::During(1, place, &Do::Disk(0)), None));
        if let Some(next) = is(&world, "\"moved\"") {
            world.act(Step(Do::Disk(next), None));
        }
        go_on(&mut world, done);
        assert!(
            world.got.files == 2 && !world.got.wrong,
            "{place}: {:?}",
            world.got
        );

        // Its user goes on without the drive that the first is on.
        let mut world = new(format!("without {place}"), Do::Unplug);
        go_on(&mut world, |w| w.got.files == 1 && w.to.busy().is_empty());
        world.act(Step(Do::Unplug, None));
        go_on(&mut world, |w| {
            w.to.waits(&w.id) && is(w, "\"look\"").is_some()
        });
        let look = is(&world, "\"look\"").unwrap();
        world.act(Step(Do::During(look, place, &Do::Resume(To)), None));
        // What was there comes again, or it says that it isn't there.
        go_on(&mut world, done);
    }
}

/// Everything else goes on while the disk hangs, whatever it's doing.
#[test]
fn a_disk_that_hangs() {
    for lists in [false, true] {
        hangs_with(lists);
    }
}

fn hangs_with(lists: bool) {
    let tmp = tempfile::tempdir().unwrap();
    let mut world = World::new(tmp.path().join("w"), &[LARGE], false);
    world.to.slow = true;
    let hears = |link: &Option<(usize, usize)>| match link {
        None => Do::Join(0),
        Some((1.., _)) => Do::Hear(0, From),
        _ => Do::Hear(0, To),
    };
    while world.seen().to.is_none() {
        world.act(Step(hears(&world.seen().on_the_way[0]), None));
    }
    world.act(Step(Do::Accept, None));
    let until = |world: &mut World, what: &str| loop {
        let next = match &world.to.busy()[..] {
            [first, ..] if first.contains(what) => break,
            [] => hears(&world.seen().on_the_way[0]),
            _ => Do::Disk(0),
        };
        world.act(Step(next, None));
    };
    until(&mut world, "list");
    if !lists {
        until(&mut world, "write");
        // It's written, and that's noted.
        world.act(Step(Do::Disk(0), None));
        world.act(Step(Do::Disk(0), None));
    }
    let (id, node, disk) = (world.id, world.to.node.clone(), world.to.store.2.clone());
    let hangs = disk.0.lock().unwrap();
    disk.1.store(false, Ordering::Relaxed);
    if !lists {
        node.save_chunks(id, true);
    }
    let to = &world.to;
    std::thread::scope(|scope| {
        let saves = scope.spawn(|| while to.work(0) {});
        while !disk.1.load(Ordering::Relaxed) {
            std::thread::yield_now();
        }
        let (done, all) = std::sync::mpsc::channel();
        let there = node.clone();
        let asks = std::thread::spawn(move || {
            let was = there.transfers();
            there.pause(id).unwrap();
            done.send((was, there.transfers())).unwrap();
        });
        let answer = all.recv_timeout(Duration::from_secs(20));
        assert!(!saves.is_finished());
        drop(hangs);
        let (was, is) = answer.expect("it waits for the disk");
        assert!(!was[0].paused_local && is[0].paused_local);
        asks.join().unwrap();
        saves.join().unwrap();
    });
    let saved = world.to.store.0.lock().unwrap();
    assert_eq!(
        (saved.chunks.len(), saved.bitmaps.len()),
        (1, usize::from(!lists))
    );
}

/// A file that can't be read is waited for, unless the user goes on anyway:
/// then only that one is missing.
#[cfg(unix)]
#[test]
fn a_file_nobody_can_read() {
    let tmp = tempfile::tempdir().unwrap();
    for anyway in [false, true] {
        let mut world = World::new(tmp.path().join(anyway.to_string()), &[SMALL; 2], false);
        world.all_said();
        world.act(Step(Do::Broken, None));
        world.act(Step(Do::Accept, None));
        let seen = world.all_said();
        let [from, to] = [seen.from.unwrap(), seen.to.unwrap()];
        assert!(from.paused && from.failed == 0, "{from:?}");
        assert_eq!(to.why, Some(PauseWhy::CantSave));
        let then = if anyway { Do::Resume(From) } else { Do::Broken };
        world.act(Step(then, None));
        let seen = world.all_said();
        let from = seen.from.unwrap();
        assert_eq!(from.status, Status::Completed);
        assert_eq!(from.failed, usize::from(anyway));
        assert_eq!(seen.got.files, 2 - from.failed);
    }
}

/// A damaged disk can't read some of them: the others come first, then the user
/// is asked once for all of these. And it's known after a restart which they are.
#[cfg(unix)]
#[test]
fn some_nobody_can_read() {
    let tmp = tempfile::tempdir().unwrap();
    let mut world = World::new(tmp.path().join("w"), &[SMALL; 5], false);
    world.all_said();
    for f in [0, 2] {
        let path = world.dir.join(format!("from/{f}"));
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&path, &path).unwrap();
    }
    for what in [Do::Accept, Do::Crash(From)] {
        world.act(Step(what, None));
        let seen = world.all_said();
        assert!(seen.from.unwrap().paused);
        assert_eq!(seen.got.files, 3);
    }
    let lost = |t: &mut Transfer| t.rec.lost.clone();
    let lost = world.from.node.with(&world.id, lost);
    assert_eq!(lost.unwrap(), [(0, 0), (2, 0)]);
    world.act(Step(Do::Resume(From), None));
    let from = world.all_said().from.unwrap();
    assert_eq!((from.status, from.failed), (Status::Completed, 2));
}

/// That one goes on without its drive is no answer for the others. What comes
/// after that doesn't wait for it either, until it's back.
#[cfg(unix)]
#[test]
fn each_waits_for_its_drive() {
    let tmp = tempfile::tempdir().unwrap();
    let mut world = World::new(tmp.path().join("w"), &[SMALL], false);
    world.prepare(false, &[Do::Unmount]);
    world.all_said();
    let send = |world: &World| {
        let (node, to) = (&world.from.node, world.to.node.peer_id());
        let paths = vec![world.dir.join("from/0")];
        let sent = node.send(to, paths, SendOptions::default());
        world.rt.block_on(sent).unwrap()
    };
    let waits = |world: &World, id| {
        let t = world.to.node.transfer(&id).unwrap();
        assert!(t.paused_local || t.status == Status::Completed, "{t:?}");
        t.paused_local
    };
    let (a, b) = (world.id, send(&world));
    world.all_said();
    // One that an older version accepted.
    let old = |t: &mut Transfer| (t.rec.drives, t.staging) = Default::default();
    for id in [a, b] {
        let yes = AcceptOptions::default();
        world.to.node.accept(id, yes).unwrap();
    }
    world.to.node.with(&b, old);
    world.to.node.with(&b, |t| t.touch(&world.to.store));
    world.act(Step(Do::Crash(To), None));
    world.act(Step(Do::Unmount, None));
    world.all_said();
    assert!(waits(&world, a) && waits(&world, b));
    world.to.node.resume(a).unwrap();
    world.all_said();
    assert!(!waits(&world, a) && waits(&world, b));
    let c = send(&world);
    world.all_said();
    world.to.node.accept(c, AcceptOptions::default()).unwrap();
    world.act(Step(Do::Crash(To), None));
    world.all_said();
    assert!(!waits(&world, c) && waits(&world, b));
    // Two have been saved to its folder meanwhile.
    std::fs::remove_dir_all(world.to.dir.join("got")).unwrap();
    world.act(Step(Do::Unmount, None));
    world.all_said();
    assert!(!waits(&world, b));
}

/// What waits for a file goes on by itself, but not if its user paused it while
/// somebody was looking whether that's back.
#[cfg(unix)]
#[test]
fn a_look_doesnt_end_a_pause() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let world = World::new(tmp.path().join("w"), &[SMALL], false);
    let (node, path) = (
        &world.from.node,
        tmp.path().canonicalize().unwrap().join("a"),
    );
    std::fs::write(&path, "a").unwrap();
    let set = |mode| std::fs::set_permissions(&path, PermissionsExt::from_mode(mode)).unwrap();
    set(0);
    if std::fs::File::open(&path).is_ok() {
        return; // As root.
    }
    let picked = path.clone();
    world.rt.block_on(async {
        let to = world.to.node.peer_id();
        let sent =
            node.register_send(node.pending_send(to, vec![picked.clone()], SendOptions::default()));
        let id = sent.await.unwrap();
        assert!(node.prepare(id).await.is_err());
        let pending = node.inner.st.lock().unwrap().preparing[&id].pending.clone();
        set(0o644);
        node.pause(id).unwrap();
        node.look_again(id, Missing::Picked(picked, pending));
        assert!(node.transfer(&id).unwrap().paused_local);
        // It's looked at less and less often, as it can be a lot.
        let mut st = node.inner.st.lock().unwrap();
        let p = st.preparing.get_mut(&id).unwrap();
        let mut gap = |_: &i32| p.next_look() - Instant::now();
        let looks = (0..99).take_while(|n| gap(n) < Duration::from_secs(599));
        assert!(looks.count() < 10);
    });
}

/// They were asked: the sender knows that after a restart too, also if it
/// doesn't reach them.
#[test]
fn who_was_asked_stays_asked() {
    let tmp = tempfile::tempdir().unwrap();
    let mut world = World::new(tmp.path().join("w"), &[SMALL], false);
    let unheard = |seen: Seen| seen.from.unwrap().unheard;
    assert!(!unheard(world.all_said()));
    for what in [Do::Off(To), Do::Crash(From)] {
        world.act(Step(what, None));
    }
    assert!(!unheard(world.all_said()));
}

/// When their drive is gone, going on without the files is said once for all.
#[test]
fn a_drive_is_asked_about_once() {
    let tmp = tempfile::tempdir().unwrap();
    let mut world = World::new(tmp.path().join("w"), &[SMALL; 3], false);
    world.all_said();
    for what in [Do::Accept, Do::Drive] {
        world.act(Step(what, None));
    }
    // Also after a restart.
    for _ in 0..2 {
        let from = world.all_said().from.unwrap();
        assert!(from.paused && from.failed == 0, "{from:?}");
        world.act(Step(Do::Crash(From), None));
    }
    world.act(Step(Do::Resume(From), None));
    let from = world.all_said().from.unwrap();
    assert!(!from.paused && from.failed == 3, "{from:?}");
}

/// An older receiver can't wait for some of them. Its user is asked once.
#[test]
fn an_older_receiver() {
    let tmp = tempfile::tempdir().unwrap();
    let mut world = World::new(tmp.path().join("w"), &[SMALL; 3], false);
    world.all_said();
    let ctx = &world.from.ends[0].as_ref().unwrap().ctx;
    ctx.feats.newer.store(false, Ordering::SeqCst);
    for what in [Do::First, Do::File, Do::Accept] {
        world.act(Step(what, None));
    }
    let from = world.all_said().from.unwrap();
    assert!(from.paused && from.failed == 0, "{from:?}");
    world.act(Step(Do::Resume(From), None));
    let seen = world.all_said();
    let from = seen.from.unwrap();
    assert!(!from.paused && from.failed == 2, "{from:?}");
    assert_eq!((from.status, seen.got.files), (Status::Completed, 1));
}

/// Of a part, one file couldn't even be read when it was prepared. Whatever is
/// said about it, there's nothing to send of it.
#[cfg(unix)]
#[test]
fn a_file_that_was_never_read() {
    let tmp = tempfile::tempdir().unwrap();
    let mut world = World::new(tmp.path().join("w"), &[SMALL; 2], true);
    world.act(Step(Do::Lock, None));
    if !world.locked() {
        return; // As root.
    }
    for what in [Do::Accept, Do::Prepare] {
        world.all_said();
        world.act(Step(what, None));
    }
    world.all_said();
    let _in = world.rt.enter();
    let node = &world.from.node;
    let (id, file) = (node.now(world.id), 0);
    let unread = node.inner.st.lock().unwrap().transfers[&id].manifest.files[0].is_unread();
    assert!(unread);
    let ctx = &world.from.ends[0].as_ref().unwrap().ctx;
    let ranges = vec![ChunkRange { start: 0, count: 1 }];
    node.on_msg(ctx, Msg::Have { id, file, ranges }).unwrap();
    let (index, feats) = (0, &ctx.feats);
    let req = ServeReq { id, file, index };
    let served = node.serve(ctx.peer, req, feats, &ctx.asked);
    let served = futures::FutureExt::now_or_never(served).unwrap();
    assert!(served.chunks.is_none(), "{served:?}");
}

/// If the sender lost what it knew of the chunks, those fail that are more than
/// one, and both know.
#[test]
fn lost_lists() {
    let tmp = tempfile::tempdir().unwrap();
    let mut world = World::new(tmp.path().join("w"), &[SMALL, LARGE], false);
    world.all_said();
    let saved = world.from.store.0.clone();
    std::mem::take(&mut saved.lock().unwrap().chunks);
    world.act(Step(Do::Crash(From), None));
    world.act(Step(Do::Accept, None));
    let seen = world.all_said();
    for of in [seen.from.unwrap(), seen.to.unwrap()] {
        assert_eq!(
            (of.failed, of.status.clone()),
            (1, Status::Completed),
            "{of:?}"
        );
    }
}

/// Once a download is cancelled there's nothing more to do for it, whether its
/// folder was ever made or its files were about to get their places.
#[test]
fn nothing_is_left_to_do_for_a_cancelled_one() {
    let tmp = tempfile::tempdir().unwrap();
    for arrives in [false, true] {
        let mut world = World::new(tmp.path().join(arrives.to_string()), &[SMALL; 3], false);
        world.all_said();
        world.slow = true;
        world.to.slow = true;
        world.act(Step(Do::Accept, None));
        for _ in 0..12 {
            let said = world.seen().on_the_way[0].unwrap();
            let next = match said {
                _ if !arrives => break,
                (1.., _) => Do::Hear(0, From),
                (_, 1..) => Do::Hear(0, To),
                _ => break,
            };
            world.act(Step(next, None));
        }
        if arrives {
            // Two are written, the third isn't.
            world.to.work(0);
            world.to.work(0);
        } else {
            let _ = std::fs::remove_dir_all(world.to.dir.join("got"));
        }
        world.act(Step(Do::Lose(0), None));
        world.act(Step(Do::Cancel(To), None));
        for _ in 0..20 {
            world.act(Step(Do::Wait, None));
            while world.to.work(0) {}
        }
        world.act(Step(Do::Wait, None));
        assert_eq!(world.to.busy(), [""; 0]);
        let st = world.to.node.inner.st.lock().unwrap();
        assert!(st.left.is_empty());
        assert_eq!(st.transfers[&world.id].rec.staged, Some(false));
    }
}

/// It's also in the receiver's mailbox, which can be looked into at any time,
/// and again: what's over by then stays over.
#[test]
#[ignore = "see formal/check.sh"]
fn by_mail() {
    use Do::*;
    let what = [
        Mail,
        Accept,
        Reject,
        Cancel(From),
        Cancel(To),
        Remove(To),
        Crash(To),
    ];
    explore(&[SMALL], &what);
    let what = [Mail, Accept, DiskFull, Resume(To), Metered(To), Crash(To)];
    explore(&[SMALL], &what);
}

/// The receiver's disk takes its time, and anything can happen meanwhile.
#[test]
#[ignore = "see formal/check.sh"]
fn a_slow_disk() {
    use Do::*;
    explore(&[SMALL], &[Accept, Disk(0), Cancel(To), Remove(To)]);
    explore(&[SMALL], &[Accept, Disk(0), Pause(To), Resume(To), File]);
    explore(&[LARGE], &[Accept, Disk(0), Pause(To), Resume(To)]);
    explore(&[SMALL, SMALL], &[Accept, Disk(0), Cancel(To)]);
    explore_over(true, false, &[SMALL], &[Accept, Disk(0), Cancel(From)]);
}

/// What's the same is sent once and copied, from a file that someone may take
/// away meanwhile.
#[test]
#[ignore = "see formal/check.sh"]
fn the_same_twice() {
    use Do::*;
    explore(&[TWIN, TWIN], &[Accept, Taken, Crash(To)]);
    explore(&[TWIN, TWIN], &[Accept, Disk(0), Taken]);
    explore(&[TWINS], &[Accept, DiskFails, Resume(To), Crash(To)]);
    explore(&[TWINS], &[Accept, Disk(0), PowerCut(To)]);
}

/// What's still written for one part does nothing to the next.
#[test]
#[ignore = "see formal/check.sh"]
fn parts_on_a_bad_disk() {
    use Do::*;
    // A piece of the first waits for the disk, as the rest of it is gone, and
    // then one of the second waits too.
    const F: Do = Hear(0, From);
    const T: Do = Hear(0, To);
    const D: Do = Disk(0);
    let first = [Join(0), F, Accept, D, D, D, D, D, F, T, T, T, F, D, D, T, F];
    const W: Do = Wait;
    let gone = [Lose(0), First, Join(0), F, F, T, T, T, F, T, Prepare];
    let next = [W, T, F, T, W, F, T, F, T, T];
    let second = [F, Disk(1), D, D, D, F, T, F, T, T, T, F];
    let after = [&first[..], &gone, &next, &second].concat().leak();
    let parts = true;
    let sends = Sends {
        parts,
        after,
        ..Default::default()
    };
    explore_over(false, sends, &[LARGE, SMALL], &[Accept, Disk(0), First]);
    explore_parts(&[SMALL, SMALL], &[Accept, DiskFails, Resume(To)]);
    explore_parts(&[SMALL, SMALL], &[Accept, PowerCut(To), Crash(From)]);
    explore_parts(&[SMALL, SMALL], &[Accept, Swept(true), Resume(To)]);
}

/// And it's read again after a restart.
#[test]
#[ignore = "see formal/check.sh"]
fn a_slow_disk_after_a_restart() {
    explore(&[SMALL], &[Do::Accept, Do::Disk(0), Do::Quit(To)]);
    const QUIT: Do = Do::During(0, 0, &Do::Quit(To));
    explore(&[SMALL], &[Do::Accept, Do::Disk(0), QUIT]);
    explore(&[LARGE], &[Do::Accept, Do::Disk(0), QUIT]);
    // Taken off the list while its folder is still being deleted.
    let what = [Do::Accept, Do::Disk(0), Do::Remove(To), Do::Crash(To)];
    explore(&[SMALL], &what);
}

/// Something else may happen at any place in the middle of what the disk does,
/// also another such thing.
#[test]
#[ignore = "see formal/check.sh"]
fn in_the_middle() {
    use Do::*;
    const fn amid(what: &'static Do) -> Do {
        During(0, 0, what)
    }
    explore(&[SMALL], &[Accept, Disk(0), amid(&Cancel(To))]);
    explore(&[SMALL], &[Accept, Disk(0), amid(&Pause(To)), Resume(To)]);
    explore(&[SMALL], &[Accept, Disk(0), Pause(To), amid(&Resume(To))]);
    explore(&[SMALL, SMALL], &[Accept, Disk(0), amid(&Disk(0))]);
    explore(&[LARGE], &[Accept, Disk(0), amid(&Disk(0))]);
    explore(&[LARGE], &[Accept, Disk(0), amid(&Hear(0, From))]);
    explore(&[SMALL], &[Accept, Disk(0), amid(&Lose(0))]);
    explore(&[LARGE], &[Accept, Disk(0), DiskFails, amid(&Heard)]);
    explore(&[LARGE], &[Accept, Disk(0), Unplug, amid(&Heard)]);
}

/// The disk can fail, or lose its power: what's received is right all the
/// same, and nothing that's needed for that is ever taken for safe too early.
#[test]
#[ignore = "see formal/check.sh"]
fn a_bad_disk() {
    use Do::*;
    let what = [Accept, DiskFails, Resume(To), PowerCut(To), TurnOff(To)];
    explore(&[LARGE], &[Accept, DiskFails, Resume(To)]);
    explore(&[SMALL], &what);
    explore(&[LARGE], &what);
}

/// Someone may delete what isn't finished yet: nothing with holes ever takes
/// its place.
#[test]
#[ignore = "see formal/check.sh"]
fn a_folder_that_someone_sweeps() {
    use Do::*;
    explore(&[LARGE], &[Accept, Swept(true), Resume(To), Quit(To)]);
    explore(&[LARGE], &[Accept, Swept(false), Crash(To)]);
    explore(&[SMALL, 0], &[Accept, Swept(true), Resume(To)]);
    explore(&[SMALL], &[Accept, Swept(false), Disk(0)]);
}

/// And it can be full, for what's received as well as for what's noted.
#[test]
#[ignore = "see formal/check.sh"]
fn a_full_disk() {
    use Do::*;
    explore(&[LARGE], &[Accept, DiskFull, Resume(To), Quit(To)]);
    let what = [
        Accept,
        Reject,
        DiskFull,
        Resume(To),
        Cancel(To),
        Remove(To),
        Crash(To),
    ];
    explore(&[SMALL], &what);
}

/// A file that someone chose not to get isn't one that they have.
#[test]
#[ignore = "see formal/check.sh"]
fn skipping_files() {
    use Do::*;
    explore(&[SMALL, SMALL], &[Accept, Skip, File, Crash(To)]);
    explore(
        &[SMALL, SMALL],
        &[Accept, Skip, File, Retry(To), Retry(From)],
    );
    explore(
        &[LARGE, 0],
        &[Accept, Skip, Pause(To), Resume(To), Crash(From)],
    );
}

/// Someone may pull it out, and what was on it isn't lost.
#[test]
#[ignore = "see formal/check.sh"]
fn a_drive_that_comes_and_goes() {
    use Do::*;
    explore(&[SMALL, 0], &[Accept, Unplug, Resume(To), Crash(To)]);
    explore(
        &[LARGE],
        &[Accept, Unplug, Resume(To), Pause(To), Crash(To)],
    );
    explore(&[SMALL], &[Accept, Disk(0), Unplug, Resume(To)]);
    explore(
        &[LARGE],
        &[Accept, Unplug, Cancel(To), Remove(To), Crash(To)],
    );
}

/// It isn't there yet when FileShare starts, as after most starts of a
/// computer, or an empty folder is where it was.
#[test]
#[ignore = "see formal/check.sh"]
fn a_drive_that_is_late() {
    use Do::*;
    explore(&[SMALL, 0], &[Accept, Unplug, Off(To), On(To)]);
    explore(&[LARGE], &[Accept, Unplug, Resume(To), Off(To), On(To)]);
    explore(&[SMALL, 0], &[Accept, Unmount, Off(To), On(To)]);
    let what = [Accept, Disk(0), Unplug, Off(To), On(To)];
    explore(&[SMALL], &what);
    let what = [Accept, Disk(0), Unmount, Crash(To)];
    explore(&[LARGE], &what);
}

/// Many files, a part at a time, to a drive that comes and goes, or while
/// nothing can be noted.
#[test]
#[ignore = "see formal/check.sh"]
fn parts_to_a_drive() {
    use Do::*;
    explore_parts(&[SMALL, SMALL], &[Accept, Unplug, Resume(To)]);
    explore_parts(&[SMALL, 0], &[Accept, Unplug, Off(To), On(To)]);
    explore_parts(&[SMALL, 0], &[Accept, DiskFull, Quit(To), Resume(To)]);
}

/// Of several files it's asked at once, and then doesn't say which it lost.
#[test]
#[ignore = "see formal/check.sh"]
fn a_bad_disk_for_many() {
    use Do::*;
    let many = [SMALL; 3];
    explore(&many, &[Accept, DiskFails, Resume(To)]);
    explore_together(&many, &[Accept, DiskFails, PowerCut(To)]);
    explore(&[SMALL; 2], &[Accept, Disk(0), DiskFails]);
    explore(&[SMALL, 0, LARGE], &[Accept, DiskFails, PowerCut(To)]);
    explore(&[LARGE, SMALL], &[Accept, DiskFails, Resume(To)]);
    explore(&many, &[Accept, DiskFull, Resume(To)]);
    explore(&many, &[Accept, DiskDrops, Resume(To)]);
    explore_together(&[SMALL, LARGE], &[Accept, DiskDrops, PowerCut(To)]);
}

/// And while it does, anything else goes on.
#[test]
#[ignore = "see formal/check.sh"]
fn a_bad_disk_that_takes_its_time() {
    use Do::*;
    explore(&[SMALL], &[Accept, Disk(0), DiskFails, Resume(To)]);
    explore(&[SMALL], &[Accept, Disk(0), PowerCut(To)]);
}

/// Some of it can fail, or not be wanted.
#[test]
#[ignore = "see formal/check.sh"]
fn parts() {
    use Do::*;
    let what = [Accept, AcceptLast, File, Cancel(To), Crash(From), Crash(To)];
    explore(&[SMALL, SMALL], &what);
}

#[test]
#[ignore = "see formal/check.sh"]
fn chunks() {
    use Do::*;
    let what = [Accept, File, DiskFull, Resume(To), Crash(To)];
    explore(&[LARGE], &what);
}

/// What was asked for at once comes in one message.
#[test]
#[ignore = "see formal/check.sh"]
fn several_together() {
    use Do::*;
    let what = [Accept, File, Cancel(To), Crash(From), Crash(To)];
    explore_together(&[SMALL, LARGE], &what);
    explore_together(&[SMALL, LARGE], &[Accept, DiskFails, Resume(To)]);
    explore_together(&[TWINS, TWIN], &[Accept, PowerCut(To), DiskFull]);
    explore_together(&[SMALL, SMALL, SMALL], &[Accept, Files, Resume(From)]);
}

/// One that needs nothing from the sender.
#[test]
#[ignore = "see formal/check.sh"]
fn empty() {
    use Do::*;
    let what = [
        Accept,
        Cancel(From),
        Remove(From),
        Remove(To),
        Crash(From),
        Crash(To),
    ];
    explore(&[0], &what);
}

/// Two parts, which are one transfer to everyone who uses it: what should be
/// so is no different.
#[test]
#[ignore = "see formal/check.sh"]
fn one_after_the_other() {
    use Do::*;
    let what = [
        Accept,
        Reject,
        Cancel(From),
        Cancel(To),
        Remove(From),
        Remove(To),
        Crash(From),
        Crash(To),
    ];
    explore_parts(&[SMALL, SMALL], &what);
    let what = [Accept, Pause(From), Pause(To), Resume(From), Resume(To)];
    explore_parts(&[SMALL, 0], &what);
    explore_parts(&[0, SMALL], &[Accept, File, Crash(To)]);
    let what = [Accept, Cancel(From), Cancel(To)];
    explore_over(true, true, &[SMALL, 0], &what);
}

/// Files can't be read any more, one or all of them, and a device dies.
#[test]
#[ignore = "see formal/check.sh"]
fn unreadable_and_dying() {
    use Do::*;
    explore_parts(&[0, SMALL], &[Accept, File, Crash(From)]);
    explore(&[SMALL], &[Accept, Files, Crash(From)]);
    explore(&[SMALL, SMALL], &[Accept, Files, Crash(From)]);
    explore(&[SMALL, SMALL], &[Accept, Files, Crash(To)]);
    explore(&[SMALL, SMALL], &[Accept, Files, Resume(From), Crash(From)]);
    explore(&[LARGE], &[Accept, File, Resume(From), Pause(From)]);
}

/// Over two connections, where one's messages overtake the other's.
#[test]
#[ignore = "see formal/check.sh"]
fn two_ways() {
    use Do::*;
    let what = [
        Accept,
        Reject,
        Cancel(From),
        Cancel(To),
        Remove(From),
        Remove(To),
    ];
    explore_over(true, false, &[SMALL], &what);
    let what = [Accept, Pause(From), Pause(To), Resume(From), Resume(To)];
    explore_over(true, false, &[SMALL], &what);
    explore_over(true, false, &[SMALL, SMALL], &[Accept, Cancel(From)]);
}

/// The sender dies while it gets files ready. They're either not sent, which
/// its user can see, or it starts over and has all that's needed to send them.
#[test]
fn dying_before_the_offer() {
    let tmp = tempfile::tempdir().unwrap();
    let survived = (1..).find(|&dies| {
        let mut world = World::new(tmp.path().join(dies.to_string()), &[LARGE], false);
        let (to, file) = (world.to.id.peer_id(), world.last().1);
        let died = world.dies(From, dies, |w| {
            let node = w.from.node.clone();
            let sent = node.send(to, vec![file], SendOptions::default());
            w.rt.block_on(sent).unwrap();
        });
        let node = world.from.node.clone();
        world.rt.block_on(async {
            node.resume_pending_sends();
            while !node.inner.st.lock().unwrap().preparing.is_empty() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        });
        let store = world.from.store.clone();
        assert!(store.load_pending_sends().unwrap().is_empty());
        let mut st = node.inner.st.lock().unwrap();
        // The one of this world, and this one unless nothing was saved of it.
        assert_eq!(
            st.transfers.values().count(),
            1 + usize::from(dies > 1),
            "{dies}"
        );
        for t in st.transfers.going_mut() {
            assert_eq!(t.rec.status, Status::Offered);
            assert_eq!(t.chunks(0, &store).unwrap().count(), 2, "{dies}");
        }
        !died
    });
    assert!(survived > Some(4), "{survived:?}");
}

/// What comes through a mailbox has everything with it, and its sender may be
/// gone for good. So once the user wants it, it's all there.
#[test]
fn from_the_mailbox() {
    let tmp = tempfile::tempdir().unwrap();
    // Dying as it's taken from there, and as the user says yes: as late as
    // there's something left to do.
    for taking in [true, false] {
        let survived = (1..).find(|&dies| {
            let dir = tmp.path().join(format!("{taking} {dies}"));
            let mut world = World::new(dir, &[LARGE, SMALL], false);
            let (id, runtime) = (world.id, world.rt.handle().clone());
            let boxed = world.boxed.clone();
            let _in = runtime.enter();
            let take = |w: &mut World| {
                w.to.node.import_sealed(&boxed).unwrap();
                w.settle();
            };
            let accept = |w: &mut World| {
                w.to.node.accept(id, AcceptOptions::default()).unwrap();
                w.settle();
            };

            let mut died = taking && world.dies(To, dies, take);
            // The mailbox keeps it until it's taken.
            take(&mut world);
            died |= !taking && world.dies(To, dies, accept);
            world.settle();
            if world.to.view(&id).unwrap().status == Status::AwaitingDecision {
                accept(&mut world);
            }
            let to = world.to.view(&id).unwrap();
            assert_eq!(to.status, Status::Completed, "{taking} {dies}");
            let got = world.to.got(&world.sizes, false);
            assert!(got.files == 2 && !got.wrong && !got.partial, "{got:?}");
            !died
        });
        assert!(survived > Some(1));
    }
}
