//! The transfer engine.
//!
//! A [`Node`] owns: an identity, a set of transports, secure suites and
//! discovery backends, a durable [`StateStore`], and every transfer. UIs
//! drive it through its async API and observe it through [`Event`]s.
//!
//! ## Robustness model
//! * **Sessions are disposable; transfers are not.** Any session error
//!   (malformed frame, AEAD failure, timeout, reset, network change) closes
//!   only that session. Transfers persist and resume on the next session,
//!   over whichever transport/path works, after any delay.
//! * **Receiver-driven pull.** The receiver requests chunks it lacks; lost
//!   requests/responses simply time out and are re-requested. No
//!   sender-side state is needed to resume.
//! * **Verify before write.** Every chunk is checked against a hash list
//!   that is itself checked against the signed manifest root.
//! * **Either side is in control.** Pause, resume, cancel and reject are
//!   honoured by both ends and remembered across reconnects.

pub mod activity;
mod all;
mod aside;
mod asked;
pub mod change;
#[cfg(all(test, target_os = "linux"))]
mod chaos;
#[cfg(test)]
mod cost;
#[cfg(all(test, target_os = "linux"))]
mod disk;
#[cfg(all(test, target_os = "linux"))]
use disk::{Guard, Locked};
/// Everything waits for who has this: they never wait for a disk with received
/// files, or files to send, meanwhile.
#[cfg(not(all(test, target_os = "linux")))]
type Locked<T> = Mutex<T>;
#[cfg(not(all(test, target_os = "linux")))]
use std::sync::MutexGuard as Guard;
pub mod events;
pub(crate) mod fsio;
// It syncs to disk many thousands of times: only where that can be in memory.
#[cfg(all(test, target_os = "linux"))]
mod ideal;
mod limits;
mod line;
mod mailed;
mod marks;
mod names;
mod parts;
mod paths;
mod shares;
mod staged;
mod volume;
pub use fsio::place;
pub use limits::{SharedPolicy, Trust};

pub use events::{
    Event, FileCounts, FileSpan, FileSummary, Hashing, PartsSummary, Shared, TransferMap,
    TransferSummary, MAP_DEDUP, MAP_FAILED, MAP_IN_FLIGHT, MAP_SENT,
};

use self::activity::{meter, Io};
use self::all::Transfers;
use self::asked::Asked;
use self::change::{About, Changer, Changers, Packed, Piece, Zstd, MAX_PACKED, ZSTD};

use self::fsio::Spot;
use self::limits::{tightest, Bucket};
use self::line::{Came, Full, Line, OnTheWay};
use self::names::Names;
use self::parts::{Ahead, Follows, Ready, Shown};
use self::paths::{Kind, Lane, Room, Speed, Tried, PATIENCE};
use self::shares::{Choice, Keeps, Swarm};
use self::staged::{Found, Kept, Note, Noted, Span, Staged, Staging, Unsafe};
use self::volume::Volume;
use crate::{
    cdc::{self, Chunks, How},
    crypto::{self, HandshakeParams, PakeCode, SecureChannel, SecureSuite},
    discovery::{Discovery, DiscoverySet, PeerRecord, SignedPeerRecord},
    drives::Drives,
    id::PeerId,
    interface::Interface,
    manifest::{self, FileEntry, Hash, Manifest, Share, SignedManifest, TransferId, Unread},
    retry::Backoff,
    sealed,
    store::{
        Bitmap, FilePriority, FsStore, Partial, PeerEntry, PendingSend, Picked, RateLimits, Stamp,
        StateStore, Status, TransferRecord,
    },
    transport::{Address, Begun, Link, LinkInfo, Signals, Transport, TransportSet},
    wire::{
        ChunkRange, Control, ErrorCode, Msg, OfferReply, OneOf, PauseWhy, Role, MAX_HASHES_PER_MSG,
        MAX_RANGES,
    },
    Error, Identity, Result, FEATURE_0_3, PROTOCOL_VERSION, PROTOCOL_VERSION_CDC,
    PROTOCOL_VERSION_CUTS,
};
use futures::{
    stream::{self, FuturesUnordered},
    Stream, StreamExt,
};
use std::{
    collections::{hash_map::Entry, BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    fs::File,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex, OnceLock, RwLock, Weak,
    },
    time::Duration,
};
use tokio::{
    sync::{broadcast, mpsc, watch, Notify},
    task::{AbortHandle, JoinSet},
    time::Instant,
};

/// Chunk requests one session may have queued, whatever `max_inflight` is.
const MIN_SERVE_QUEUE: usize = 1024;

#[derive(Clone, Debug)]
pub struct NodeConfig {
    pub agent: String,
    /// Shown to peers in our record.
    pub display_name: Option<String>,
    pub state_dir: PathBuf,
    pub download_dir: PathBuf,
    /// Where an app puts what its user picks. If that's gone nobody waits for it,
    /// as it doesn't come back.
    pub picked: Option<PathBuf>,
    /// How files are cut into chunks.
    pub cut: How,
    /// How many bytes of small chunks go together.
    pub together: usize,
    /// Chunks of full size requested but not yet received, per transfer. Of
    /// smaller ones it's as many bytes.
    pub max_inflight: usize,
    /// How long the list of files of an offer gets, in bytes. With more of
    /// them, a transfer goes in parts.
    pub part_list: usize,
    pub request_timeout: Duration,
    pub idle_timeout: Duration,
    pub keepalive: Duration,
    pub dial_timeout: Duration,
    pub handshake_timeout: Duration,
    pub reconnect_base: Duration,
    pub reconnect_max: Duration,
    pub tick: Duration,
    /// Save which chunks are here after so many bytes, and every two seconds.
    pub flush_every: u64,
    pub keep_partial_on_cancel: bool,
    /// What comes in goes into a folder of its own, named by its id, unless
    /// it's told where.
    pub folder_each: bool,
    pub max_sessions_per_peer: usize,
    /// Of a device that the user doesn't know.
    pub max_pending_offers_per_peer: usize,
    /// Deduplicate identical chunks locally on receive.
    pub dedup: bool,
    /// After a network change, sessions silent for this long are dropped.
    pub probe_timeout: Duration,
    /// Speed limits for the whole node (all peers, all transfers).
    pub limits: RateLimits,
    /// On a metered network (mobile data, a metered hotspot), hold
    /// transfers until an unmetered one is back, unless a transfer is
    /// allowed to use it.
    pub pause_on_metered: bool,
    /// The network interfaces a transfer may use side by side. Called off
    /// the async threads.
    pub interfaces: fn() -> Vec<Interface>,
}

impl NodeConfig {
    pub fn new(state_dir: impl Into<PathBuf>, download_dir: impl Into<PathBuf>) -> Self {
        Self {
            agent: format!("fileshare/{}", env!("CARGO_PKG_VERSION")),
            display_name: None,
            state_dir: state_dir.into(),
            download_dir: download_dir.into(),
            cut: How::BySize,
            together: manifest::MAX_CHUNK_SIZE as usize,
            picked: None,
            max_inflight: 64,
            // An offer has a note, too.
            part_list: manifest::MAX_MANIFEST_BYTES - 2 * manifest::MAX_MESSAGE_BYTES,
            request_timeout: Duration::from_secs(20),
            idle_timeout: Duration::from_secs(45),
            keepalive: Duration::from_secs(15),
            dial_timeout: Duration::from_secs(10),
            handshake_timeout: Duration::from_secs(20),
            reconnect_base: Duration::from_millis(500),
            reconnect_max: Duration::from_secs(60),
            tick: Duration::from_millis(500),
            flush_every: 1 << 30,
            keep_partial_on_cancel: false,
            folder_each: false,
            max_sessions_per_peer: 4,
            max_pending_offers_per_peer: 16,
            dedup: true,
            probe_timeout: Duration::from_secs(4),
            limits: RateLimits::default(),
            pause_on_metered: false,
            interfaces: crate::interface::interfaces,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct SendOptions {
    pub message: Option<String>,
    /// The modules that may change what's sent; `None` for those that always
    /// do.
    pub modules: Option<Vec<String>>,
    /// Others are sent the same files. Those in it can pass on what they have,
    /// this one too if it's among them.
    pub share: Option<Share>,
}

#[derive(Clone, Debug, Default)]
pub struct AcceptOptions {
    /// Subset of file indices; `None` = all.
    pub files: Option<Vec<u32>>,
    /// Destination directory; `None` = peer default or download dir.
    pub dest_dir: Option<PathBuf>,
}

// ---------------------------------------------------------------------------
// Builder
// ---------------------------------------------------------------------------

pub struct NodeBuilder {
    identity: Identity,
    cfg: NodeConfig,
    transports: TransportSet,
    suites: Vec<Arc<dyn SecureSuite>>,
    discovery: DiscoverySet,
    store: Option<Arc<dyn StateStore>>,
    extra_addresses: Vec<Address>,
    policy: Option<Arc<SharedPolicy>>,
    changers: Arc<Changers>,
}

impl NodeBuilder {
    pub fn new(identity: Identity, cfg: NodeConfig) -> Self {
        let changers = Changers::default();
        changers.add(Arc::new(Zstd));
        Self {
            changers: Arc::new(changers),
            identity,
            cfg,
            transports: TransportSet::default(),
            suites: Vec::new(),
            discovery: DiscoverySet::default(),
            store: None,
            extra_addresses: Vec::new(),
            policy: None,
        }
    }
    pub fn transport(mut self, t: Arc<dyn Transport>) -> Self {
        self.transports.add(t);
        self
    }
    pub fn suite(mut self, s: Arc<dyn SecureSuite>) -> Self {
        self.suites.push(s);
        self
    }
    pub fn discovery(mut self, d: Arc<dyn Discovery>) -> Self {
        self.discovery.add(d);
        self
    }
    pub fn store(mut self, s: Arc<dyn StateStore>) -> Self {
        self.store = Some(s);
        self
    }
    /// These change what's sent and received, instead of FileShare's
    /// compression.
    pub fn changers(mut self, c: Arc<Changers>) -> Self {
        self.changers = c;
        self
    }
    /// Follow these app-wide rules (speed limits, metered network) instead
    /// of new ones from the config, e.g. to share them with another node.
    pub fn policy(mut self, p: Arc<SharedPolicy>) -> Self {
        self.policy = Some(p);
        self
    }

    /// An address to advertise in addition to listener addresses (public
    /// mappings, relay addresses ...).
    pub fn advertise(mut self, a: Address) -> Self {
        self.extra_addresses.push(a);
        self
    }

    pub async fn start(self) -> Result<Node> {
        let node = self.build()?;
        for t in node.inner.transports.all().to_vec() {
            t.agree_over(node.inner.signals.clone());
            match t.listen().await {
                Ok(l) => node.spawn_listener(l),
                Err(Error::Unsupported(_)) => {}
                Err(e) => tracing::warn!("{} cannot listen: {e}", t.name()),
            }
        }
        node.spawn_ticker();
        node.watch_changers();
        for d in node.inner.discovery.read().unwrap().backends() {
            node.watch_for_devices(d);
        }
        node.recheck(None);
        node.resume_pending_sends();
        node.note_folders();
        Ok(node)
    }

    /// The node with what was saved, before it does anything by itself.
    fn build(mut self) -> Result<Node> {
        // What it shows counts from here.
        activity::meter();
        #[cfg(feature = "noise")]
        if self.suites.is_empty() {
            self.suites = crypto::noise::suites();
        }
        if self.suites.is_empty() {
            return Err(Error::Unsupported("no secure suite configured".into()));
        }
        let store: Arc<dyn StateStore> = match self.store {
            Some(s) => s,
            None => Arc::new(FsStore::open(&self.cfg.state_dir)?),
        };
        let (events, _) = broadcast::channel(4096);
        let (shutdown, _) = watch::channel(false);
        let mut state = State {
            ended: store.load_ended()?.into_iter().collect(),
            said_over: HashMap::new(),
            ..State::default()
        };
        for mut p in store.load_peers()? {
            p.dest_dir = p.dest_dir.map(fsio::relocated);
            if let Some(id) = p.peer {
                // Older versions listed everyone, and didn't note whom the user
                // had added.
                p.added.get_or_insert(true);
                state.peers.insert(id, p);
            }
        }
        let closed = store.reopen().into_iter();
        let closed = Mutex::new(
            closed
                .map(|(id, f, as_it_was)| ((id, f), as_it_was))
                .collect(),
        );
        let drives = Arc::new(Drives::new(store.load_drives()?, self.cfg.picked.clone()));
        let said = Mutex::new(store.load_said());
        for (mut rec, signed) in store.load_all()? {
            // Saved paths may name the app's container before an update (iOS).
            rec.sources = rec.sources.into_iter().map(fsio::relocated).collect();
            rec.dest_dir = rec.dest_dir.map(fsio::relocated);
            rec.finished = rec
                .finished
                .into_iter()
                .map(|f| f.map(fsio::relocated))
                .collect();
            match Transfer::restore(
                rec,
                signed,
                store.as_ref(),
                &self.identity.peer_id(),
                &drives,
            ) {
                Ok(t) => state.transfers.insert(t.rec.id, t),
                Err(e) => tracing::warn!("cannot restore transfer: {e}"),
            }
        }
        for before in parts::latest(&mut state.transfers) {
            if let Err(e) = store.delete_transfer(&before) {
                tracing::warn!("forgetting the part {before}: {e}");
            }
        }
        state.names.sort(&state.peers);
        state.names.changed();
        let mut shown = Shown::default();
        state.transfers.values().for_each(|t| shown.add(t));
        state.transfers.sort();
        let inner = Arc::new_cyclic(|inner: &Weak<Inner>| Inner {
            signals: Arc::new(Signals::new(
                {
                    let inner = inner.clone();
                    move |to, what| {
                        let inner = inner.upgrade().ok_or(Error::Closed)?;
                        Node { inner }.signal(to, &what)
                    }
                },
                {
                    let inner = inner.clone();
                    move |peer| {
                        let inner = inner.upgrade();
                        inner.is_some_and(|i| i.st.lock().unwrap().familiar().contains(peer))
                    }
                },
            )),
            display_name: RwLock::new(self.cfg.display_name.clone()),
            download_dir: RwLock::new(self.cfg.download_dir.clone()),
            policy: self.policy.unwrap_or_else(|| {
                Arc::new(SharedPolicy::new(
                    self.cfg.limits,
                    self.cfg.pause_on_metered,
                ))
            }),
            identity: self.identity,
            cfg: self.cfg,
            changers: self.changers,
            transports: self.transports,
            suites: self.suites,
            discovery: RwLock::new(self.discovery),
            store,
            drives,
            closed,
            events,
            st: Locked::new(state),
            shown: RwLock::new(shown),
            listen_addrs: Mutex::new(self.extra_addresses),
            listeners: Mutex::new(Vec::new()),
            net: Mutex::new(NetWatch::default()),
            networks: watch::Sender::new(0),
            wake: Notify::new(),
            said,
            epoch: Instant::now(),
            codes: Mutex::new(HashMap::new()),
            shutdown,
            writing: RwLock::new(()),
            saving_peers: Mutex::default(),
            making: Mutex::default(),
            importing: Mutex::default(),
            #[cfg(test)]
            apart: Mutex::default(),
        });
        Ok(Node { inner })
    }
}

// ---------------------------------------------------------------------------
// Node
// ---------------------------------------------------------------------------

/// Handle to a running node. Cheap to clone.
#[derive(Clone)]
pub struct Node {
    inner: Arc<Inner>,
}

struct Inner {
    signals: Arc<Signals>,
    identity: Identity,
    cfg: NodeConfig,
    changers: Arc<Changers>,
    transports: TransportSet,
    suites: Vec<Arc<dyn SecureSuite>>,
    discovery: RwLock<DiscoverySet>,
    store: Arc<dyn StateStore>,
    drives: Arc<Drives>,
    /// When this was shut down before, if nothing has been written since.
    closed: Mutex<HashMap<(TransferId, u32), Stamp>>,
    events: broadcast::Sender<Event>,
    st: Locked<State>,
    /// Changes only together with it.
    shown: RwLock<Shown>,
    listen_addrs: Mutex<Vec<Address>>,
    /// What each listener advertised, and how to recompute it.
    listeners: Mutex<Vec<(Vec<Address>, Option<crate::transport::AddressSource>)>>,
    /// Network-change watch: last interface signature, pending probe.
    net: Mutex<NetWatch>,
    networks: watch::Sender<u64>,
    /// Something may be due before the next tick.
    wake: Notify,
    /// The number of the last [`record`](Node::record).
    said: Mutex<u64>,
    epoch: Instant,
    codes: Mutex<HashMap<String, CodeSlot>>,
    shutdown: watch::Sender<bool>,
    /// Held by whoever writes files without holding `st`. Nobody does any
    /// more once this node is shut down.
    writing: RwLock<()>,
    /// Held while devices are saved, by who may hold `st` as well. Whether that
    /// failed the last time.
    saving_peers: Mutex<bool>,
    /// Held while the lists of a send are saved: see [`Node::prepared`].
    making: Mutex<()>,
    /// Held while what a mailbox had is written.
    importing: Mutex<()>,
    /// What tests do [`apart`](Node::apart), when they want to.
    #[cfg(test)]
    apart: Mutex<Option<VecDeque<(String, Apart)>>>,
    /// Runtime-adjustable copies of the corresponding config fields.
    display_name: RwLock<Option<String>>,
    download_dir: RwLock<PathBuf>,
    policy: Arc<SharedPolicy>,
}

#[derive(Default)]
struct NetWatch {
    sig: Option<Vec<std::net::IpAddr>>,
    checked: Option<Instant>,
    probe: Option<Probe>,
}

/// The files and folders that were picked, from the files in them.
fn picks(m: &Manifest, sources: &[PathBuf]) -> Vec<PathBuf> {
    let mut known = HashSet::new();
    let of = |(f, at): (&FileEntry, &PathBuf)| {
        let up = f.path.split('/').count() - 1;
        at.ancestors().nth(up).map(|p| p.to_path_buf())
    };
    let all = m.files.iter().zip(sources).filter_map(of);
    all.filter(|at| known.insert(at.clone())).collect()
}

/// What's left on the disk of a transfer that's over.
struct Left {
    id: TransferId,
    dirs: Vec<PathBuf>,
    /// There may be a lot in them.
    cancelled: bool,
    /// Its drive may be back soon.
    recent: bool,
    /// It's off the list, and only noted until they're gone.
    forget: bool,
    /// What modules made for it: they start over once it's tried again.
    anew: bool,
}

impl std::fmt::Debug for Left {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let again = self.cancelled || self.recent;
        write!(f, "{} {} {again} {}", self.id, self.dirs.len(), self.forget)
    }
}

impl Left {
    fn made(id: TransferId, dir: PathBuf) -> Self {
        Self {
            id,
            dirs: vec![dir],
            cancelled: false,
            recent: false,
            forget: false,
            anew: true,
        }
    }
}

/// The network changed: sessions whose peer doesn't answer for `probe_timeout`
/// are closed.
struct Probe {
    began: Instant,
    since_ms: u64,
    /// How much each session had carried halfway. The answer may still be on
    /// its way behind a lot of data on a slow line, which works if more goes
    /// through after that: what was in flight when the network changed doesn't
    /// take so long.
    halfway: Option<HashMap<u64, u64>>,
    /// It changed again since, and when. That's looked at next: networks that
    /// come and go all the time don't put it off for ever.
    then: Option<(Instant, u64)>,
}

impl Probe {
    fn new((began, since_ms): (Instant, u64)) -> Self {
        Self {
            began,
            since_ms,
            halfway: None,
            then: None,
        }
    }
}

fn whole() -> Error {
    Error::Other("It has too many files to choose some of them: it's all or none.".into())
}

fn no_transfer() -> Error {
    Error::NotFound("This transfer isn't there any more.".into())
}

struct CodeSlot {
    code: PakeCode,
    failures: u32,
    expires: Instant,
    /// Who paired with it. A code pairs one device: later handshakes are
    /// refused, and one that was already under way may only finish for
    /// that same device.
    used_by: Option<PeerId>,
}

/// Wrong guesses that burn a code (online-guessing defence).
const CODE_MAX_FAILURES: u32 = 3;

#[derive(Default)]
struct State {
    transfers: Transfers,
    /// What's kept for others who are sent the same, by what it's called there.
    keeps: HashMap<TransferId, Keeps>,
    /// Transfers that are over, of which others took some since the last tick.
    gave: HashSet<TransferId>,
    /// What the one that last asked for something had until then (`Transfer::had`).
    had: u64,
    /// Ended, by connected peer, and not among the `transfers`: an offer of
    /// one may still be on its way over a slower connection.
    over: HashMap<PeerId, VecDeque<TransferId>>,
    /// Ended, and not among the `transfers` either: a copy left in a mailbox
    /// can come weeks later.
    ended: HashSet<TransferId>,
    /// Of those that are over: folders that couldn't be deleted yet.
    left: Vec<Left>,
    /// How often each said that of one that isn't known here.
    said_over: HashMap<PeerId, u32>,
    sessions: HashMap<PeerId, Vec<Sess>>,
    peers: HashMap<PeerId, PeerEntry>,
    names: Names,
    /// Who just changed their name, when, and what they said since.
    renamed: HashMap<PeerId, (Instant, Option<String>)>,
    /// They changed, or couldn't be saved the last time.
    unsaved_peers: bool,
    /// Devices to connect to, whether something's sent to them or not.
    wanted: HashSet<PeerId>,
    /// Devices we try to reach, as there's no session.
    dialing: HashMap<PeerId, Dial>,
    /// Devices we look for more paths to.
    widening: HashMap<PeerId, AbortHandle>,
    backoff: HashMap<PeerId, (Backoff, Instant)>,
    /// Why someone doesn't let us through to a device, as the user was told.
    refused: HashMap<PeerId, String>,
    /// When to look whether files to send can be read again, and for which
    /// someone is looking.
    look_at: Option<Instant>,
    looking: HashSet<TransferId>,
    /// When to try again for more paths to a connected device.
    widen: HashMap<PeerId, (Backoff, Instant, Tried)>,
    /// How often in a row a connection to someone through each relay was of no
    /// use. Others go first.
    spoilt: HashMap<PeerId, HashMap<String, u32>>,
    next_sess: u64,
    /// Per-peer speed limit buckets.
    peer_up: HashMap<PeerId, Bucket>,
    peer_down: HashMap<PeerId, Bucket>,
    /// Sends whose files are still being hashed (or that failed or were
    /// cancelled while that ran).
    preparing: HashMap<TransferId, Prep>,
}

#[derive(Default)]
struct Dial {
    tasks: Vec<AbortHandle>,
    /// They may have begun too early: if they fail, try again at once.
    again: bool,
}

/// What came of work on another thread. In tests a device may have died there.
fn joined<T>(done: std::result::Result<Result<T>, tokio::task::JoinError>) -> Result<T> {
    done.unwrap_or_else(|e| match cfg!(test) && e.is_panic() {
        true => std::panic::resume_unwind(e.into_panic()),
        false => Err(Error::Other(e.to_string())),
    })
}

fn stopped() -> Error {
    Error::Cancelled("cancelled while preparing".into())
}

/// A send before its offer exists: the files are being read and hashed.
struct Prep {
    pending: PendingSend,
    /// (name in the offer, path on disk, size when listed)
    files: Vec<(String, PathBuf, u64)>,
    sources: Vec<manifest::SourceFile>,
    progress: Arc<manifest::HashProgress>,
    /// Offered while hashing runs; Failed or Cancelled after.
    status: Status,
    ahead: Ahead,
    /// It's saved, and only waits for the part before it.
    ready: Option<Transfer>,
    waits: Option<Wait>,
    /// How often that came to nothing, and why the last time.
    tries: u32,
    told: Option<String>,
}

/// Why nothing comes of a send for now.
#[derive(Default)]
struct Wait {
    /// What can't be read. Nothing if its user paused it.
    path: Option<PathBuf>,
    why: Option<String>,
    /// When to look whether that's over.
    look_at: Option<Instant>,
}

impl Prep {
    /// There will be something to send: whoever it's for can be connected by then.
    fn is_coming(&self) -> bool {
        self.status == Status::Offered && self.waits.is_none()
    }

    fn new(pending: PendingSend) -> Self {
        // Until it's known what's in them.
        let name = |p: &PathBuf| {
            let name = p.file_name()?.to_string_lossy().into_owned();
            Some((name, p.clone(), 0))
        };
        Self {
            files: pending.paths.iter().filter_map(name).collect(),
            pending,
            sources: Vec::new(),
            progress: Arc::default(),
            status: Status::Offered,
            ahead: Ahead::default(),
            ready: None,
            waits: None,
            tries: 0,
            told: None,
        }
    }

    /// When to look at all of it again, as that came to nothing. It may be a lot,
    /// and for days.
    fn next_look(&mut self) -> Instant {
        let gap = Duration::from_secs(5 << self.tries.min(7));
        self.tries += 1;
        Instant::now() + gap.min(Duration::from_secs(600))
    }

    /// Nothing comes of it, unless the user tries again.
    fn fail(&mut self, reason: String) {
        self.pending.failed = Some(reason.clone());
        self.status = Status::Failed { reason };
    }

    fn hashing(&self) -> Option<Hashing> {
        if self.status != Status::Offered {
            return None;
        }
        let bytes = self.files.iter().map(|f| f.2).sum();
        let mut hashing = self.progress.of(bytes, self.files.len() as u32);
        let at = self.progress.at.load(Ordering::Relaxed).checked_sub(1);
        let at = at.and_then(|at| self.files.get(at as usize));
        hashing.current = at.map(|f| f.0.clone());
        Some(hashing)
    }

    /// How many files there are at first, and their bytes.
    fn count(files: &[(manifest::SourceFile, u64)]) -> (u64, u64) {
        (files.len() as u64, files.iter().map(|f| f.1).sum())
    }

    fn list(&mut self, files: Vec<(manifest::SourceFile, u64)>) {
        let shown =
            |(f, size): &(manifest::SourceFile, u64)| (f.rel.clone(), f.path.clone(), *size);
        self.files = files.iter().map(shown).collect();
        self.sources = files.into_iter().map(|(f, _)| f).collect();
    }
}

#[derive(Clone)]
struct Sess {
    id: u64,
    ctl: Ctl,
    info: LinkInfo,
    close: watch::Sender<bool>,
    /// What they asked for over it.
    asked: Arc<Asked>,
    feats: Arc<Feats>,
    /// The latest answer to a network-change probe (see `PROBE_PING`).
    /// Starts at the session's birth: one opened after a probe began is
    /// on a working path.
    probe_ack: Arc<AtomicU64>,
    /// See [`SecureChannel::taken`].
    taken: Arc<AtomicU64>,
    speed: Arc<Mutex<Speed>>,
    /// When a transfer last needed this path.
    since: Instant,
    used: Instant,
}

impl Sess {
    fn is_new(&self, now: Instant) -> bool {
        now.duration_since(self.since) < WIDEN
    }

    /// How fast it is now, as far as that's known.
    fn pace(&self, now: Instant, behind: &HashSet<u64>) -> Option<f64> {
        let speed = self.speed.lock().unwrap();
        speed.pace(now, behind.contains(&self.id))
    }

    fn is_poor(&self, now: Instant, best: f64, behind: &HashSet<u64>) -> bool {
        let speed = self.speed.lock().unwrap();
        speed.is_poor(now, best, behind.contains(&self.id))
    }
}

/// Whether it's the only one of its kind, and may be there when no relay is.
fn is_alone(s: &Sess, list: &[Sess], new: Option<&LinkInfo>) -> bool {
    let kind = Kind::of(&s.info);
    let all = list.iter().map(|s| &s.info).chain(new);
    kind != Kind::Relayed && all.filter(|l| Kind::of(l) == kind).count() < 2
}

/// The path to do without, if there's a `new` one or too many.
fn worst(
    list: &[Sess],
    new: Option<&LinkInfo>,
    now: Instant,
    best: f64,
    behind: &HashSet<u64>,
) -> Option<usize> {
    let worst = list.iter().enumerate().max_by_key(|(_, s)| {
        let slow = match s.pace(now, behind) {
            Some(rate) => (1e12 / rate) as u64,
            None if s.speed.lock().unwrap().is_benched(now) => u64::MAX,
            // Nothing is known of it yet, or nothing good.
            None if s.is_new(now) => 0,
            None => u64::MAX - 1,
        };
        let id = std::cmp::Reverse(s.id);
        let poor = s.is_poor(now, best, behind);
        (!is_alone(s, list, new), poor, Kind::of(&s.info), slow, id)
    });
    worst.map(|(i, _)| i)
}

/// Pings sent when the network changes carry this bit plus when the probe
/// began. The matching Pong proves the path still works: frames that were
/// already in flight can still arrive after a path went dead.
const PROBE_PING: u64 = 1 << 63;

/// Pings with this bit follow the word on how a transfer ended (see
/// [`told_ping`]).
const TOLD_PING: u64 = 1 << 62;

/// The most devices that the user hasn't dealt with: connected or with offers
/// waiting, and remembered.
const MAX_STRANGERS: usize = 64;
const MAX_STRANGERS_KNOWN: usize = 256;
/// Of what someone the user knows offered, and what came to nothing before there
/// was a yes, so many are kept.
const MAX_WITHDRAWN: usize = if cfg!(test) { 3 } else { 100 };
/// Who changed their name can do so again after this.
const RENAME: Duration = Duration::from_secs(5);
/// Of one device. The oldest are forgotten.
const MAX_ADDRESSES: usize = 32;
/// How much the offers of a device that the user knows take while they wait for
/// an answer: tens of thousands of them. Each has more to it than its list.
const MAX_WAITING_OFFERS: usize = if cfg!(test) { 4 << 20 } else { 256 << 20 };
const KEPT_OF_OFFER: usize = 4096;
/// How much the lists of files take that all strangers together offer.
const MAX_STRANGERS_OFFER: usize = 16 << 20;

/// How many ended transfers with a peer to remember while it's connected.
const MAX_OVER: usize = 1000;

/// How many transfers that aren't known here one may say are over, for that to
/// be noted.
const MAX_SAID_OVER: u32 = 10_000;

/// How often apps are told how much is there.
const TELL_EVERY: Duration = Duration::from_millis(250);

/// How long to look for a device only to tell it how a transfer ended. If it
/// comes by later, it's still told.
const TELL_FOR: u64 = 7 * 24 * 3600;

/// The ping after the word on how a transfer ended. Messages keep their order,
/// so the answer to it shows that the word was heard. That a part is there is
/// another word than what the user may say after it.
fn told_ping(id: &TransferId, part: bool) -> u64 {
    let n = u64::from_le_bytes(id.0[..8].try_into().unwrap());
    TOLD_PING | (n ^ u64::from(part)) & (TOLD_PING - 1)
}

impl State {
    /// A send that whoever has this `progress` prepares. Its user may have
    /// cancelled it since, and tried again: that's not theirs any more.
    fn prep(
        &mut self,
        id: &TransferId,
        progress: &Arc<manifest::HashProgress>,
    ) -> Option<&mut Prep> {
        let p = self.preparing.get_mut(id)?;
        Arc::ptr_eq(&p.progress, progress).then_some(p)
    }

    fn sessions(&self, p: &PeerId) -> &[Sess] {
        self.sessions.get(p).map(|v| v.as_slice()).unwrap_or(&[])
    }

    /// A connection through a relay was of no use: none came, it ended too soon, or
    /// in silence. What it does is known by that, and not by what it lets through.
    fn spoils(&mut self, peer: PeerId, remote: &str) {
        let Self { spoilt, peers, .. } = self;
        spoilt.retain(|p, _| peers.contains_key(p));
        let host = paths::relay_host(remote).to_owned();
        *spoilt.entry(peer).or_default().entry(host).or_default() += 1;
    }

    /// How often that was so with this one, if it's a relay.
    fn spoilt(&self, peer: &PeerId, remote: &str) -> u32 {
        let of = self.spoilt.get(peer);
        of.map_or(0, |of| {
            let n = of.get(paths::relay_host(remote));
            n.copied().unwrap_or(0)
        })
    }

    /// Whether files come from `p` now, or go there.
    fn moves(&self, p: &PeerId, role: Role) -> bool {
        let mut all = self.transfers.going();
        all.any(|t| t.rec.peer == *p && t.rec.role == role && t.is_moving())
    }

    /// Whether `p` knows that there can be more paths than usual while it's found
    /// out which are the best. An older version closes its oldest for each new one,
    /// however good that is.
    fn looks_around(&self, p: &PeerId) -> bool {
        self.sessions(p).iter().any(|s| s.feats.is_newer())
    }

    /// Of who has more paths than usual, close the slowest, once it's known which
    /// those are. Who receives knows. If both do, or neither, it's one of them.
    fn close_slowest(&mut self, me: PeerId, now: Instant, max: usize, behind: &HashSet<u64>) {
        let many = |list: &[Sess]| list.len() > max && !list.iter().any(|s| s.is_new(now));
        let many = self.sessions.iter().filter(|(_, list)| many(list));
        for p in many.map(|(p, _)| *p).collect::<Vec<_>>() {
            let gets = self.moves(&p, Role::Receiver);
            let ours = match gets == self.moves(&p, Role::Sender) {
                true => me < p,
                false => gets,
            };
            let best = self.widen.get(&p).map_or(0.0, |(.., tried)| tried.best);
            let list = self.sessions.entry(p).or_default();
            while ours && list.len() > max {
                let Some(i) = worst(list, None, now, best, behind) else {
                    break;
                };
                let _ = list.remove(i).close.send(true);
            }
        }
    }

    /// Whether `p` is connected and said what it can do.
    fn knows(&self, p: &PeerId) -> bool {
        self.sessions(p).iter().any(|s| s.feats.said_hello())
    }

    /// Devices to look for more paths to: those with files on the move.
    /// Also lets go of Bluetooth links no transfer needs any more, which
    /// would only drain batteries.
    fn more_paths(&mut self, me: PeerId, now: Instant, cfg: &NodeConfig) -> Vec<PeerId> {
        let mut busy: HashMap<PeerId, bool> = HashMap::new();
        // Who receives knows which paths are slow.
        let mut gets = HashSet::new();
        for t in self.transfers.going() {
            if !t.rec.status.is_terminal() {
                let (moving, unheard) = (t.is_moving(), t.is_unheard());
                *busy.entry(t.rec.peer).or_default() |= moving || unheard;
                if moving && t.rec.role == Role::Receiver || unheard {
                    gets.insert(t.rec.peer);
                }
            }
        }
        self.widen.retain(|p, _| busy.contains_key(p));
        for p in self.preparing.values().filter(|p| p.is_coming()) {
            busy.entry(p.pending.peer).or_default();
        }
        for (p, list) in &mut self.sessions {
            for s in list {
                if busy.contains_key(p) || Kind::of(&s.info) != Kind::Nearby {
                    s.used = now;
                } else if now.duration_since(s.used) > NEARBY_IDLE {
                    let _ = s.close.send(true);
                }
            }
        }
        let (mut out, behind) = (Vec::new(), self.behind(now));
        self.close_slowest(me, now, cfg.max_sessions_per_peer, &behind);
        for (p, _) in busy.into_iter().filter(|(_, moving)| *moving) {
            let best = self.widen.get(&p).map_or(0.0, |(.., tried)| tried.best);
            let has = self.sessions(&p);
            let poor = |s: &Sess| s.is_poor(now, best, &behind);
            let poor = has.iter().all(poor);
            let rates = has.iter().filter_map(|s| s.speed.lock().unwrap().rate(now));
            let best = rates.reduce(f64::max).unwrap_or_default();
            let looking = self.widening.contains_key(&p);
            let full = has.len() >= cfg.max_sessions_per_peer;
            // There's always room for a direct one.
            let direct = has.iter().any(|s| Kind::of(&s.info) == Kind::Direct);
            if looking || has.is_empty() || full && direct && !gets.contains(&p) {
                continue;
            }
            // Both sides want this. One goes first, or there would be two of
            // each path.
            let first = if me < p { now } else { now + WIDEN_SECOND };
            let (backoff, at, tried) = self.widen.entry(p).or_insert_with(|| {
                (
                    Backoff::new(cfg.reconnect_base.max(WIDEN), cfg.reconnect_max),
                    first,
                    Tried::default(),
                )
            });
            tried.best = tried.best.max(best);
            // Not much comes over any of them any more.
            if poor && !tried.poor {
                backoff.reset();
                let soon = tried.last.map_or(now, |last| last + WIDEN);
                *at = (*at).min(soon);
            }
            tried.poor = poor;
            if *at <= now {
                // It may have been fast only for a moment, or be limited by now.
                tried.best = best.max(tried.best / 2.0);
                *at = now + backoff.next_delay();
                tried.last = Some(now);
                out.push(p);
            }
        }
        out
    }
    /// How many chunks are on their way over each session, and how much that is.
    fn load(&self) -> Load {
        let mut load = Load::new();
        for c in self.transfers.going().flat_map(|t| t.inflight.values()) {
            let l = load.entry(c.sess).or_default();
            l.0 += 1;
            l.1 += c.len;
        }
        load
    }

    /// Chunks came, and so many bytes of them.
    fn arrived(
        &self,
        ctx: &SessCtx,
        id: &TransferId,
        mut which: impl Iterator<Item = (u32, u64)>,
        size: u64,
    ) {
        let session = self.sessions(&ctx.peer).iter().find(|s| s.id == ctx.sid);
        if let Some((s, t)) = session.zip(self.transfers.get(id)) {
            let asked = which.by_ref().filter_map(|at| t.inflight.get(&at));
            let asked = asked.filter(|c| c.sess == ctx.sid).map(|c| c.at).max();
            s.speed.lock().unwrap().arrived(Instant::now(), size, asked);
        }
    }

    /// Sessions with something on its way that takes twice as long as it should.
    fn behind(&self, now: Instant) -> HashSet<u64> {
        let all = self.transfers.going().flat_map(|t| t.inflight.values());
        let late = all.filter(|c| now.duration_since(c.at) > (c.due - c.at) * 2);
        late.map(|c| c.sess).collect()
    }

    /// How busy each of the sessions to someone is. Chunks asked of one that
    /// went silent, while another delivers, are up for asking again.
    fn lanes(&mut self, load: &mut Load, sessions: &[Sess], now: Instant) -> Vec<Lane> {
        let mut lanes: Vec<Lane> = sessions
            .iter()
            .map(|s| {
                let (chunks, queued) = load.get(&s.id).copied().unwrap_or_default();
                let mut speed = s.speed.lock().unwrap();
                let lane = Lane::new(s.id, &speed, now, chunks, queued);
                speed.silent = lane.silent;
                lane
            })
            .collect();
        if lanes.iter().all(|l| l.silent || l.benched) {
            return lanes;
        }
        for (l, s) in lanes.iter_mut().zip(sessions).filter(|(l, _)| l.silent) {
            let mut speed = s.speed.lock().unwrap();
            speed.bench(now);
            *l = Lane::new(s.id, &speed, now, 0, 0);
            load.remove(&s.id);
            for t in self.transfers.going_mut() {
                t.nothing_comes(|on| on == s.id);
            }
        }
        lanes
    }
    /// Devices the user has dealt with. All others together get only so much
    /// room here: there can be any number, and they may all be the same one.
    fn familiar(&self) -> HashSet<PeerId> {
        let dealt = |t: &&Transfer| t.rec.role == Role::Sender || !t.rec.accepted.is_empty();
        let by_transfer = self.transfers.values().filter(dealt).map(|t| t.rec.peer);
        let known = self.peers.iter().filter(|(_, e)| !e.is_stranger());
        let sending = self.preparing.values().map(|p| p.pending.peer);
        let known = known.map(|(p, _)| *p);
        known.chain(by_transfer).chain(sending).collect()
    }

    /// Those, and who passes on what's coming: they may connect, but that's no
    /// reason to take more from them than from anyone.
    fn expected(&self) -> HashSet<PeerId> {
        let swarms = self.transfers.going().filter_map(|t| t.swarm.as_ref());
        let mut all = self.familiar();
        all.extend(swarms.flat_map(|s| s.others()));
        all
    }

    /// `peer` calls themselves that.
    fn calls(&mut self, peer: PeerId, name: String) {
        let e = self.peers.get_mut(&peer).filter(|e| !e.nickname);
        if let Some(e) = e.filter(|e| e.name.as_ref() != Some(&name)) {
            e.name = Some(name);
            self.renamed.insert(peer, (Instant::now(), None));
            self.peers_changed();
        }
    }

    /// The user deals with `peer`, who's no stranger from now on.
    fn deals_with(&mut self, peer: PeerId) {
        let e = self.remember(peer);
        if e.added != Some(true) {
            e.added = Some(true);
            self.names.tell(peer);
            self.peers_changed();
        }
    }

    /// Something that needn't be saved at once.
    fn peers_changed(&mut self) {
        self.unsaved_peers = true;
        self.names.sort(&self.peers);
    }

    /// What's known of a device, or a new entry for it, in place of the
    /// stranger that was gone for the longest time if there are too many.
    fn remember(&mut self, peer: PeerId) -> &mut PeerEntry {
        if !self.peers.contains_key(&peer) && self.peers.len() >= MAX_STRANGERS_KNOWN {
            let familiar = self.expected();
            let strangers = self.peers.iter().filter(|(p, _)| !familiar.contains(p));
            let mut over = (strangers.clone().count() + 1).saturating_sub(MAX_STRANGERS_KNOWN);
            let mut here: HashSet<_> = self.sessions.keys().copied().collect();
            here.extend(self.transfers.values().map(|t| t.rec.peer));
            let gone = strangers.filter(|(p, _)| !here.contains(p));
            let mut gone: Vec<_> = gone.map(|(p, e)| (e.last_seen, *p)).collect();
            gone.sort_unstable();
            over = over.min(gone.len());
            for (_, p) in &gone[..over] {
                self.peers.remove(p);
            }
        }
        self.peers.entry(peer).or_insert_with(|| PeerEntry {
            peer: Some(peer),
            added: Some(false),
            ..Default::default()
        })
    }

    /// Whether this device may connect. One stranger too many takes the place
    /// of the first that wants nothing.
    fn let_in(&mut self, peer: &PeerId) -> bool {
        if self.sessions.contains_key(peer) || self.sessions.len() < MAX_STRANGERS {
            return true;
        }
        let familiar = self.expected();
        let strangers = self.sessions.iter().filter(|(p, _)| !familiar.contains(p));
        let strangers: Vec<_> = strangers.collect();
        if familiar.contains(peer) || strangers.len() < MAX_STRANGERS {
            return true;
        }
        let wants = |p: &PeerId| {
            let mut theirs = self.transfers.going().filter(|t| t.rec.peer == *p);
            theirs.any(|t| !t.rec.status.is_terminal())
        };
        let idle = strangers.iter().filter(|(p, _)| !wants(p));
        let Some((p, list)) = idle.min_by_key(|(_, list)| list.iter().map(|s| s.id).min()) else {
            return false;
        };
        for s in *list {
            let _ = s.close.send(true);
        }
        let p = **p;
        self.sessions.remove(&p);
        self.over.remove(&p);
        true
    }

    fn send_peer(&self, p: &PeerId, m: Msg) {
        if let Some(s) = self.sessions(p).first() {
            s.ctl.send(m);
        }
    }
    /// Say on a connection where we are with each transfer.
    fn greet(&self, p: &PeerId, ctl: &Ctl) {
        let ours = self.transfers.going().filter(|t| t.rec.peer == *p);
        for m in ours.flat_map(|t| t.on_session_up()) {
            ctl.send(m);
        }
    }
    /// Then how those ended that the peer may not know of, and why others
    /// wait. That depends on what it understands, so its Hello has to be there.
    fn explain(&self, p: &PeerId, feats: &Feats, say: impl Fn(Msg)) {
        if !feats.said_hello() {
            return;
        }
        for t in self.transfers.going().filter(|t| t.rec.peer == *p) {
            let mut said = match t.rec.notify_pending {
                true => t.last_word(feats),
                false => Vec::new(),
            };
            // Also of one that failed: it may be tried again.
            let tried = matches!(t.rec.status, Status::Active | Status::Failed { .. });
            if tried {
                said.extend(t.have());
            }
            if !t.rec.status.is_final() {
                said.extend(t.unplaced());
                if feats.is_newer() {
                    said.extend(t.not_now());
                }
                said.push(t.hold(feats));
            }
            said.into_iter().for_each(&say);
        }
    }
    /// Tell the peer how a transfer ended, on every connection: one may be
    /// about to die.
    fn tell_end(&self, id: &TransferId) {
        let Some(t) = self.transfers.get(id) else {
            return;
        };
        let sessions = self.sessions(&t.rec.peer).iter();
        for s in sessions.filter(|s| s.feats.said_hello()) {
            for m in t.last_word(&s.feats) {
                s.ctl.send(m);
            }
        }
    }
    fn is_over(&mut self, p: &PeerId, id: TransferId) {
        if self.sessions(p).is_empty() {
            return;
        }
        let over = self.over.entry(*p).or_default();
        over.push_front(id);
        over.truncate(MAX_OVER);
    }
    /// The sender doesn't know that the files it still has aren't wanted, and
    /// that it's over because of that.
    fn tell_failed(&self, id: &TransferId) {
        let t = &self.transfers[id];
        let failed = matches!(t.rec.status, Status::Failed { .. });
        // Older ones don't listen when they're told which files failed.
        let session = self.sessions(&t.rec.peer).first();
        let old = session.is_some_and(|s| !s.feats.is_newer());
        let doubts = old || t.live_files().next().is_some();
        if failed && t.rec.role == Role::Receiver && doubts {
            self.send_pause(&t.rec.peer, *id, Some(PauseWhy::Failed));
        }
    }

    /// Nor does it know of a file that's only wanted now, while it waits for
    /// others.
    fn tell_wanted(&self, id: &TransferId) {
        let t = &self.transfers[id];
        let waits = t.rec.paused_remote && t.rec.remote_pause == Some(PauseWhy::CantSave);
        let mut there = self.sessions(&t.rec.peer).iter();
        let there = there.find(|s| waits && s.feats.is_newer());
        if let Some((s, m)) = there.and_then(|s| Some((s, t.wants_another()?))) {
            s.ctl.send(m);
        }
    }

    /// Tell the peer whether we hold a transfer, and why when it can read that.
    fn send_pause(&self, p: &PeerId, id: TransferId, why: Option<PauseWhy>) -> bool {
        let Some(s) = self.sessions(p).first() else {
            return false;
        };
        let control = match why {
            None => Control::Resume,
            Some(why) => s.feats.pause(why),
        };
        s.ctl.send(Msg::Control { id, control });
        true
    }
}

impl Node {
    pub fn peer_id(&self) -> PeerId {
        self.inner.identity.peer_id()
    }
    pub fn identity(&self) -> &Identity {
        &self.inner.identity
    }
    pub fn config(&self) -> &NodeConfig {
        &self.inner.cfg
    }
    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.inner.events.subscribe()
    }
    pub fn listen_addresses(&self) -> Vec<Address> {
        self.inner.listen_addrs.lock().unwrap().clone()
    }
    pub fn add_advertised_address(&self, a: Address) {
        let mut g = self.inner.listen_addrs.lock().unwrap();
        if !g.contains(&a) {
            g.push(a);
        }
    }
    /// Stop advertising `a` (call [`Self::announce`] to publish the change).
    pub fn remove_advertised_address(&self, a: &Address) -> bool {
        let mut g = self.inner.listen_addrs.lock().unwrap();
        let before = g.len();
        g.retain(|x| x != a);
        g.len() != before
    }
    /// To agree on something with other devices: see [`Signals`].
    pub fn signals(&self) -> &Signals {
        &self.inner.signals
    }

    /// Keep trying to reach these, though nothing's sent to them.
    pub fn want(&self, peers: HashSet<PeerId>) {
        self.inner.st.lock().unwrap().wanted = peers;
        self.inner.wake.notify_one();
    }

    /// Everyone who hears of the transfers here is to know this as well.
    pub fn tell(&self, event: Event) {
        self.emit(event);
    }

    pub fn display_name(&self) -> Option<String> {
        self.inner.display_name.read().unwrap().clone()
    }

    /// Change the advertised name; re-announces on all discovery backends.
    pub fn set_display_name(&self, name: Option<String>) {
        *self.inner.display_name.write().unwrap() = name.map(|n| n.chars().take(64).collect());
        let profile = Msg::Profile {
            name: self.display_name(),
        };
        {
            let st = self.inner.st.lock().unwrap();
            for s in st.sessions.values().flatten() {
                s.ctl.send(profile.clone());
            }
        }
        self.keep_announcing();
    }

    /// Default directory for accepted transfers (per-peer and per-offer
    /// choices still take precedence).
    pub fn download_dir(&self) -> PathBuf {
        self.inner.download_dir.read().unwrap().clone()
    }

    pub fn set_download_dir(&self, dir: PathBuf) {
        *self.inner.download_dir.write().unwrap() = dir;
        self.note_folders();
    }

    /// Remember which drives files are to be received on, while they're there.
    fn note_folders(&self) {
        let st = self.inner.st.lock().unwrap();
        let theirs = st.peers.values().filter_map(|p| p.dest_dir.clone());
        let all: BTreeSet<_> = theirs.chain([self.download_dir()]).collect();
        drop(st);
        self.apart(("folders", all), |node, (_, all)| {
            all.iter().for_each(|dir| node.note_drive(dir));
        });
    }

    fn note_drive(&self, path: &Path) {
        if self.inner.drives.note(path) {
            self.save_drives();
        }
    }

    /// Someone doesn't want to wait for the one that this was on.
    fn forget_drive(&self, path: &Path) {
        if self.inner.drives.forget(path) {
            self.save_drives();
        }
    }

    fn save_drives(&self) {
        let all = self.inner.drives.all();
        if let Err(e) = self.inner.store.save_drives(&all) {
            tracing::warn!("noting drives: {e}");
        }
    }

    /// Peers currently seen nearby (LAN discovery and similar).
    pub async fn nearby(&self) -> Vec<PeerRecord> {
        let set = self.inner.discovery.read().unwrap().clone();
        let mut all = set.nearby().await;
        for r in &mut all {
            r.name = r.name.take().and_then(|n| self.name_for(&r.peer, &n));
        }
        all
    }

    /// What to show someone as whom others call that, or who does so themselves.
    pub fn name_for(&self, peer: &PeerId, name: &str) -> Option<String> {
        let st = self.inner.st.lock().unwrap();
        st.names.of(peer, st.peers.get(peer), name)
    }

    /// What someone this device has met is shown as.
    pub fn shown_name(&self, peer: &PeerId) -> Option<String> {
        self.inner.st.lock().unwrap().names.shown(peer)
    }

    /// Resolve an account handle (our server, ...) to device records.
    pub async fn resolve_handle(&self, handle: &str) -> Vec<PeerRecord> {
        let set = self.inner.discovery.read().unwrap().clone();
        let recs = set.resolve_handle(handle).await;
        for r in &recs {
            self.add_peer_record(r);
        }
        recs
    }

    pub fn discovery_names(&self) -> Vec<&'static str> {
        self.inner.discovery.read().unwrap().names()
    }
    pub fn add_discovery(&self, d: Arc<dyn Discovery>) {
        self.watch_for_devices(&d);
        self.inner.discovery.write().unwrap().add(d);
        self.keep_announcing();
    }

    fn watch_for_devices(&self, d: &Arc<dyn Discovery>) {
        let mut appearing = d.appearing();
        let node = self.clone();
        let mut shutdown = self.inner.shutdown.subscribe();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown.wait_for(|down| *down) => return,
                    Some(peer) = appearing.next() => node.appeared(peer),
                    else => return,
                }
            }
        });
    }

    /// `peer` has just been seen: don't wait for the next try to reach it.
    fn appeared(&self, peer: PeerId) {
        let mut st = self.inner.st.lock().unwrap();
        st.backoff.remove(&peer);
        if st.dialing.contains_key(&peer) {
            self.dial_again(&mut st, peer);
        }
        drop(st);
        self.inner.wake.notify_one();
    }

    /// Where `peer` is, or where we are, isn't what it was when we began to look
    /// for it. That may still lead there, so don't stop: a network can change
    /// more often than it takes to connect. But don't wait for it either.
    fn dial_again(&self, st: &mut State, peer: PeerId) {
        let dial = st.dialing.entry(peer).or_default();
        // There's no limit to how often this is called.
        match dial.tasks.len() {
            0 | 1 => self.dial(st, peer),
            _ => dial.again = true,
        }
    }

    fn dial(&self, st: &mut State, peer: PeerId) {
        let node = self.clone();
        let task = tokio::spawn(async move {
            let done = node.connect(peer).await;
            node.dialed(peer, done);
        });
        let dial = st.dialing.entry(peer).or_default();
        dial.tasks.push(task.abort_handle());
    }

    /// Don't try to reach `peer` for a while, and for longer each time.
    fn put_off(&self, st: &mut State, peer: PeerId) -> Duration {
        let (base, max) = (self.inner.cfg.reconnect_base, self.inner.cfg.reconnect_max);
        let new = || (Backoff::new(base, max), Instant::now());
        let (backoff, at) = st.backoff.entry(peer).or_insert_with(new);
        let d = backoff.next_delay();
        *at = Instant::now() + d;
        d
    }

    /// What this task came to.
    fn dialed(&self, peer: PeerId, done: Result<()>) {
        let mut st = self.inner.st.lock().unwrap();
        let Some(dial) = st.dialing.get_mut(&peer) else {
            return;
        };
        dial.tasks.retain(|t| t.id() != tokio::task::id());
        if done.is_err() && !dial.tasks.is_empty() {
            return;
        }
        let dial = st.dialing.remove(&peer).unwrap_or_default();
        dial.tasks.iter().for_each(AbortHandle::abort);
        let Err(e) = done else { return };
        if dial.again {
            self.inner.wake.notify_one();
            return;
        }
        let d = self.put_off(&mut st, peer);
        tracing::debug!("reconnect to {peer:?} failed ({e}); retry in {d:?}");
        if let Error::Refused(why) = e {
            let told = st.refused.insert(peer, why.clone());
            drop(st);
            if told.as_ref() != Some(&why) {
                self.warn(peer, format!("Not connected yet: {why}"));
            }
        }
    }

    /// Stop for good. Progress is saved, sessions close, and from here on
    /// this node never writes to its state or download folders again: a
    /// new node may already own them (a restart in the same process, or
    /// the identity being deleted), and two writers would race, e.g. both
    /// finishing the same file under two names.
    pub fn shutdown(&self) {
        self.inner.shutdown.send_replace(true);
        // Whoever was writing is done with it then.
        drop(self.inner.writing.write().unwrap());
        let mut st = self.inner.st.lock().unwrap();
        let store = self.inner.store.as_ref();
        let mut all = !st.unsaved_peers || self.save_peers(&mut st).is_ok();
        let mut parts = Vec::new();
        let closed = self.inner.closed.lock().unwrap();
        for t in st.transfers.going_mut() {
            all &= t.save(store);
            t.close();
            parts.extend(t.partial(&closed));
        }
        // The clock may be put back before the next start.
        let said = *self.inner.said.lock().unwrap();
        if said > 0 {
            let _ = store.save_said(said);
        }
        store.close(all.then_some(&parts));
        for ss in st.sessions.values() {
            for s in ss {
                let _ = s.close.send(true);
            }
        }
        // Handlers still running look transfers up and find none. Sends
        // still being prepared stop and start over after a restart.
        st.transfers.clear();
        for p in st.preparing.values() {
            p.progress.cancel.store(true, Ordering::Relaxed);
        }
        st.preparing.clear();
    }

    /// End all that's still going, as its user would, before this identity is
    /// deleted: whoever is there hears of it, and nothing half-received is left.
    /// Not longer than a few seconds, though.
    pub async fn cancel_all(&self) {
        let ids: Vec<_> = {
            let st = self.inner.st.lock().unwrap();
            let going = st.transfers.going();
            let going = going.filter(|t| !t.rec.status.is_final());
            let going = going.map(|t| t.rec.id);
            going.chain(st.preparing.keys().copied()).collect()
        };
        for id in &ids {
            let failed = |t: &mut Transfer| t.rec.status.is_terminal();
            let _ = match self.with(id, failed) {
                // It has what came so far until then.
                Some(true) => self.remove(*id),
                _ => self.cancel(*id, "cancelled by user").map(drop),
            };
        }
        let is_done = |id: &TransferId| {
            let mut st = self.inner.st.lock().unwrap();
            let Some(t) = st.transfers.get_mut(id) else {
                return !self.made(id).exists();
            };
            let left = self.left(t).dirs.iter().any(|dir| dir.exists());
            let (peer, owes) = (t.rec.peer, t.rec.notify_pending);
            !left && !(owes && !st.sessions(&peer).is_empty())
        };
        let done = async {
            while !ids.iter().all(is_done) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        let _ = tokio::time::timeout(Duration::from_secs(5), done).await;
    }

    fn emit(&self, e: Event) {
        let shown = self.inner.shown.read().unwrap();
        let _ = self.inner.events.send(e.of(|id| shown.first(id)));
    }

    // ----- peers ------------------------------------------------------------

    /// Our signed record, as published to discovery backends.
    /// Our record as published to servers and public DHTs: keys and
    /// addresses only. Peers learn our name inside the encrypted session.
    pub fn signed_record(&self) -> Result<SignedPeerRecord> {
        self.record(None)
    }

    /// Our record for the local network, where the name is what lets
    /// people pick us out of the Nearby list.
    pub fn signed_local_record(&self) -> Result<SignedPeerRecord> {
        self.record(self.display_name())
    }

    fn record(&self, name: Option<String>) -> Result<SignedPeerRecord> {
        let now = crate::store::now_secs();
        // Each counts for more than the last, also once the clock is put right:
        // that's often a moment after the computer started.
        let seq = {
            let (mut last, now) = (self.inner.said.lock().unwrap(), now * 1000);
            *last = crate::store::now_millis().max(*last + 1);
            // It has been put back.
            if *last > now + 5_000 {
                let _ = self.inner.store.save_said(*last);
            }
            *last
        };
        PeerRecord {
            peer: self.peer_id(),
            seq,
            expires_at: now + 3600,
            name,
            handle: None,
            addresses: self.listen_addresses(),
        }
        .sign_fitting(&self.inner.identity, |signed| Ok(signed.clone()))
    }

    /// Publish our record on every enabled discovery backend, once.
    pub async fn announce(&self) -> Vec<(&'static str, Result<()>)> {
        let set = self.inner.discovery.read().unwrap().clone();
        set.publish(|local| self.record_for(local)).await
    }

    /// The same by itself, now and from time to time. To be called whenever
    /// there's something new to say.
    pub fn keep_announcing(&self) {
        let set = self.inner.discovery.read().unwrap().clone();
        let (me, mut shut) = (self.clone(), self.inner.shutdown.subscribe());
        tokio::spawn(async move {
            tokio::select! {
                _ = set.keep_publishing(|local| me.record_for(local)) => {}
                _ = shut.wait_for(|over| *over) => {}
            }
        });
    }

    fn record_for(&self, local: bool) -> Result<SignedPeerRecord> {
        match local {
            true => self.signed_local_record(),
            false => self.signed_record(),
        }
    }

    /// Learn addresses for a peer (from a QR code, LAN, a contact card ...).
    pub fn add_peer_record(&self, rec: &PeerRecord) {
        let mut st = self.inner.st.lock().unwrap();
        // Not every record comes signed and checked: a QR code, say.
        let name = rec.name.as_deref().and_then(manifest::shown_name);
        let e = st.remember(rec.peer);
        let known = |e: &PeerEntry| {
            // In another order they aren't news.
            let addresses: HashSet<_> = e.addresses.iter().cloned().collect();
            (e.name.clone(), addresses)
        };
        let before = known(e);
        if e.name.is_none() {
            e.name = name;
        }
        // The latest first: those it no longer has are the ones to forget.
        e.addresses.retain(|a| !rec.addresses.contains(a));
        e.addresses.splice(0..0, rec.addresses.iter().cloned());
        e.addresses.truncate(MAX_ADDRESSES);
        if before != known(e) {
            st.peers_changed();
            drop(st);
            self.emit(Event::PeerUpdated { peer: rec.peer });
        }
    }

    pub fn add_peer_address(&self, peer: PeerId, addr: Address) {
        self.add_peer_record(&PeerRecord {
            peer,
            seq: 0,
            expires_at: u64::MAX,
            name: None,
            handle: None,
            addresses: vec![addr],
        });
    }

    pub fn peers(&self) -> Vec<PeerEntry> {
        self.inner
            .st
            .lock()
            .unwrap()
            .peers
            .values()
            .cloned()
            .collect()
    }

    /// Update the user's trust settings for a peer. An error means that they
    /// count, but aren't saved yet.
    pub fn set_peer(&self, peer: PeerId, f: impl FnOnce(&mut PeerEntry)) -> Result<()> {
        self.change_peer(peer, true, |e| {
            e.added = Some(true);
            f(e);
        })
    }

    /// If it's not known, only `make` makes an entry for it.
    fn change_peer(&self, peer: PeerId, make: bool, f: impl FnOnce(&mut PeerEntry)) -> Result<()> {
        let mut st = self.inner.st.lock().unwrap();
        let new = !st.peers.contains_key(&peer);
        if new && !make {
            return Ok(());
        }
        let e = st.peers.entry(peer).or_insert_with(|| PeerEntry {
            peer: Some(peer),
            ..Default::default()
        });
        let before = e.clone();
        f(e);
        e.peer = Some(peer);
        let (same, folder) = (*e == before, e.dest_dir != before.dest_dir);
        let shown = |e: &PeerEntry| (e.verified, e.is_stranger());
        let shown = shown(e) != shown(&before);
        if same && !new && !st.unsaved_peers {
            return Ok(());
        }
        let saved = self.save_peers(&mut st);
        drop(st);
        if folder {
            self.note_folders();
        }
        match shown {
            true => self.emit_person(peer),
            false => self.emit(Event::PeerUpdated { peer }),
        }
        saved
    }

    /// Forget a contact: its name, addresses, trust and settings. Its
    /// transfers stay in the history. If it connects again it shows up as a
    /// new, unverified device; use [`Self::block_peer`] to keep it out.
    pub fn remove_peer(&self, peer: &PeerId) -> Result<bool> {
        let mut st = self.inner.st.lock().unwrap();
        if st.peers.remove(peer).is_none() {
            return Ok(false);
        }
        let saved = self.save_peers(&mut st);
        // They say what they're called when they connect again.
        for s in st.sessions(peer) {
            let _ = s.close.send(true);
        }
        drop(st);
        self.emit_person(*peer);
        saved.map(|()| true)
    }

    /// Block (or unblock) a device: no sessions with it, so no offers, and
    /// no mailbox deliveries. Blocking drops its trust and auto-accept,
    /// closes its sessions, and ends what was still going with it.
    pub fn block_peer(&self, peer: PeerId, blocked: bool) -> Result<()> {
        let saved = self.change_peer(peer, true, |e| {
            // Nobody becomes a contact by being unblocked.
            e.added.get_or_insert(false);
            e.blocked = blocked;
            if blocked {
                e.verified = false;
                e.auto_accept = false;
            }
        });
        if !blocked {
            return saved;
        }
        let (made, over) = {
            let mut st = self.inner.st.lock().unwrap();
            for s in st.sessions(&peer) {
                let _ = s.close.send(true);
            }
            let made = st.preparing.iter();
            // Later parts go with the one that's on its way.
            let made = made.filter(|(_, p)| p.pending.peer == peer && !p.pending.later());
            let made: Vec<_> = made.map(|(id, _)| *id).collect();
            let mut over = Vec::new();
            for t in st.transfers.going_mut().filter(|t| t.rec.peer == peer) {
                if !t.rec.status.is_final() {
                    // They hear of it if they're unblocked, but not why.
                    t.cancel("cancelled by user".into(), self.inner.store.as_ref());
                    self.clear(t);
                    let _ = std::fs::remove_file(self.sealed_path(&t.rec.id));
                    over.push(t.rec.id);
                }
            }
            (made, over)
        };
        for id in made.iter().filter(|id| self.cancel_prep(id)).chain(&over) {
            self.emit_update(id);
        }
        saved
    }

    /// Another identity of the same user has this contact, or doesn't: what was
    /// decided there counts here as well, also before they've met this one. Whom
    /// it doesn't have is a stranger.
    pub fn follow_contact(&self, peer: PeerId, theirs: Option<PeerEntry>) -> Result<()> {
        let known = theirs.as_ref().is_some_and(|p| !p.is_stranger());
        let is = theirs.unwrap_or_default();
        if is.blocked && !self.is_blocked(&peer) {
            self.block_peer(peer, true)?;
        }
        self.change_peer(peer, known, |e| {
            let new = is.addresses.iter().filter(|a| !e.addresses.contains(a));
            let new: Vec<_> = new.cloned().collect();
            e.addresses.extend(new);
            e.addresses.truncate(MAX_ADDRESSES);
            if is.nickname || e.nickname || e.name.is_none() {
                e.name = is.name;
            }
            e.nickname = is.nickname;
            e.added = Some(known);
            e.verified = is.verified;
            (e.auto_accept, e.asks) = (is.auto_accept, is.asks);
            e.dest_dir = is.dest_dir;
            e.limits = is.limits;
            e.blocked = is.blocked;
        })?;
        self.pump_peer(&peer);
        Ok(())
    }

    /// Tell the user something about this device.
    pub fn warn(&self, peer: PeerId, message: String) {
        self.emit(Event::Warning {
            id: None,
            peer: Some(peer),
            message,
        });
    }

    /// Where it keeps its transfers.
    pub fn state_dir(&self) -> &Path {
        &self.inner.cfg.state_dir
    }

    pub fn is_blocked(&self, peer: &PeerId) -> bool {
        self.inner
            .st
            .lock()
            .unwrap()
            .peers
            .get(peer)
            .is_some_and(|p| p.blocked)
    }

    /// If that fails, it's tried again from time to time.
    fn save_peers(&self, st: &mut State) -> Result<()> {
        st.names.sort(&st.peers);
        let all: Vec<_> = st.peers.values().cloned().collect();
        let mut fails = self.inner.saving_peers.lock().unwrap();
        let saved = self.inner.store.save_peers(&all);
        Self::says_unsaved(&mut fails, &saved);
        st.unsaved_peers = saved.is_err();
        saved.map_err(|e| {
            Error::Other(format!(
                "That's so for now, but couldn't be saved yet, and would be undone by a restart: {e}"
            ))
        })
    }

    /// What others say of themselves can come at any rate, and nobody has to wait
    /// until it's saved.
    fn note_peers(&self) {
        let (changed, unsaved) = {
            let mut st = self.inner.st.lock().unwrap();
            let over = |_: &PeerId, (at, _): &mut (Instant, Option<String>)| at.elapsed() >= RENAME;
            let due: Vec<_> = st.renamed.extract_if(over).collect();
            for (peer, (_, name)) in due {
                name.into_iter().for_each(|name| st.calls(peer, name));
            }
            let changed = st.names.changed();
            let unsaved = st.unsaved_peers.then(|| {
                st.unsaved_peers = false;
                let all: Vec<_> = st.peers.values().cloned().collect();
                (all, self.inner.saving_peers.lock().unwrap())
            });
            (changed, unsaved)
        };
        if let Some((all, mut fails)) = unsaved {
            let saved = waiting(|| self.inner.store.save_peers(&all));
            Self::says_unsaved(&mut fails, &saved);
            drop(fails);
            if saved.is_err() {
                self.inner.st.lock().unwrap().unsaved_peers = true;
            }
        }
        changed.into_iter().for_each(|peer| self.emit_person(peer));
    }

    /// Something of `peer` changed that their transfers say, too.
    fn emit_person(&self, peer: PeerId) {
        self.emit(Event::PeerUpdated { peer });
        let ids: Vec<_> = {
            let st = self.inner.st.lock().unwrap();
            let theirs = st.transfers.values().filter(|t| t.rec.peer == peer);
            theirs.map(|t| t.rec.id).collect()
        };
        ids.iter().for_each(|id| self.emit_update(id));
    }

    /// Once, not each time it's tried.
    fn says_unsaved(fails: &mut bool, saved: &Result<()>) {
        if let (Err(e), false) = (saved, *fails) {
            tracing::warn!("saving peers: {e}");
        }
        *fails = saved.is_err();
    }

    pub fn connected(&self) -> Vec<PeerId> {
        let st = self.inner.st.lock().unwrap();
        let some = st.sessions.iter().filter(|(_, all)| !all.is_empty());
        some.map(|(peer, _)| *peer).collect()
    }

    pub fn is_connected(&self, peer: &PeerId) -> bool {
        !self.inner.st.lock().unwrap().sessions(peer).is_empty()
    }

    // ----- codes (PAKE pairing) ---------------------------------------------

    /// Create a one-off transfer code for receiving. Show it (or its QR) to
    /// the sender. The nameplate is published via discovery; the secret part
    /// never leaves this device.
    pub async fn create_code(&self, ttl: Duration) -> Result<PakeCode> {
        let rec = self.signed_record()?;
        let set = self.inner.discovery.read().unwrap().clone();
        // Prefer a server-allocated nameplate (collision-free); otherwise
        // pick a random local one. Ask every backend at once and don't let
        // an unreachable server keep the user waiting.
        let claims = set.backends().iter().map(|b| {
            let rec = rec.clone();
            async move {
                match tokio::time::timeout(Duration::from_secs(6), b.claim_nameplate(&rec)).await {
                    Ok(Ok(np))
                        if crate::crypto::PakeCode::parse(&format!("{np}-xxx")).is_ok()
                            && !np.contains('-') =>
                    {
                        Some((np, b.name()))
                    }
                    _ => None,
                }
            }
        });
        let claimed = futures::future::join_all(claims)
            .await
            .into_iter()
            .flatten()
            .next();
        let (nameplate, claimed_by) = match claimed {
            Some((n, by)) => (n, Some(by)),
            None => {
                let mut b = [0u8; 4];
                getrandom::fill(&mut b).map_err(|e| Error::Other(e.to_string()))?;
                (format!("{}", u32::from_le_bytes(b) % 1_000_000), None)
            }
        };
        let code = PakeCode::generate(&nameplate, 3);
        self.inner.codes.lock().unwrap().insert(
            nameplate.clone(),
            CodeSlot {
                code: code.clone(),
                failures: 0,
                expires: Instant::now() + ttl,
                used_by: None,
            },
        );
        // Slow backends (DHTs take tens of seconds) publish in the
        // background; the code is usable as soon as any of them has it.
        let others: Vec<_> = set
            .backends()
            .iter()
            .filter(|b| Some(b.name()) != claimed_by)
            .cloned()
            .collect();
        if !others.is_empty() {
            let (tx, mut rx) = tokio::sync::mpsc::channel::<bool>(others.len());
            for b in others {
                let (rec, np, tx) = (rec.clone(), nameplate.clone(), tx.clone());
                tokio::spawn(async move {
                    let ok = b.publish_nameplate(&np, &rec).await;
                    if let Err(e) = &ok {
                        tracing::debug!("{}: publishing code {np} failed: {e}", b.name());
                    }
                    let _ = tx.send(ok.is_ok()).await;
                });
            }
            drop(tx);
            if claimed_by.is_none() {
                // Nobody allocated it: wait (briefly) for one to carry it.
                let first_ok = tokio::time::timeout(Duration::from_secs(8), async {
                    while let Some(ok) = rx.recv().await {
                        if ok {
                            return true;
                        }
                    }
                    false
                })
                .await
                .unwrap_or(false);
                if !first_ok {
                    tracing::warn!("no discovery backend has the code yet; it may only work nearby until one does");
                }
            }
        }
        Ok(code)
    }

    /// Connect to whoever holds `code`, authenticating them by the code
    /// (SPAKE2), and pin their key. Returns their peer id.
    ///
    /// Every path to the code's holder is dialled at once, but the code is
    /// tried on one connection at a time: the holder counts each wrong try
    /// towards burning the code, so a typo must cost one try, not one per
    /// path. A connection that ends before the code was tried (an old
    /// address now used by someone else) moves on to the next one.
    pub async fn pair_with_code(&self, code: &PakeCode, hint_addrs: &[Address]) -> Result<PeerId> {
        let mut addrs: Vec<Address> = hint_addrs.to_vec();
        let set = self.inner.discovery.read().unwrap().clone();
        for r in set.lookup_nameplate(&code.nameplate).await {
            addrs.extend(r.addresses);
        }
        if addrs.is_empty() {
            return Err(Error::NotFound(format!(
                "nobody is listening on code {}",
                code.nameplate
            )));
        }
        let params = HandshakeParams {
            expect: None,
            pake: Some(code.clone()),
        };
        let (tx, mut rx) = mpsc::unbounded_channel();
        let node = self.clone();
        let plan = self.dial_plan(&addrs);
        let dialer = tokio::spawn(async move {
            let mut futs: FuturesUnordered<_> = plan
                .into_iter()
                .map(|(a, delay)| {
                    let node = node.clone();
                    async move {
                        tokio::time::sleep(Duration::from_millis(delay)).await;
                        node.dial_link(&a, None).await
                    }
                })
                .collect();
            while let Some(r) = futs.next().await {
                if tx.send(r).is_err() {
                    return;
                }
            }
        });
        let mut last = Error::NotFound("no dialable address".into());
        let res = loop {
            let Some(link) = rx.recv().await else {
                break Err(Error::NotFound(format!(
                    "no device took code {}: it may have expired or been used already, or its device can't be reached ({last})",
                    code.nameplate
                )));
            };
            let link = match link {
                Ok(l) => l,
                Err(e) => {
                    last = e;
                    continue;
                }
            };
            let hs = tokio::time::timeout(
                self.inner.cfg.handshake_timeout,
                crypto::connect(&self.inner.suites, link, &self.inner.identity, &params),
            )
            .await
            .unwrap_or(Err(Error::Timeout));
            match hs {
                Ok(ch) => break Ok(ch),
                // The code was tried and refused: don't spend another try.
                Err(e @ Error::Auth(_)) => break Err(e),
                Err(e) => last = e,
            }
        };
        dialer.abort();
        let ch = res?;
        let peer = ch.remote;
        let _ = self.set_peer(peer, |e| e.verified = true);
        self.register_session(ch);
        Ok(peer)
    }

    // ----- connections ------------------------------------------------------

    fn spawn_listener(&self, mut l: Box<dyn crate::transport::Listener>) {
        {
            let addrs = l.addresses();
            let mut g = self.inner.listen_addrs.lock().unwrap();
            for a in &addrs {
                if !g.contains(a) {
                    g.push(a.clone());
                }
            }
            self.inner
                .listeners
                .lock()
                .unwrap()
                .push((addrs, l.address_source()));
        }
        let node = self.clone();
        let mut shut = self.inner.shutdown.subscribe();
        tokio::spawn(async move {
            let mut begun = Begun::default();
            loop {
                let link = tokio::select! {
                    r = l.accept() => r,
                    _ = shut.changed() => return,
                };
                match link {
                    Ok(link) => {
                        let n = node.clone();
                        let from = Address::new(&*link.info.remote).ok();
                        let task = tokio::spawn(async move {
                            if let Err(e) = n.accept_link(link).await {
                                tracing::debug!("inbound handshake failed: {e}");
                            }
                        });
                        begun.add(from.and_then(|a| a.ip()), task.abort_handle());
                    }
                    Err(e) => {
                        tracing::warn!("listener error: {e}");
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                }
            }
        });
    }

    /// Hand an inbound link (from any transport, relay, or external
    /// listener) to the node.
    pub async fn accept_link(&self, link: Link) -> Result<()> {
        let inner = self.inner.clone();
        let mut used_code: Option<String> = None;
        let fut = crypto::accept(&self.inner.suites, link, &self.inner.identity, |pre| {
            if !pre.pake {
                return Ok(HandshakeParams::default());
            }
            let mut codes = inner.codes.lock().unwrap();
            codes.retain(|_, s| s.expires > Instant::now());
            // A code that already paired a device is not reported as such:
            // whoever asks can't tell it from a code that never existed.
            let slot = codes
                .get(&pre.nameplate)
                .filter(|s| s.used_by.is_none())
                .ok_or_else(|| Error::Handshake("unknown or expired code".into()))?;
            used_code = Some(pre.nameplate.clone());
            Ok(HandshakeParams {
                expect: None,
                pake: Some(slot.code.clone()),
            })
        });
        let res = tokio::time::timeout(self.inner.cfg.handshake_timeout, fut)
            .await
            .map_err(|_| Error::Timeout)?;
        match (res, used_code) {
            (Ok(ch), None) => {
                self.register_session(ch);
                Ok(())
            }
            (Ok(ch), Some(np)) => {
                let peer = ch.remote;
                {
                    let mut codes = self.inner.codes.lock().unwrap();
                    match codes.get_mut(&np) {
                        Some(s) if s.used_by.is_none() => s.used_by = Some(peer),
                        Some(s) if s.used_by == Some(peer) => {}
                        // Someone else paired first while this handshake ran.
                        _ => return Err(Error::Auth(format!("code {np} was already used"))),
                    }
                }
                let _ = self.set_peer(peer, |e| e.verified = true);
                self.register_session(ch);
                self.emit(Event::CodeUsed {
                    nameplate: np.clone(),
                    peer,
                });
                let node = self.clone();
                tokio::spawn(async move {
                    let set = node.inner.discovery.read().unwrap().clone();
                    set.release_nameplate(&np).await;
                });
                Ok(())
            }
            (Err(e), Some(np)) => {
                // Only a code that was actually tried and refused counts
                // as a guess; dropped or timed-out connections don't.
                if matches!(e, Error::Auth(_)) && self.note_wrong_guess(&np) {
                    let node = self.clone();
                    tokio::spawn(async move {
                        let set = node.inner.discovery.read().unwrap().clone();
                        set.release_nameplate(&np).await;
                    });
                }
                Err(e)
            }
            (Err(e), None) => Err(e),
        }
    }

    /// Count a wrong guess at a code; burn the code on the last allowed
    /// one. Returns whether it was burned.
    fn note_wrong_guess(&self, np: &str) -> bool {
        let mut codes = self.inner.codes.lock().unwrap();
        let Some(s) = codes.get_mut(np).filter(|s| s.used_by.is_none()) else {
            return false;
        };
        s.failures += 1;
        if s.failures < CODE_MAX_FAILURES {
            return false;
        }
        codes.remove(np);
        drop(codes);
        self.emit(Event::CodeBurned {
            nameplate: np.to_string(),
        });
        self.emit(Event::Warning {
            id: None,
            peer: None,
            message: format!("code {np} disabled after repeated wrong guesses"),
        });
        true
    }

    /// Withdraw a code we created before it is used or expires.
    pub async fn revoke_code(&self, nameplate: &str) {
        let had = self.inner.codes.lock().unwrap().remove(nameplate).is_some();
        if had {
            let set = self.inner.discovery.read().unwrap().clone();
            set.release_nameplate(nameplate).await;
        }
    }

    /// Open a transport link to `addr`, without a handshake.
    async fn dial_link(&self, addr: &Address, from: Option<&Interface>) -> Result<Link> {
        let dial = self.inner.transports.dial(addr, from);
        let link = tokio::time::timeout(self.inner.cfg.dial_timeout, dial).await;
        link.map_err(|_| Error::Timeout)?
    }

    async fn dial_one(
        &self,
        addr: &Address,
        from: Option<&Interface>,
        p: &HandshakeParams,
    ) -> Result<SecureChannel> {
        let link = self.dial_link(addr, from).await?;
        tokio::time::timeout(
            self.inner.cfg.handshake_timeout,
            crypto::connect(&self.inner.suites, link, &self.inner.identity, p),
        )
        .await
        .map_err(|_| Error::Timeout)?
    }

    /// Dial all addresses at once, those found later as they come; the first
    /// authenticated session on which they say something wins (happy-eyeballs
    /// across IPs, transports and relays). Until then it's not sure that they
    /// know of it: a relay can keep the end of the handshake to itself.
    async fn dial_any(
        &self,
        addrs: impl Stream<Item = Vec<Address>>,
        from: Option<&Interface>,
        p: &HandshakeParams,
    ) -> Result<SecureChannel> {
        // Of all that went wrong, what helps the most to know.
        let telling = |e: &Error| match e {
            Error::Auth(_) => 2,
            Error::Refused(_) => 1,
            _ => 0,
        };
        let mut addrs = std::pin::pin!(addrs.fuse());
        let mut tried = HashSet::new();
        let mut dials = FuturesUnordered::new();
        let mut unheard = FuturesUnordered::new();
        // Those that are waited for, and since when.
        let mut waits: Vec<(Address, Instant)> = Vec::new();
        let mut hold = Instant::now();
        let mut last = Error::NotFound("no dialable address".into());
        let spoilt = |a: &Address| {
            let of = p.expect.filter(|_| Kind::of_address(a) == Kind::Relayed);
            let st = self.inner.st.lock().unwrap();
            of.map_or(0, |p| st.spoilt(&p, a.as_str()))
        };
        let spoils = |a: &Address| {
            if let Some(p) = p.expect.filter(|_| Kind::of_address(a) == Kind::Relayed) {
                self.inner.st.lock().unwrap().spoils(p, a.as_str());
            }
        };
        // How many are tried that aren't spoilt. Once there are none the others
        // needn't wait any longer.
        let (mut going, none) = (0, watch::Sender::new(false));
        loop {
            // Most answer at once. The other side needn't take the rest too.
            let held = !unheard.is_empty() && Instant::now() < hold;
            tokio::select! {
                Some(mut found) = addrs.next() => {
                    found.retain(|a| tried.insert(a.clone()));
                    for (a, mut delay_ms) in self.dial_plan(&found) {
                        let bad = spoilt(&a);
                        going += usize::from(bad == 0);
                        if bad > 0 {
                            delay_ms += 600 << (bad - 1).min(5);
                        }
                        let mut none = none.subscribe();
                        dials.push(async move {
                            // Stagger slightly so preferred (direct / highest-priority relay) addresses win ties.
                            tokio::select! {
                                _ = tokio::time::sleep(Duration::from_millis(delay_ms)) => {}
                                _ = none.wait_for(|none| *none), if bad > 0 => {}
                            }
                            (bad == 0, self.dial_one(&a, from, p).await, a)
                        });
                    }
                    none.send_replace(going == 0);
                }
                Some((good, dialed, a)) = dials.next(), if !held => match dialed {
                    Ok(ch) => {
                        // One that's silent holds up the others only once.
                        if waits.is_empty() {
                            hold = Instant::now() + FIRST_WORD;
                        }
                        waits.push((a.clone(), Instant::now()));
                        let word = first_word(ch, self.inner.cfg.handshake_timeout);
                        unheard.push(async move { (good, word.await, a) });
                    }
                    Err(e) => {
                        going -= usize::from(good);
                        none.send_replace(going == 0);
                        last = if telling(&e) >= telling(&last) { e } else { last };
                    }
                },
                Some((good, heard, a)) = unheard.next() => {
                    waits.retain(|(w, _)| *w != a);
                    match heard {
                        Ok(ch) => {
                            let long = waits.iter().filter(|(_, at)| at.elapsed() >= FIRST_WORD);
                            long.for_each(|(a, _)| spoils(a));
                            return Ok(ch);
                        }
                        Err(e) => {
                            spoils(&a);
                            going -= usize::from(good);
                            none.send_replace(going == 0);
                            last = if telling(&e) >= telling(&last) { e } else { last };
                        }
                    }
                }
                _ = tokio::time::sleep_until(hold), if held => {}
                else => return Err(last),
            }
        }
    }

    /// Which addresses to dial, and after how many milliseconds: direct
    /// ones first, then relays by priority, then last-resort paths.
    fn dial_plan(&self, addrs: &[Address]) -> Vec<(Address, u64)> {
        let mut seen = HashSet::new();
        let mut direct = Vec::new();
        let mut relays = Vec::new();
        let mut last_resort = Vec::new();
        for a in addrs {
            if !seen.insert(a.clone()) || !self.inner.transports.knows(a) {
                continue;
            }
            if self.inner.transports.address_priority(a) <= crate::transport::LAST_RESORT {
                last_resort.push(a.clone());
            } else if a.scheme().starts_with("relay+") {
                let prio = self.inner.transports.address_priority(a);
                relays.push((prio, a.clone()));
            } else {
                direct.push(a.clone());
            }
        }
        relays.sort_by_key(|a| std::cmp::Reverse(a.0));

        let relay_base_ms: u64 = if direct.is_empty() { 0 } else { 150 };
        let mut ordered: Vec<(Address, u64)> = Vec::with_capacity(direct.len() + relays.len());
        for (i, a) in direct.into_iter().enumerate() {
            ordered.push((a, 50 * i.min(20) as u64));
        }
        for (i, (prio, a)) in relays.into_iter().enumerate() {
            let mut delay = relay_base_ms + 50 * i.min(20) as u64;
            if prio < 0 {
                delay += 600;
            }
            ordered.push((a, delay));
        }
        let last_base_ms: u64 = if ordered.is_empty() { 0 } else { 1500 };
        for (i, a) in last_resort.into_iter().enumerate() {
            ordered.push((a, last_base_ms + 250 * i.min(20) as u64));
        }
        ordered
    }

    /// Ensure a session to `peer` exists (dialling all known addresses).
    pub async fn connect(&self, peer: PeerId) -> Result<()> {
        if self.is_connected(&peer) {
            return Ok(());
        }
        if self.is_blocked(&peer) {
            return Err(Error::Auth("this device is blocked".into()));
        }
        let ch = self.dial_peer(peer, self.addresses_of(peer), None).await?;
        self.register_session(ch);
        Ok(())
    }

    /// Every address of `peer`: those known, then those looked up as they're
    /// found.
    fn addresses_of(&self, peer: PeerId) -> impl Stream<Item = Vec<Address>> + '_ {
        let known = {
            let st = self.inner.st.lock().unwrap();
            let known = st.peers.get(&peer).map(|e| e.addresses.clone());
            known.unwrap_or_default()
        };
        let set = self.inner.discovery.read().unwrap().clone();
        let found = set.lookups(peer).map(|record| {
            self.add_peer_record(&record);
            record.addresses
        });
        stream::iter([known]).chain(found)
    }

    /// Learn what discovery says about `peer`.
    async fn look_up(&self, peer: PeerId) {
        let set = self.inner.discovery.read().unwrap().clone();
        for record in set.lookup(&peer).await {
            self.add_peer_record(&record);
        }
    }

    fn signal(&self, to: PeerId, what: &serde_json::Value) -> Result<()> {
        let data = what.to_string().into_bytes();
        let st = self.inner.st.lock().unwrap();
        let session = st.sessions(&to).iter().find(|s| s.feats.is_newer());
        let session = session.ok_or(Error::Closed)?;
        // It may well be an answer.
        session.ctl.reply(Msg::Signal { data });
        Ok(())
    }

    /// Open the paths that are missing to a device that is connected already.
    async fn add_paths(&self, peer: PeerId) {
        let source = self.inner.cfg.interfaces;
        let found = tokio::task::spawn_blocking(source).await;
        let mut interfaces = found.unwrap_or_default();
        if self.inner.policy.pause_on_metered() {
            interfaces.retain(|i| !i.metered);
        }
        let wanted = |addrs: Option<&[Address]>| {
            let st = self.inner.st.lock().unwrap();
            let have: Vec<_> = st.sessions(&peer).iter().map(|s| s.info.clone()).collect();
            let known = st.peers.get(&peer).map(|e| e.addresses.as_slice());
            let addrs = addrs.or(known).unwrap_or_default();
            paths::wanted(&have, addrs.iter(), &interfaces)
        };
        if wanted(None).is_empty() {
            return;
        }
        // What's known already doesn't have to wait for one who doesn't answer.
        let mut looks = std::pin::pin!(self.look_up(peer));
        let soon = Duration::from_secs(2);
        if tokio::time::timeout(soon, &mut looks).await.is_err() {
            tokio::join!(self.open_paths(peer, &wanted), looks);
        }
        self.open_paths(peer, &wanted).await;
    }

    /// Those of the ones it knows that are `wanted`.
    async fn open_paths(
        &self,
        peer: PeerId,
        wanted: &impl Fn(Option<&[Address]>) -> Vec<paths::Want>,
    ) {
        let known = {
            let st = self.inner.st.lock().unwrap();
            st.peers.get(&peer).map(|e| e.addresses.clone())
        };
        let mut addrs = known.unwrap_or_default();
        // What we can agree on here needs no server for it.
        let agreeing = {
            let st = self.inner.st.lock().unwrap();
            let mut sessions = st.sessions(&peer).iter();
            sessions.any(|s| s.feats.is_newer())
        };
        for t in self.inner.transports.all().iter().filter(|_| agreeing) {
            if let Some(address) = t.address_over_signals(&peer) {
                addrs.retain(|a| a.scheme() != address.scheme());
                addrs.push(address);
            }
        }
        // The best relays first: there may not be room for all.
        addrs.sort_by_key(|a| std::cmp::Reverse(self.inner.transports.address_priority(a)));
        let mut wants = wanted(Some(&addrs));
        let max = self.inner.cfg.max_sessions_per_peer;
        let full = {
            let mut st = self.inner.st.lock().unwrap();
            let st = &mut *st;
            let has = st.sessions.get(&peer).map_or(&[][..], |all| all);
            // Some only let through what it takes to stay in use.
            let full = has.len() >= max;
            // Who receives knows which ones aren't worth keeping. Who isn't heard
            // only knows that none of them may be.
            let gets = st.moves(&peer, Role::Receiver);
            let mut all = st.transfers.going().filter(|t| t.rec.peer == peer);
            let least = usize::from(all.any(|t| t.is_unheard()));
            let now = Instant::now();
            let (behind, around) = (st.behind(now), st.looks_around(&peer));
            let has = st.sessions.entry(peer).or_default();
            if let Some((_, _, tried)) = st.widen.get_mut(&peer) {
                let best = tried.best;
                let poor = |s: &&Sess| s.is_poor(now, best, &behind);
                let poor = has.iter().filter(|s| !is_alone(s, has, None)).filter(poor);
                let poor = poor.count();
                // With that much still to come it's worth to look at all.
                let pace: f64 = has.iter().filter_map(|s| s.pace(now, &behind)).sum();
                let coming = st.transfers.going().filter(|t| t.rec.peer == peer);
                let coming = coming.filter(|t| t.rec.role == Role::Receiver);
                let left: u64 = coming.map(|t| t.bytes_left()).sum();
                let long = around && left as f64 > pace * LONG.as_secs_f64();
                let room = match full {
                    true if gets => Room::Full {
                        poor: poor.max(least),
                        spare: if long {
                            (2 * max).saturating_sub(has.len())
                        } else {
                            0
                        },
                    },
                    true => Room::Full {
                        poor: least,
                        spare: 0,
                    },
                    false => Room::Free(max - has.len()),
                };
                tried.knows(has.iter().map(|s| &s.info));
                wants = tried.next(wants, room);
                // Before the other side closes one that's better.
                let relays = |w: &&paths::Want| matches!(w, paths::Want::Through(_));
                let relays = wants.iter().filter(relays).count().min(poor);
                for _ in 0..if full && gets && !around { relays } else { 0 } {
                    if let Some(i) = worst(has, None, now, best, &behind) {
                        let _ = has.remove(i).close.send(true);
                    }
                }
            }
            full
        };
        let dials = wants.iter().map(|w| async {
            let mut some = addrs.clone();
            some.retain(|a| w.suits(a));
            let some = stream::iter([some]);
            if let Ok(ch) = self.dial_peer(peer, some, w.from()).await {
                // The worst one makes room for it.
                let direct = Kind::of(&ch.info) == Kind::Direct;
                if full || direct || self.inner.st.lock().unwrap().sessions(&peer).len() < max {
                    self.register_session(ch);
                }
            }
        });
        futures::future::join_all(dials).await;
    }

    async fn dial_peer(
        &self,
        peer: PeerId,
        addrs: impl Stream<Item = Vec<Address>>,
        from: Option<&Interface>,
    ) -> Result<SecureChannel> {
        let p = HandshakeParams {
            expect: Some(peer),
            pake: None,
        };
        self.dial_any(addrs, from, &p).await
    }

    fn is_shut_down(&self) -> bool {
        *self.inner.shutdown.borrow()
    }

    fn register_session(&self, ch: SecureChannel) {
        if self.is_shut_down() {
            return; // a dial that finished after shutdown must not revive us
        }
        if self.is_blocked(&ch.remote) {
            tracing::debug!(
                "dropping session with blocked device {}",
                ch.remote.fingerprint()
            );
            return;
        }
        let SecureChannel {
            remote,
            suite,
            info,
            tx,
            rx,
            received,
            taken,
            ..
        } = ch;
        let (ctl_tx, ctl_rx) = Ctl::new();
        let (data_tx, data_rx) = mpsc::channel::<Msg>(2);
        let (close_tx, close_rx) = watch::channel(false);
        let asked = Arc::<Asked>::default();
        let feats = Arc::<Feats>::default();
        let probe_ack = Arc::new(AtomicU64::new(
            PROBE_PING | self.inner.epoch.elapsed().as_millis() as u64,
        ));
        let sid;
        let learn;
        {
            let mut st = self.inner.st.lock().unwrap();
            if !st.let_in(&remote) {
                tracing::debug!("too many strangers: not {}", remote.fingerprint());
                return;
            }
            st.next_sess += 1;
            sid = st.next_sess;
            // While files are on the move there can be more for a moment: who receives
            // them sees which are the best, and closes the others.
            let moves = [Role::Receiver, Role::Sender].map(|role| st.moves(&remote, role));
            let more = moves != [false; 2] && st.looks_around(&remote);
            let max = self.inner.cfg.max_sessions_per_peer << usize::from(more);
            let best = st.widen.get(&remote).map_or(0.0, |(.., tried)| tried.best);
            let now = Instant::now();
            let behind = st.behind(now);
            let list = st.sessions.entry(remote).or_default();
            if list.len() >= max {
                if let Some(i) = worst(list, Some(&info), now, best, &behind) {
                    let _ = list.remove(i).close.send(true);
                }
            }
            list.push(Sess {
                id: sid,
                ctl: ctl_tx.clone(),
                info: info.clone(),
                close: close_tx,
                asked: asked.clone(),
                feats: feats.clone(),
                probe_ack: probe_ack.clone(),
                taken,
                speed: Arc::new(Mutex::new(Speed::new(received.clone()))),
                since: Instant::now(),
                used: Instant::now(),
            });
            // Best kind first: control messages take the first. Of two alike
            // the older one may be dead, and the other side have moved on.
            list.sort_by_key(|s| (Kind::of(&s.info), std::cmp::Reverse(s.id)));
            st.refused.remove(&remote);
            let e = st.remember(remote);
            e.last_seen = crate::store::now_secs();
            learn = e.name.is_none() && e.addresses.is_empty();
        }
        if learn {
            // A peer that dialed us (e.g. after code pairing) is unknown here:
            // fetch its signed record so we can show its name and redial it.
            let node = self.clone();
            tokio::spawn(async move {
                let learn = node.look_up(remote);
                let _ = tokio::time::timeout(Duration::from_secs(15), learn).await;
            });
        }
        self.emit(Event::SessionUp {
            peer: remote,
            info: info.clone(),
            suite: suite.to_string(),
        });
        ctl_tx.send(self.hello());
        ctl_tx.send(Msg::Profile {
            name: self.display_name(),
        });

        // Writer: control messages take priority over bulk chunk data.
        let keepalive = self.inner.cfg.keepalive;
        let mut wclose = close_rx.clone();
        let writer = tokio::spawn(async move {
            let mut tx = tx;
            let mut ctl_rx = ctl_rx;
            let mut data_rx = data_rx;
            let mut ping = tokio::time::interval(keepalive);
            let mut n = 0u64;
            // Held until they're sent.
            let mut dues = Vec::new();
            loop {
                let more = dues.len() < 64;
                let (m, due) = tokio::select! {
                    biased;
                    _ = wclose.changed() => break,
                    m = ctl_rx.recv(), if more => match m { Some(m) => m, None => break },
                    m = data_rx.recv(), if more => match m { Some(m) => (m, None), None => break },
                    // What was there goes in one piece.
                    _ = std::future::ready(()), if !dues.is_empty() => {
                        if tx.flush().await.is_err() {
                            break;
                        }
                        dues.clear();
                        continue;
                    }
                    _ = ping.tick() => { n += 1; (Msg::Ping { n }, None) }
                };
                dues.push(due);
                let bytes = match m.encode() {
                    Ok(bytes) => bytes,
                    Err(e) => {
                        tracing::error!("not sent: {e}");
                        continue;
                    }
                };
                if tx.put(&bytes).await.is_err() {
                    break;
                }
                meter().add(Io::NetOut, bytes.len());
            }
        });

        // Server: reads requested chunks from disk, outside the state lock.
        let node = self.clone();
        let asked2 = asked.clone();
        let ctl2 = ctl_tx.clone();
        let f2 = feats.clone();
        let server = tokio::spawn(async move {
            // One of each transfer at a time: a disk that hangs or a slow module
            // holds up no other.
            let (mut serves, mut since) = (JoinSet::new(), HashMap::<_, (_, Held)>::new());
            loop {
                // The others needn't wait for those that are slow.
                let slow = since.values().map(|(_, held)| held);
                let slow = slow.filter(|held| held.since.elapsed() >= SLOW);
                let quick = since.len() - slow.inspect(|held| held.over()).count();
                let next = match quick < SERVES && since.len() < SERVES_SLOW {
                    true => asked2.next(|id| match since.values().any(|(of, _)| of == id) {
                        true => SLOW,
                        false => node.upload_wait(remote, id, 0),
                    }),
                    false => Err(Some(SLOW)),
                };
                let wait = match next {
                    Ok(req) => {
                        let (node, asked, feats) = (node.clone(), asked2.clone(), f2.clone());
                        let (ctl, data) = (ctl2.clone(), data_tx.clone());
                        let held = Held::new(&node, remote, req.id);
                        let done = held.clone();
                        let one = serves.spawn(async move {
                            let served = node.serve(remote, req, &feats, &asked).await;
                            served.said.into_iter().for_each(|m| ctl.send(m));
                            if let Some((msg, wire)) = served.chunks {
                                node.upload_wait(remote, &req.id, wire as i64);
                                done.over();
                                let _ = data.send(msg).await;
                            }
                        });
                        since.insert(one.id(), (req.id, held));
                        continue;
                    }
                    // The limit may be raised or lifted before that.
                    Err(wait) => {
                        let wait = wait.map(|w| w.min(Duration::from_millis(500)));
                        let most = if quick > 0 { SLOW } else { Duration::MAX };
                        wait.unwrap_or(most).min(most)
                    }
                };
                tokio::select! {
                    Some(done) = serves.join_next_with_id() => {
                        since.remove(&done.map_or_else(|e| e.id(), |(id, _)| id));
                    }
                    _ = asked2.more() => {}
                    _ = tokio::time::sleep(wait) => {}
                }
            }
        });

        // Reader: dispatches messages; any error ends this session only.
        let node = self.clone();
        let idle = self.inner.cfg.idle_timeout;
        let mut rclose = close_rx;
        tokio::spawn(async move {
            let mut rx = rx;
            let ctx = SessCtx {
                peer: remote,
                sid,
                ctl: ctl_tx,
                asked,
                feats,
                probe_ack,
            };
            node.on_session_up(&ctx);
            let reason = loop {
                let next = async {
                    match ctx.ctl.caught_up(idle).await {
                        true => next_message(rx.as_mut(), &received, idle).await,
                        false => None,
                    }
                };
                let frame = tokio::select! {
                    _ = rclose.changed() => break "closed locally".to_string(),
                    r = next => r,
                };
                let bytes = match frame {
                    None => break SILENCE.to_string(),
                    Some(Err(e)) => break e.to_string(),
                    Some(Ok(b)) => b,
                };
                meter().add(Io::NetIn, bytes.len());
                let msg = match Msg::decode(&bytes) {
                    Ok(m) => m,
                    Err(e) => break format!("malformed message: {e}"),
                };
                if node.is_shut_down() {
                    break "shut down".to_string();
                }
                if let Msg::Packed {
                    id,
                    file,
                    index,
                    by,
                    data,
                } = msg
                {
                    let packed = Packed {
                        file,
                        index,
                        by,
                        data,
                    };
                    node.on_packed(&ctx, id, packed);
                } else if let Err(e) = node.on_msg(&ctx, msg) {
                    break format!("protocol error: {e}");
                }
            };
            writer.abort();
            server.abort();
            let met = ctx.feats.said_hello();
            node.on_session_down(remote, sid, reason, met);
        });
    }

    fn on_session_up(&self, ctx: &SessCtx) {
        let st = self.inner.st.lock().unwrap();
        let peer = ctx.peer;
        st.greet(&peer, &ctx.ctl);
        drop(st);
        self.pump_peer(&peer);
    }

    /// `met` if they said anything on it.
    fn on_session_down(&self, peer: PeerId, sid: u64, reason: String, met: bool) {
        let mut st = self.inner.st.lock().unwrap();
        // Or it made room for another one.
        let mut lost = false;
        let mut over = None;
        if let Some(v) = st.sessions.get_mut(&peer) {
            if let Some(i) = v.iter().position(|s| s.id == sid) {
                over = Some(v.remove(i));
                lost = true;
            }
            if v.is_empty() {
                st.sessions.remove(&peer);
                st.over.remove(&peer);
            }
        }
        let mut of_use = true;
        if let Some(s) = over.filter(|s| Kind::of(&s.info) == Kind::Relayed) {
            let worked = s.since.elapsed() >= LASTS || s.speed.lock().unwrap().has_worked();
            of_use = reason != SILENCE && worked;
            // Most of those that go to sleep say nothing before.
            if let Some(spoilt) = st.spoilt.get_mut(&peer).filter(|_| worked) {
                spoilt.remove(paths::relay_host(&s.info.remote));
            }
            if !of_use {
                st.spoils(peer, &s.info.remote);
            }
        }
        if of_use && met {
            st.backoff.remove(&peer);
        }
        // Requests outstanding on the dead session are re-issued at once.
        for t in st.transfers.going_mut() {
            t.nothing_comes(|s| s == sid);
        }
        // What was said on it may be lost: say where we are on another.
        if let Some(s) = st.sessions(&peer).first().cloned() {
            st.greet(&peer, &s.ctl);
            st.explain(&peer, &s.feats, |m| s.ctl.send(m));
        }
        // Look for a replacement soon, but not for what was tried before.
        if let Some((backoff, at, tried)) = st.widen.get_mut(&peer).filter(|_| lost) {
            if of_use {
                backoff.reset();
            }
            let first = self.peer_id() < peer;
            let soon = if first { Duration::ZERO } else { WIDEN_SECOND };
            let soon = Instant::now() + soon;
            // There may be one that always ends at once.
            let soon = tried.last.map_or(soon, |last| soon.max(last + WIDEN));
            *at = (*at).min(soon);
        }
        let away = !st.sessions.contains_key(&peer);
        let mut without = HashSet::new();
        for t in st.transfers.going_mut().filter(|_| away) {
            if t.swarm.as_ref().is_some_and(|s| s.has(&peer)) {
                t.leaves(&peer, false);
                without.insert(t.rec.peer);
            }
        }
        // One that doesn't want us closes it right after the handshake. That's
        // no better than not being there.
        if away && (!met || !of_use) {
            self.put_off(&mut st, peer);
        }
        let waits = |t: &&Transfer| away && t.rec.peer == peer && t.rec.status == Status::Active;
        let wait: Vec<_> = st
            .transfers
            .going()
            .filter(waits)
            .map(|t| t.rec.id)
            .collect();
        drop(st);
        self.inner.wake.notify_one();
        tracing::debug!("session {sid} to {peer:?} down: {reason}");
        self.emit(Event::SessionDown { peer, reason });
        self.pump_peer(&peer);
        without.iter().for_each(|p| self.pump_peer(p));
        // They have no path now.
        wait.iter().for_each(|id| self.emit_update(id));
    }

    // ----- message handling -------------------------------------------------

    fn on_msg(&self, ctx: &SessCtx, msg: Msg) -> Result<()> {
        match msg {
            Msg::Hello {
                version, features, ..
            } => {
                if version != PROTOCOL_VERSION {
                    return Err(Error::Unsupported(format!(
                        "peer speaks protocol {version}"
                    )));
                }
                let newer = features.iter().any(|f| f == FEATURE_0_3);
                let there: HashMap<_, _> =
                    features.iter().filter_map(|f| change::feature(f)).collect();
                let mut changers = ctx.feats.changers.lock().unwrap();
                let same = *changers == there;
                *changers = there;
                drop(changers);
                ctx.feats.newer.store(newer, Ordering::Relaxed);
                let known = ctx.feats.hello.swap(true, Ordering::Relaxed);
                if !known || !same {
                    self.agree_anew(ctx.peer);
                }
                let mut st = self.inner.st.lock().unwrap();
                let on = st.sessions(&ctx.peer).iter().find(|s| s.id == ctx.sid);
                let on = on.filter(|s| Kind::of(&s.info) == Kind::Relayed);
                if on.is_none_or(|s| st.spoilt(&ctx.peer, &s.info.remote) < 2) {
                    st.backoff.remove(&ctx.peer);
                }
                // For what's sent to it while it isn't there.
                let peer = st.peers.get_mut(&ctx.peer).filter(|p| p.cuts != newer);
                if let Some(peer) = peer {
                    peer.cuts = newer;
                    st.unsaved_peers = true;
                }
                st.explain(&ctx.peer, &ctx.feats, |m| match known {
                    false => ctx.ctl.send(m),
                    // It can say hello as often as it likes.
                    true => ctx.ctl.reply(m),
                });
                self.share_with(&mut st, ctx);
                drop(st);
                if !known && newer {
                    self.inner
                        .signals
                        .heard(ctx.peer, serde_json::Value::Null, 0);
                }
            }
            Msg::Signal { data } => {
                // One nobody here knows of isn't worth the session.
                if let Ok(what) = serde_json::from_slice(&data) {
                    self.inner.signals.heard(ctx.peer, what, data.len());
                }
            }
            Msg::Ping { n } => {
                ctx.ctl.reply(Msg::Pong { n });
            }
            Msg::Pong { n } => {
                if n & PROBE_PING != 0 {
                    ctx.probe_ack.fetch_max(n, Ordering::Relaxed);
                } else if n & TOLD_PING != 0 {
                    self.on_told(ctx, n);
                }
            }
            Msg::Offer { manifest } => self.on_offer(ctx, manifest)?,
            Msg::OfferReply { id, reply } => self.on_offer_reply(ctx, id, reply),
            Msg::GetHashes {
                id,
                file,
                start,
                count,
            } => self.on_get_hashes(ctx, (id, file, false), (start, count)),
            Msg::Hashes {
                id,
                file,
                start,
                hashes,
            } => self.on_list(ctx, (id, file, start), Err(hashes)),
            Msg::Request { id, file, ranges } => self.on_request(ctx, id, file, ranges),
            Msg::Chunk {
                id,
                file,
                index,
                data,
            } => {
                let len = data.len();
                let which = OneOf {
                    file,
                    index,
                    len: len as u32,
                };
                self.on_chunks(ctx, id, vec![which], data, len, None)
            }
            Msg::ChunkZ {
                id,
                file,
                index,
                data,
            } => {
                let mut which = vec![OneOf {
                    file,
                    index,
                    len: 0,
                }];
                // One that can't be undone is as wrong as one with other bytes.
                let raw = match self.misses(ctx, id, &which) {
                    true => Zstd::unpack_now(&data).unwrap_or_default(),
                    false => Vec::new(),
                };
                which[0].len = raw.len() as u32;
                self.on_chunks(ctx, id, which, raw, data.len(), None)
            }
            Msg::Several {
                id,
                mut chunks,
                zstd,
                data,
            } => {
                let wire = data.len();
                let raw = match zstd && self.misses(ctx, id, &chunks) {
                    true => Zstd::unpack_now(&data).unwrap_or_default(),
                    false => data,
                };
                if raw.len() as u64 != chunks.iter().map(|c| c.len as u64).sum::<u64>() {
                    // So none of them is what was offered.
                    chunks.iter_mut().for_each(|c| c.len = 0);
                }
                self.on_chunks(ctx, id, chunks, raw, wire, None)
            }
            // Taken care of by the reader.
            Msg::Packed { .. } => {}
            Msg::Control { id, control } => self.on_control(ctx, id, control),
            Msg::Resume {
                id,
                role,
                manifest_digest,
                paused,
            } => self.on_resume(ctx, id, role, manifest_digest, paused),
            Msg::Done { id } => self.on_done(ctx, id),
            Msg::Error { id, code, message } => self.on_error(ctx, id, code, message),
            Msg::FileFailed { id, file, reason } => self.on_file_failed(ctx, id, file, reason),
            Msg::Later { id, file } => self.on_later(ctx, id, file),
            Msg::Have { id, file, ranges } => self.on_have(ctx, id, file, ranges),
            Msg::GetChunkMap {
                id,
                file,
                start,
                count,
            } => self.on_get_hashes(ctx, (id, file, true), (start, count)),
            Msg::ChunkMap {
                id,
                file,
                start,
                chunks,
            } => self.on_list(ctx, (id, file, start), Ok(chunks)),
            Msg::Profile { name } => self.on_profile(ctx, name),
            Msg::Shares { id, what } => self.on_shares(ctx, id, what),
        }
        Ok(())
    }

    /// Look up a transfer that belongs to the session's peer. Messages about
    /// other peers' transfers are ignored: one peer can never influence
    /// another peer's transfer even if it guesses its id.
    fn with_transfer<R>(
        &self,
        peer: &PeerId,
        id: &TransferId,
        f: impl FnOnce(&mut State, TransferId) -> R,
    ) -> Option<R> {
        let mut st = self.inner.st.lock().unwrap();
        match st.transfers.get(id) {
            Some(t) if t.rec.peer == *peer => Some(f(&mut st, *id)),
            _ => None,
        }
    }

    /// Whether one more offer from `peer`, of so many bytes, may wait for an
    /// answer. A stranger's takes the place of those that strangers withdrew.
    fn make_room(&self, st: &mut State, peer: &PeerId, bytes: usize) -> bool {
        let waits = |t: &&Transfer| t.rec.status == Status::AwaitingDecision;
        let theirs = st.transfers.values().filter(|t| t.rec.peer == *peer);
        let waiting = theirs.clone().filter(waits);
        let familiar = st.familiar();
        if familiar.contains(peer) {
            let size = |t: &Transfer| t.signed.bytes.len() + KEPT_OF_OFFER;
            let mut all = bytes + KEPT_OF_OFFER + waiting.map(size).sum::<usize>();
            if all > MAX_WAITING_OFFERS {
                return false;
            }
            // They can withdraw it and offer the next one as often as they like.
            let over = |t: &&Transfer| {
                let never = t.rec.role == Role::Receiver && t.rec.accepted.is_empty();
                never && t.rec.status.is_final() && !t.rec.notify_pending
            };
            let past = theirs.filter(over);
            let mut past: Vec<_> = past
                .map(|t| (t.rec.updated_at, size(t), t.rec.id))
                .collect();
            past.sort_unstable_by_key(|(at, ..)| std::cmp::Reverse(*at));
            let mut kept = 0;
            past.retain(|(_, size, _)| {
                (all, kept) = (all + size, kept + 1);
                all > MAX_WAITING_OFFERS || kept > MAX_WITHDRAWN
            });
            past.iter().for_each(|(.., id)| self.forget_offer(st, *id));
            return true;
        }
        let waiting = waiting.count();
        drop(theirs);
        if waiting >= self.inner.cfg.max_pending_offers_per_peer {
            return false;
        }
        let offers = st.transfers.values();
        let mut offers: Vec<_> = offers
            .filter(|t| !familiar.contains(&t.rec.peer))
            .map(|t| {
                let over = t.rec.status.is_final() && !t.rec.notify_pending;
                (over, t.rec.updated_at, t.signed.bytes.len(), t.rec.id)
            })
            .collect();
        // Those that are over last, and the oldest of them at the very end.
        offers.sort_unstable_by_key(|&(over, at, ..)| (over, std::cmp::Reverse(at)));
        let mut all = bytes + offers.iter().map(|o| o.2).sum::<usize>();
        while offers.len() >= MAX_STRANGERS || all > MAX_STRANGERS_OFFER {
            let Some((true, _, bytes, id)) = offers.pop() else {
                return false;
            };
            all -= bytes;
            self.forget_offer(st, id);
        }
        true
    }

    fn forget_offer(&self, st: &mut State, id: TransferId) {
        self.emit(Event::removed(id));
        if let Err(e) = self.forget(st, &id, true) {
            tracing::warn!("forgetting transfer {id}: {e}");
        }
    }

    /// Whether a chunk belongs to files that are being received from the
    /// session's peer, and isn't there yet.
    fn misses(&self, ctx: &SessCtx, id: TransferId, chunks: &[OneOf]) -> bool {
        let st = self.inner.st.lock().unwrap();
        let own = self.shared(&st, &ctx.peer, &id);
        let ours = |t: &&Transfer| own.is_some() || t.rec.peer == ctx.peer;
        let t = st.transfers.get(&own.unwrap_or(id)).filter(ours);
        t.is_some_and(|t| chunks.iter().any(|c| t.misses(c.file, c.index)))
    }

    fn on_offer(&self, ctx: &SessCtx, signed: SignedManifest) -> Result<()> {
        let m = signed.open()?;
        let refuse = |reason: String| {
            ctx.ctl.reply(Msg::OfferReply {
                id: m.transfer_id,
                reply: OfferReply::Reject { reason },
            })
        };
        // Not a reason to end the session: it would only be offered again.
        if m.sender != ctx.peer {
            refuse("offer signed by another device".into());
            return Ok(());
        }
        if let Err(e) = m.validate() {
            refuse(format!("The other device can't take this: {e}"));
            return Ok(());
        }
        let me = self.peer_id();
        let mut st = self.inner.st.lock().unwrap();
        // They may just have been blocked.
        let blocked = st.peers.get(&ctx.peer).is_some_and(|p| p.blocked);
        if self.is_shut_down() || blocked {
            return Ok(());
        }
        if let Some(t) = st.transfers.get(&m.transfer_id) {
            if t.rec.peer != ctx.peer {
                return Ok(()); // id collision with another peer's transfer: ignore
            }
            // Re-sent offer (reconnect): repeat our current answer.
            if let Some(r) = t.reply_for_resent_offer() {
                ctx.ctl.reply(r);
            }
            if matches!(t.rec.status, Status::Failed { .. }) {
                ctx.ctl.reply(t.hold(&ctx.feats));
            }
            return Ok(());
        }
        let over = st.over.get(&ctx.peer);
        if over.is_some_and(|over| over.contains(&m.transfer_id)) {
            return Ok(());
        }
        if m.recipient.is_some_and(|r| r != me) {
            refuse("offer addressed to another device".into());
            return Ok(());
        }
        let (before, agreed) = match self.follows(&st, &m) {
            Follows::New => (None, false),
            Follows::On(before, agreed) => (Some(before), agreed),
            Follows::No(answer) => {
                if let Some(m) = answer {
                    ctx.ctl.reply(m);
                }
                return Ok(());
            }
        };
        if !agreed && !self.make_room(&mut st, &ctx.peer, signed.bytes.len()) {
            refuse("too many pending offers".into());
            return Ok(());
        }
        let id = m.transfer_id;
        let store = self.inner.store.as_ref();
        let mut t = Transfer::new(TransferRecord::incoming(&m), m, signed, &self.inner.drives);
        if let Some(before) = before {
            self.follow(&mut st, &before, &mut t, agreed);
        }
        t.stale = true;
        let _ = t.save_record(store);
        self.keep(&mut st, t);
        if let Some(before) = before {
            let saved = !st.transfers[&id].stale;
            if let Err(e) = self.forget(&mut st, &before, saved) {
                tracing::warn!("forgetting the part {before}: {e}");
            }
        }
        if agreed {
            let t = &st.transfers[&id];
            ctx.ctl
                .reply(t.reply_for_resent_offer().expect("it's accepted"));
            // What it knows of a pause is of the part before.
            ctx.ctl.reply(t.hold(&ctx.feats));
            drop(st);
            self.finish_ready(id);
            self.emit_update(&id);
            self.pump_peer(&ctx.peer);
            return Ok(());
        }
        // Taking it fails only if the user was faster.
        if let Ok(false) = self.take_or_ask(st, &ctx.peer, id) {
            ctx.ctl.reply(Msg::OfferReply {
                id,
                reply: OfferReply::Pending,
            });
        }
        Ok(())
    }

    /// Take what `peer` offers, or ask the user. `false` if it isn't taken yet.
    fn take_or_ask(&self, st: Guard<'_, State>, peer: &PeerId, id: TransferId) -> Result<bool> {
        let policy = &self.inner.policy;
        let how = AcceptOptions::default();
        let Some(trust) = policy.trust().cloned() else {
            let p = st.peers.get(peer);
            if p.is_some_and(|p| p.accepts()) {
                drop(st);
                return self.accept_inner(id, how, false).map(|_| true);
            }
            self.emit_offer(&st, &id);
            return Ok(false);
        };
        let (me, peer) = (self.clone(), *peer);
        tokio::spawn(async move {
            if trust.takes(&peer).await && me.accept_inner(id, how, false).is_ok() {
                return;
            }
            let st = me.inner.st.lock().unwrap();
            let waits = |t: &Transfer| t.rec.status == Status::AwaitingDecision;
            if st.transfers.get(&id).is_some_and(waits) {
                me.emit_offer(&st, &id);
            }
        });
        Ok(false)
    }

    fn on_offer_reply(&self, ctx: &SessCtx, id: TransferId, reply: OfferReply) {
        let no = matches!(reply, OfferReply::Reject { .. });
        let changed = self.with_transfer(&ctx.peer, &id, |st, id| {
            let t = st.transfers.get_mut(&id).unwrap();
            if t.rec.role != Role::Sender {
                return false;
            }
            let open = t.rec.status == Status::Offered;
            match reply {
                OfferReply::Pending => {
                    if open && !std::mem::replace(&mut t.rec.asked, true) {
                        t.touch(self.inner.store.as_ref());
                    }
                    return open;
                }
                // Also after a cancel here, which may have come too late.
                OfferReply::Accept { files } if t.rec.accepted.is_empty() => {
                    let n = t.manifest.files.len() as u32;
                    t.rec.accepted = files.into_iter().filter(|f| *f < n).collect();
                    t.rec.accepted.sort_unstable();
                    t.rec.accepted.dedup();
                    if open {
                        t.rec.status = Status::Active;
                    }
                }
                OfferReply::Reject { reason } if open => t.rec.status = Status::Rejected { reason },
                _ => return false,
            }
            t.touch(self.inner.store.as_ref());
            true
        });
        if changed.is_none() && !no {
            self.not_here(ctx, id);
        }
        if changed == Some(true) {
            self.emit_update(&id);
        }
    }

    /// The hashes of a file's chunks, or with their `lengths` if those differ.
    fn on_get_hashes(
        &self,
        ctx: &SessCtx,
        (id, file, lengths): (TransferId, u32, bool),
        (start, count): (u64, u32),
    ) {
        let some = |len: usize| {
            let start = start.min(len as u64) as usize;
            start..len.min(start + count.min(MAX_HASHES_PER_MSG) as usize)
        };
        if self.is_shared(&id) {
            let some = self.shares_list(ctx, id, file, some).filter(|_| lengths);
            let m = some.map(|chunks| Msg::ChunkMap {
                id,
                file,
                start,
                chunks,
            });
            return self.answer(ctx, id, m.map(Some));
        }
        let reply = self.with_transfer(&ctx.peer, &id, |st, id| {
            let (t, store) = (st.transfers.get_mut(&id)?, self.inner.store.as_ref());
            let going = matches!(t.rec.status, Status::Active | Status::Offered);
            let equal = t.manifest.version == PROTOCOL_VERSION;
            if t.rec.role != Role::Sender || !going || lengths == equal {
                return None;
            }
            // One that can't be read has none, and one without content too.
            let gone = t.given_up(file);
            let chunks = t.chunks(file, store).filter(|c| c.count() > 0 || !gone);
            let reply = chunks.map(|chunks| {
                let some = &chunks.list()[some(chunks.list().len())];
                match lengths {
                    true => Msg::ChunkMap {
                        id,
                        file,
                        start,
                        chunks: some.to_vec(),
                    },
                    false => Msg::Hashes {
                        id,
                        file,
                        start,
                        hashes: some.iter().map(|c| c.1).collect(),
                    },
                }
            });
            reply.or_else(|| t.unlisted(id, file))
        });
        self.answer(ctx, id, reply);
    }

    /// What a device asks for of a transfer, if there is one and it's for them.
    fn answer(&self, ctx: &SessCtx, id: TransferId, reply: Option<Option<Msg>>) {
        match reply {
            Some(Some(m)) => {
                if let Msg::FileFailed { id, file, reason } = &m {
                    self.fail_file(id, *file, reason.clone());
                }
                ctx.ctl.reply(m);
            }
            // Gone because we are shutting down: say nothing, the peer
            // resumes with our next start.
            None if self.is_shut_down() => {}
            None => {
                ctx.ctl.reply(Msg::Error {
                    id: Some(id),
                    code: ErrorCode::UnknownTransfer,
                    message: "unknown transfer".into(),
                });
            }
            _ => {}
        }
    }

    /// More of a file's list of chunks, or of their hashes only if they're all
    /// equally long.
    fn on_list(
        &self,
        ctx: &SessCtx,
        (id, file, start): (TransferId, u32, u64),
        list: std::result::Result<Vec<(u32, Hash)>, Vec<Hash>>,
    ) {
        let (id, from) = match self.is_others(ctx, &id) {
            Some(own) => (own, Some(ctx.peer)),
            None => (id, None),
        };
        let r = self.with_any(&ctx.peer, &id, from.is_some(), |st, id| {
            let t = st.transfers.get_mut(&id).unwrap();
            if from.is_some_and(|p| !t.lists(&p, file)) {
                return Ok(None);
            }
            let Some(all) = t.on_page(file, start, list, from.is_some())? else {
                return Ok(None);
            };
            // It's here, however long the disk takes.
            t.hash_inflight
                .insert(file, (Instant::now(), ctx.sid, KEPT));
            let is_right = t.manifest.checks_list_of(file as usize);
            Ok(Some((all, is_right, t.nth())))
        });
        let (all, is_right, nth) = match r {
            Some(Ok(Some(all))) => all,
            Some(Ok(None)) => return self.pump_of(&id),
            Some(Err(e)) => return self.on_wrong_list(&id, file, from, e),
            None => return,
        };
        self.apart(("list", id, nth, file), move |node, (_, id, nth, file)| {
            let Some(all) = node.keep_list(&id, file, all, is_right) else {
                return;
            };
            let name = ("listed", nth, file, all.is_ok());
            node.then(name, move |node, _| {
                let (all, e) = match all {
                    Ok(all) => (Some(all), None),
                    Err(e) => (None, Some(e)),
                };
                if node.with(&id, |t| t.listed(file, all)).is_none() {
                    // Taken off the list meanwhile, with all that was saved.
                    let _ = node.inner.store.delete_transfer(&id);
                    return;
                }
                match e {
                    Some(e) => node.on_wrong_list(&id, file, from, e),
                    None => node.pump_of(&id),
                }
            });
        });
    }

    /// Nothing if FileShare ends.
    fn keep_list(
        &self,
        id: &TransferId,
        file: u32,
        all: Chunks,
        is_right: impl Fn(&Chunks) -> bool,
    ) -> Option<Result<Chunks>> {
        if !is_right(&all) {
            return Some(Err(not_its_list()));
        }
        // The only one of a small file is asked for again just as fast.
        if all.count() > 1 {
            let _writing = self.inner.writing.read().unwrap();
            if self.is_shut_down() {
                return None;
            }
            if let Err(e) = self.inner.store.save_chunks(id, file, &all) {
                return Some(Err(e));
            }
        }
        Some(Ok(all))
    }

    fn on_request(&self, ctx: &SessCtx, id: TransferId, file: u32, ranges: Vec<ChunkRange>) {
        let mut elsewhere = Vec::new();
        let shared = self.is_shared(&id);
        let ok = match shared {
            true => Some(true),
            false => self.with_transfer(&ctx.peer, &id, |st, id| {
                let others = st.sessions(&ctx.peer).iter().filter(|s| s.id != ctx.sid);
                elsewhere = others.map(|s| s.asked.clone()).collect();
                let t = &st.transfers[&id];
                t.rec.role == Role::Sender
                    && t.rec.status == Status::Active
                    && !t.local_paused()
                    && !t.rec.paused_remote
                    && t.rec.wants(file)
            }),
        };
        match ok {
            None if self.is_shut_down() => return,
            None => {
                ctx.ctl.reply(Msg::Error {
                    id: Some(id),
                    code: ErrorCode::UnknownTransfer,
                    message: "unknown transfer".into(),
                });
                return;
            }
            Some(false) => return,
            Some(true) => {}
        }
        // Bounded so a receiver cannot queue unlimited reads, but never below
        // what any receiver keeps in flight (the browser asks for 32 at
        // once): dropped requests are only re-sent after the receiver's
        // request timeout, which stalls the transfer. A chunk already queued
        // is not queued again: on a slow link the receiver re-asks for
        // chunks still waiting here, and serving those twice would put every
        // new request behind a backlog of stale copies.
        let cap = (self.inner.cfg.max_inflight * 4).max(MIN_SERVE_QUEUE);
        // Over another path it was too slow for them, if only for our limits.
        let ranges = &ranges[..ranges.len().min(MAX_RANGES)];
        for other in elsewhere {
            other.withdraw(|req| {
                let within = |r: &ChunkRange| {
                    req.index
                        .checked_sub(r.start)
                        .is_some_and(|n| n < r.count.into())
                };
                req.id == id && req.file == file && ranges.iter().any(within)
            });
        }
        let all = ranges.iter().flat_map(|r| {
            let last = r.start.saturating_add(r.count.into());
            (r.start..last).map(|index| ServeReq { id, file, index })
        });
        // What's too much is dropped; the receiver will ask again.
        ctx.asked.add(all, cap);
    }

    /// The chunk that was asked for, and maybe more, as they go out.
    async fn serve(&self, peer: PeerId, req: ServeReq, feats: &Feats, asked: &Asked) -> Served {
        let id = req.id;
        if self.is_shared(&id) {
            let all = [vec![req], self.together(peer, &req, asked)].concat();
            return self.serve_several(peer, &all, feats, asked, true);
        }
        let chain = match self.chain(&id).await {
            Ok(chain) => chain,
            Err(e) => {
                self.fail(&id, e.to_string());
                return Served::default();
            }
        };
        let more = match chain.iter().all(|c| c.name() == ZSTD) && feats.is_newer() {
            true => self.together(peer, &req, asked),
            false => Vec::new(),
        };
        let served = match more.is_empty() {
            true => self.serve_one(peer, &req, feats, asked, &chain).await,
            false => {
                let all = [vec![req], more].concat();
                Ok(self.serve_several(peer, &all, feats, asked, !chain.is_empty()))
            }
        };
        served.unwrap_or_else(|e| {
            self.fail(&id, e.to_string());
            Served::default()
        })
    }

    /// Small chunks that wait too and may go with this one. They're compressed
    /// better together, and thousands of tiny files take fewer messages. Only a
    /// quarter of all, or nothing is on the way while the next are asked for,
    /// and what may be sent in a second.
    fn together(&self, peer: PeerId, first: &ServeReq, asked: &Asked) -> Vec<ServeReq> {
        let (next, waiting) = asked.waiting(&first.id, MAX_RANGES - 1);
        let limit = self.inner.policy.limits().upload;
        let mut st = self.inner.st.lock().unwrap();
        let theirs = st.peers.get(&peer).and_then(|p| p.limits.upload);
        let next = [vec![*first], next].concat();
        let ours = |t: &&mut Transfer| t.rec.peer == peer && t.rec.role == Role::Sender;
        // Of each its length, and whether it's likely to get smaller.
        let (mut sizes, its) = match st.transfers.get_mut(&first.id).filter(ours) {
            None => (self.sizes_shared(&st, &peer, &next), None),
            Some(t) => {
                let store = self.inner.store.as_ref();
                let size = |req: &ServeReq| {
                    let len = t.sends(req.file, req.index, store).map_or(0, |c| c.1);
                    (len as usize, t.worth_compressing(req.file as usize))
                };
                (next.iter().map(size).collect(), t.rec.rate_limit)
            }
        };
        drop(st);
        let some = sizes.len().saturating_sub(1);
        let mut sizes = sizes.drain(..);
        let Some((mut size, worth)) = sizes.next().filter(|(len, _)| *len > 0) else {
            return Vec::new();
        };
        let sizes: Vec<_> = sizes.collect();
        let all = sizes.iter().map(|(len, _)| len).sum::<usize>() * waiting / some.max(1);
        let limit = [limit, theirs, its].into_iter().flatten();
        let limit = limit.min().map_or(usize::MAX, |l| l as usize);
        let room = ((size + all) / 4).max(64 << 10);
        let room = room.min(self.inner.cfg.together).min(limit);
        let mut more = Vec::new();
        for (req, (len, same)) in next.into_iter().skip(1).zip(sizes) {
            if same != worth {
                continue;
            }
            if size + len > room {
                break;
            }
            size += len;
            more.push(req);
        }
        asked.take(more)
    }

    fn serve_several(
        &self,
        peer: PeerId,
        all: &[ServeReq],
        feats: &Feats,
        asked: &Asked,
        zstd: bool,
    ) -> Served {
        let (id, mut out) = (all[0].id, Served::default());
        let (mut chunks, mut data, mut worth) = (Vec::new(), Vec::new(), false);
        // What can't be read is told by tasks of their own.
        let here = tokio::runtime::Handle::try_current().ok();
        let read = |req: &ServeReq| {
            let _here = here.as_ref().map(|h| h.enter());
            self.read_chunk(peer, req, feats)
        };
        let read = waiting(|| fsio::as_it_waits(all, read));
        for (req, read) in all.iter().zip(read) {
            match read {
                Ok(None) => {}
                Ok(Some((chunk, _, w))) => {
                    chunks.push(OneOf {
                        file: req.file,
                        index: req.index,
                        len: chunk.len() as u32,
                    });
                    data.extend(chunk);
                    worth = w && zstd;
                }
                Err(m) => out.lost(m, req, asked),
            }
        }
        if chunks.is_empty() {
            return out;
        }
        let (raw, small) = (data.len(), worth.then(|| change::smaller(&data)));
        let small = small.and_then(|small| small.ok().flatten());
        let zstd = small.is_some();
        let data = small.unwrap_or(data);
        let wire = data.len();
        let sizes = (raw, wire);
        self.note_sent(&peer, &id, &chunks, sizes, worth.then_some(zstd));
        let msg = Msg::Several {
            id,
            chunks,
            zstd,
            data,
        };
        out.chunks = Some((msg, wire as u64));
        out
    }

    async fn serve_one(
        &self,
        peer: PeerId,
        req: &ServeReq,
        feats: &Feats,
        asked: &Asked,
        chain: &[Arc<dyn Changer>],
    ) -> Result<Served> {
        let (ServeReq { id, file, index }, mut out) = (*req, Served::default());
        let (mut data, name, worth) = match self.read_chunk(peer, req, feats) {
            Ok(Some(read)) => read,
            Ok(None) => return Ok(out),
            Err(m) => {
                out.lost(m, req, asked);
                return Ok(out);
            }
        };
        let which = OneOf {
            file,
            index,
            len: data.len() as u32,
        };
        let piece = Piece {
            id,
            file,
            index,
            name,
        };
        let (mut by, mut helped) = (Vec::new(), None);
        for c in chain {
            if c.optional() && !worth {
                continue;
            }
            let new = c.pack(&piece, &data).await;
            let new = new.map_err(|e| Error::Other(format!("{}: {e}", c.name())))?;
            if c.optional() {
                helped = Some(new.is_some());
            }
            if let Some(new) = new {
                data = new;
                by.push(c.name().to_string());
            }
        }
        let wire = data.len();
        let sizes = (which.len as usize, wire);
        self.note_sent(&peer, &id, &[which], sizes, helped);
        let msg = match &by[..] {
            [] => Msg::Chunk {
                id,
                file,
                index,
                data,
            },
            [zstd] if zstd == ZSTD => Msg::ChunkZ {
                id,
                file,
                index,
                data,
            },
            _ if data.len() > MAX_PACKED => {
                let by = by.join(", ");
                return Err(Error::Other(format!("{by} made a chunk too large.")));
            }
            _ => Msg::Packed {
                id,
                file,
                index,
                by,
                data,
            },
        };
        out.chunks = Some((msg, wire as u64));
        Ok(out)
    }

    /// Runs on the per-session server task (not under the lock while reading).
    /// A file that can no longer be served (gone, changed, unreadable) is
    /// failed on its own; the rest of the transfer carries on. Also its name,
    /// and whether trying to make it smaller is worth it.
    fn read_chunk(
        &self,
        peer: PeerId,
        req: &ServeReq,
        feats: &Feats,
    ) -> std::result::Result<Option<(Vec<u8>, String, bool)>, Msg> {
        if self.is_shared(&req.id) {
            return self.read_shared(peer, req);
        }
        let (path, off, len, expect, offered, worth) = {
            let mut st = self.inner.st.lock().unwrap();
            let Some(t) = st.transfers.get_mut(&req.id) else {
                return Ok(None);
            };
            if t.rec.peer != peer
                || t.rec.role != Role::Sender
                || t.rec.status != Status::Active
                || t.local_paused()
                || t.rec.paused_remote
                || !t.rec.wants(req.file)
            {
                return Ok(None);
            }
            if t.given_up(req.file) {
                return t.unlisted(req.id, req.file).map_or(Ok(None), Err);
            }
            let f = req.file as usize;
            let Some((off, len, expect)) = t.sends(req.file, req.index, self.inner.store.as_ref())
            else {
                let count = t.file_chunk_count(f);
                if count.is_some_and(|count| req.index >= count) {
                    return Ok(None);
                }
                drop(st);
                self.fail_file(&req.id, req.file, LOST.into());
                return Ok(None);
            };
            let offered = t.manifest.files[f].path.clone();
            let worth = t.worth_compressing(f);
            // Known before the first Have: counting what was sent until then
            // would jump ahead by all that's buffered on the way, and back.
            t.peer_acks |= feats.said_hello();
            (t.rec.sources[f].clone(), off, len, expect, offered, worth)
        };
        let mut buf = vec![0u8; len as usize];
        let e = match waiting(|| read_source(&path, &mut buf, off)) {
            Ok(()) if manifest::chunk_hash(&buf) == expect => {
                return Ok(Some((buf, offered, worth)))
            }
            Ok(()) => std::io::ErrorKind::UnexpectedEof.into(),
            Err(e) => e,
        };
        if let Some(said) = self.waits_for(req, &path, &e, feats.is_newer()) {
            return said.map_or(Ok(None), Err);
        }
        let reason = match e.kind() {
            std::io::ErrorKind::UnexpectedEof => changed(&path),
            std::io::ErrorKind::NotFound if self.inner.drives.once(&path) => pick_again(&path),
            _ => manifest::not_sent(&manifest::unreadable(&path, &e)),
        };
        self.fail_file(&req.id, req.file, reason);
        Ok(None)
    }

    /// Sender: whether to wait for a file that can't be read, and what to say of
    /// that. If its drive is away, or all of them, all of it waits. If it's only
    /// this one it comes last, if the receiver can do that. Nobody gives up on it
    /// before the user, who gets to know of it.
    fn waits_for(
        &self,
        req: &ServeReq,
        path: &Path,
        e: &std::io::Error,
        later: bool,
    ) -> Option<Option<Msg>> {
        let of = self.with(&req.id, |t| {
            let place = t.place().to_owned();
            (place, t.rec.went_on, t.staging.drives.clone())
        });
        let Some((place, back, drives)) = of else {
            return Some(None);
        };
        let unread = waiting(|| Unread::of(&drives, &place, path, e));
        let why = match &unread {
            // It may still be on its way back.
            Unread::Other if back => different(path),
            Unread::Other | Unread::Gone => return None,
            Unread::Away(at) => Error::Away(at.clone()).to_string(),
            Unread::Itself | Unread::Else => manifest::unreadable(path, e),
        };
        let waits = match unread {
            Unread::Away(at) => at,
            Unread::Else => place,
            Unread::Itself | Unread::Other if later => {
                let said = self.with(&req.id, |t| {
                    let first = t.aside.unread.is_empty();
                    (first, t.not_read(req.file, req.index, why.clone()))
                });
                if let Some((true, Some(_))) = said {
                    self.emit(Event::Warning {
                        id: Some(req.id),
                        peer: None,
                        message: format!("{why}. All others are sent first."),
                    });
                }
                return said.map_or(Some(None), |(_, said)| said.map(Some));
            }
            // Of all such, its user is asked once.
            Unread::Itself | Unread::Other | Unread::Gone => PathBuf::new(),
        };
        let reason = format!("{why}. Paused: it goes on by itself once that's over. Resume to go on without what can't be read.");
        let new = {
            let mut st = self.inner.st.lock().unwrap();
            let Some(t) = st.transfers.get_mut(&req.id) else {
                return Some(None);
            };
            // Others may have found the same.
            if t.rec.paused_local {
                return Some(None);
            }
            if t.away.insert(waits.clone(), false) == Some(true) {
                t.away.insert(waits, true);
                return None;
            }
            t.rec.lost = vec![(req.file, req.index)];
            t.rec.away = Some(waits.clone());
            self.pause_now(&mut st, &req.id, &reason)
        };
        self.paused(req.id, reason, new);
        self.save_chunks(req.id, true);
        Some(None)
    }

    /// What's paused because something isn't there, unless someone has looked
    /// lately.
    fn missing(&self) -> Vec<(TransferId, Missing)> {
        let mut st = self.inner.st.lock().unwrap();
        let now = Instant::now();
        let all = st.look_at.is_none_or(|at| at <= now);
        let left = std::mem::take(&mut st.left);
        let (left, later) = if all { (left, vec![]) } else { (vec![], left) };
        st.left = later;
        if !left.is_empty() {
            st.look_at = Some(now + Duration::from_secs(10));
            self.delete(left);
        }
        let st = &mut *st;
        let (store, looking) = (self.inner.store.as_ref(), &mut st.looking);
        let waits = st.transfers.going_mut().filter(|t| {
            if !all && (!t.look_next || t.is_busy()) {
                return false;
            }
            let waits = t.rec.paused_local && t.rec.paused_reason.is_some();
            let looks = (!t.rec.paused_local || t.resumes) && t.folder != Folder::There;
            t.rec.status == Status::Active && (waits || looks)
        });
        let of = waits.filter_map(|t| {
            let id = t.rec.id;
            t.look_next = false;
            if t.rec.role == Role::Receiver {
                return (t.folder != Folder::There).then_some((id, Missing::Folder));
            }
            let one = |t: &mut Transfer, (file, index)| {
                let (at, of) = (file as usize, t.sends(file, index, store));
                let (path, size) = (t.rec.sources.get(at)?, t.manifest.files[at].size);
                Some((path.clone(), size, of))
            };
            // They're many: some now, the others the next time.
            let all = t.aside.told_unread().map(|(f, (index, _))| (*f, *index));
            let mut all: Vec<_> = all.collect();
            if all.is_empty() {
                all.clone_from(&t.rec.lost);
            }
            if all.is_empty() {
                // An older version didn't note it: any will do.
                return Some((id, Missing::Any(one(t, (0, 0))?)));
            }
            if all.len() > 1000 {
                let from = t.aside.looked % all.len();
                all.rotate_left(from);
                all.truncate(1000);
                t.aside.looked = from + 1000;
            }
            let all = all.into_iter().filter_map(|f| one(t, f)).collect();
            Some((id, Missing::These(all)))
        });
        let mut found: Vec<_> = of.collect();
        let waits = |(id, p): (&TransferId, &mut Prep)| {
            let offered = all && p.status == Status::Offered;
            let wait = p.waits.as_ref().filter(|_| offered)?;
            let due = wait.look_at.is_none_or(|at| at <= now);
            let path = wait.path.clone().filter(|_| due)?;
            Some((*id, Missing::Picked(path, p.pending.clone())))
        };
        found.extend(st.preparing.iter_mut().filter_map(waits));
        // A disk may take its time: not twice at once.
        found.retain(|(id, _)| looking.insert(*id));
        if all && !found.is_empty() {
            st.look_at = Some(now + Duration::from_secs(10));
        }
        found
    }

    /// Whether that's there now, and then on with it.
    fn look_again(&self, id: TransferId, what: Missing) {
        let waits = self.with(&id, |t| t.rec.paused_reason.clone()).flatten();
        let back = match what {
            Missing::Folder => {
                // If its disk doesn't answer, nobody else asks it meanwhile.
                let dir = self.with(&id, |t| t.staging_dir()).flatten();
                let _ = dir.map(|dir| dir.exists());
                self.look_for(id);
                Ok(false)
            }
            Missing::Any((path, ..)) => {
                let of = self.with(&id, |t| (t.place().to_owned(), t.staging.drives.clone()));
                let (place, drives) = of.unwrap_or_default();
                let of = |e| Unread::of(&drives, &place, &path, &e);
                let read = reads(&path).map_err(of);
                Ok(!matches!(read, Err(Unread::Away(_) | Unread::Else)))
            }
            Missing::These(files) => {
                let mut other = None;
                let there = files.iter().filter(|f| match is_back(f) {
                    Ok(same) => {
                        other = other.take().or((!same).then(|| different(&f.0)));
                        same
                    }
                    Err(_) => false,
                });
                let n = there.count();
                // Not one after the other, while they're on their way back.
                let still = self.with(&id, |t| std::mem::replace(&mut t.aside.back, n) == n);
                let back = n > 0 && (n == files.len() || still == Some(true));
                match other {
                    Some(why) if n == 0 => Err(why),
                    _ => Ok(back),
                }
            }
            Missing::Picked(path, pending) => match reads(&path) {
                Ok(()) => {
                    let same = self.is_the_same(&pending);
                    let mut st = self.inner.st.lock().unwrap();
                    if let Some(p) = st.preparing.get_mut(&id).filter(|_| same != Ok(true)) {
                        let next = p.next_look();
                        p.waits.iter_mut().for_each(|w| w.look_at = Some(next));
                    }
                    same
                }
                Err(_) => Ok(false),
            },
        };
        match back {
            Ok(true) => _ = self.set_paused(id, false, Some(waits)),
            Ok(false) => {}
            Err(why) => {
                let how = "it goes on by itself once it's the same again. Resume to go on with what's there";
                self.waits_because(&id, format!("{why}. Paused: {how}."));
            }
        }
        self.inner.st.lock().unwrap().looking.remove(&id);
    }

    /// Say why it waits by now, if that's something else.
    fn waits_because(&self, id: &TransferId, why: String) {
        {
            let mut st = self.inner.st.lock().unwrap();
            let st = &mut *st;
            let t = st.transfers.get_mut(id).map(|t| &mut t.rec.paused_reason);
            let p = st.preparing.get_mut(id).and_then(|p| p.waits.as_mut());
            let known = match (t, p) {
                (Some(known), _) => known,
                (_, Some(wait)) => &mut wait.why,
                _ => return,
            };
            if known.is_none() || known.as_ref() == Some(&why) {
                return;
            }
            *known = Some(why);
        }
        self.emit_update(id);
    }

    /// Receiver: go on if the folder it's for is there again, or if the user
    /// doesn't want to wait for it.
    fn look_for(&self, id: TransferId) {
        self.apart(("look", id), move |node, (_, id)| {
            let of = node.with(&id, |t| {
                let at = (t.staging_dir()?, t.nth(), t.placed());
                // What's found while files are moved is no longer so afterwards.
                let at = (!t.is_busy()).then_some(at);
                Some((at, t.staging.drives.clone()))
            });
            let Some((at, drives)) = of.flatten() else {
                return;
            };
            let Some((dir, nth, placed)) = at else {
                node.with(&id, |t| t.look_next = true);
                return;
            };
            let found = Found::at(&drives, (&dir, nth), placed);
            if found.without {
                // Nor do those that come from now on, until it's back.
                drives.forget(&dir);
                node.forget_drive(&dir);
            }
            node.then(("found", id, found), move |node, (_, id, found)| {
                let store = node.inner.store.as_ref();
                let how = node.with(&id, |t| {
                    let why = t.rec.paused_reason.clone();
                    (t.rec.peer, why, t.back(found, store))
                });
                match how {
                    Some((peer, why, Some(Ok(())))) => {
                        node.recheck(Some(id));
                        // Some of it is being read again.
                        node.emit_update(&id);
                        let _ = node.set_paused(id, false, Some(why));
                        node.go_on(&id, &peer);
                    }
                    Some((.., Some(Err(why)))) => {
                        node.recheck(Some(id));
                        node.pause_with_reason(id, why);
                    }
                    // As soon as it's done with what it's doing.
                    Some(_) => _ = node.with(&id, |t| t.look_next = t.is_busy()),
                    None => {}
                }
            });
        });
    }

    /// `save`: also what's here of it.
    fn stop(&self, id: TransferId, stop: Stop, save: bool) {
        match stop {
            Stop::Look => self.look_for(id),
            Stop::State(file, e) => self.on_metadata_error(&id, file, e),
            Stop::Pause(why) if save => self.pause_with_reason(id, why),
            Stop::Pause(why) => self.pause_for(id, why),
        }
    }

    /// Sender: remember that chunks went out, and report progress now and then
    /// (the receiver reports its own as chunks arrive).
    fn note_sent(
        &self,
        peer: &PeerId,
        id: &TransferId,
        chunks: &[OneOf],
        (raw, wire): (usize, usize),
        compressed: Option<bool>,
    ) {
        let progress = {
            let mut st = self.inner.st.lock().unwrap();
            if let Some(own) = self.shared(&st, peer, id) {
                st.gave_to(&own, id, peer, raw as u64);
                let t = st.transfers.get_mut(&own).unwrap();
                t.gave(chunks, compressed);
                if t.rec.status.is_final() {
                    st.gave.insert(own);
                }
                return;
            }
            let Some(t) = st.transfers.get_mut(id) else {
                return;
            };
            t.raw_bytes += raw as u64;
            t.wire_bytes += wire as u64;
            for of in chunks.chunk_by(|a, b| a.file == b.file) {
                t.sent_some(of, compressed);
            }
            t.more()
        };
        self.emit_progress(*id, progress);
    }

    /// The whole transfer as one bar of chunk states, for a detailed view.
    pub fn transfer_map(&self, id: &TransferId) -> Option<TransferMap> {
        let st = self.inner.st.lock().unwrap();
        Some(st.transfers.get(&self.now(*id))?.map())
    }

    /// Give up on one file of a transfer. Of a folder that disappears it's one
    /// after the other: what follows from the first is done at once, for the
    /// others together a little later (see [`Self::settle_failed`]).
    fn fail_file(&self, id: &TransferId, file: u32, reason: String) {
        {
            let mut st = self.inner.st.lock().unwrap();
            let Some(t) = st.transfers.get_mut(id) else {
                return;
            };
            if t.rec.status.is_terminal()
                || t.rec.status == Status::PartDone
                || !t.rec.wants(file)
                || t.given_up(file)
                || t.rec
                    .finished
                    .get(file as usize)
                    .is_some_and(|f| f.is_some())
            {
                return;
            }
            t.unsettled.insert(file, reason);
            t.aside.unread.remove(&file);
            t.aside.theirs.remove(&file);
            t.open = None;
            t.inflight.gives_up(|(f, _), _| *f == file);
            t.hash_inflight.remove(&file);
            if let Some(Some(rf)) = t.files.get_mut(file as usize) {
                rf.close();
            }
            if !t.settles_now() {
                return;
            }
        }
        self.settle_failed(id);
    }

    /// Save which files were given up on, and tell the user and the peer.
    /// Completes (or fails) the transfer if nothing else is left.
    fn settle_failed(&self, id: &TransferId) {
        let message = {
            let mut st = self.inner.st.lock().unwrap();
            let Some(t) = st.transfers.get_mut(id) else {
                return;
            };
            let which = std::mem::take(&mut t.unsettled);
            t.open = None;
            if t.rec.status.is_terminal() || t.rec.status == Status::PartDone {
                return;
            }
            let Some(mut message) = which.values().next().cloned() else {
                return;
            };
            if which.len() > 1 {
                message = format!("{message} The same goes for {} more.", which.len() - 1);
            }
            let files = Vec::from_iter(which.keys().copied());
            t.rec.failed.extend(which);
            t.settled_at = Some(Instant::now());
            let done = t.settle(&self.inner.changers);
            t.touch(self.inner.store.as_ref());
            // Not before it's saved: we'd take it for sent after a crash.
            let t = &st.transfers[id];
            let tells = |f: &&u32| t.rec.role == Role::Sender || t.rec.unplaced.contains(f);
            if let Some(s) = st.sessions(&t.rec.peer).first() {
                for m in files
                    .iter()
                    .filter(tells)
                    .filter_map(|f| t.unlisted(*id, *f))
                {
                    s.ctl.send(m);
                }
            }
            if done == Some(true) {
                self.completes(&mut st, id);
            }
            st.tell_failed(id);
            message
        };
        self.emit(Event::Warning {
            id: Some(*id),
            peer: None,
            message,
        });
        self.emit_update(id);
    }

    /// The peer's own name, from inside the authenticated session. It never
    /// replaces a nickname the user gave them.
    fn on_profile(&self, ctx: &SessCtx, name: Option<String>) {
        let Some(name) = name.as_deref().and_then(manifest::shown_name) else {
            return;
        };
        let mut st = self.inner.st.lock().unwrap();
        match st.renamed.get_mut(&ctx.peer) {
            Some((_, later)) => *later = Some(name),
            None => st.calls(ctx.peer, name),
        }
        drop(st);
        self.inner.wake.notify_one();
    }

    fn on_file_failed(&self, ctx: &SessCtx, id: TransferId, file: u32, reason: String) {
        if let Some(own) = self.is_others(ctx, &id) {
            self.others_lost(&own, &ctx.peer, file);
            return self.pump_of(&own);
        }
        let reason = self.with_transfer(&ctx.peer, &id, |st, id| {
            let t = st.transfers.get_mut(&id).unwrap();
            if t.rec.role == Role::Sender {
                // They can't save it.
                let ours = t.rec.wants(file) && t.rec.status == Status::Active;
                return ours.then(|| {
                    t.rec.unplaced.insert(file);
                    format!("The other device says: {reason}")
                });
            }
            // What's all here needs nothing more of them.
            let rf = t.files.get(file as usize).and_then(|rf| rf.as_ref());
            let all = rf.is_some_and(|rf| rf.bitmap.is_full()) && t.chunks[file as usize].is_some();
            if !all && !t.given_up(file) {
                t.rec.unplaced.remove(&file);
            }
            (!all).then_some(reason)
        });
        if let Some(reason) = reason.flatten() {
            self.fail_file(&id, file, reason);
            self.pump_peer(&ctx.peer);
        }
    }

    fn on_later(&self, ctx: &SessCtx, id: TransferId, file: u32) {
        let paused = self.with_transfer(&ctx.peer, &id, |st, id| {
            let t = st.transfers.get_mut(&id).unwrap();
            if !t.rec.wants(file) || t.rec.status != Status::Active {
                return None;
            }
            if t.rec.role == Role::Receiver {
                t.later(file);
                return None;
            }
            if t.local_paused() {
                // After a pause they ask for all of them again anyway.
                let over = t.waits_without(file).then(|| t.rec.paused_reason.clone());
                return over.map(Err);
            }
            let Some(why) = t.only_unread() else {
                let control = Control::Resume;
                ctx.ctl.reply(Msg::Control { id, control });
                return None;
            };
            let lost = t.aside.told_unread().map(|(f, (index, _))| (*f, *index));
            t.rec.lost = lost.collect();
            let new = self.pause_now(st, &id, &why);
            Some(Ok((why, new)))
        });
        match paused.flatten() {
            Some(Ok((why, new))) => self.paused(id, why, new),
            Some(Err(over)) => _ = self.set_paused(id, false, Some(over)),
            None => {}
        }
        self.pump_peer(&ctx.peer);
    }

    /// These, one after the other in `data`. Changed back from `wire` bytes, if
    /// that's until something is over: then they were noted when they came.
    fn on_chunks(
        &self,
        ctx: &SessCtx,
        id: TransferId,
        mut chunks: Vec<OneOf>,
        mut data: Vec<u8>,
        wire: usize,
        unpacked: Option<&watch::Receiver<()>>,
    ) {
        let (id, from) = match self.is_others(ctx, &id) {
            Some(own) => (own, Some(ctx.peer)),
            None => (id, None),
        };
        let size = data.len() as u64;
        let came = self.with_any(&ctx.peer, &id, from.is_some(), |st, id| {
            let at = |c: &OneOf| (c.file, c.index);
            if unpacked.is_none() {
                st.arrived(ctx, &id, chunks.iter().map(at), size);
            }
            let all = st.full();
            let t = st.transfers.get_mut(&id).unwrap();
            t.wire_bytes += wire as u64;
            t.raw_bytes += size;
            if let Some(goes) = unpacked {
                if !t.line.is_unpacked(&at(&chunks[0]), goes) {
                    return None;
                }
            } else {
                // For what was asked for there's room. It may be there twice, if it
                // was given up in between.
                t.stalls = false;
                let mut seen = HashSet::new();
                let asked = chunks.iter().map(|c| {
                    let of = t.inflight.get(&at(c)).map_or(0, |of| of.len);
                    if u64::from(c.len) <= of && seen.insert(at(c)) {
                        c.len as usize
                    } else {
                        0
                    }
                });
                let asked: Vec<_> = asked.collect();
                let room = asked.iter().sum::<usize>() as u64;
                if !all.takes(t.load(), room, size) {
                    tracing::debug!("more of {id} comes than can be written");
                    let (mut from, mut some) = (0, Vec::new());
                    let mut asked = asked.into_iter();
                    chunks.retain(|c| {
                        let most = asked.next().unwrap_or_default();
                        let its = data.get(from..from + most).unwrap_or_default();
                        some.extend_from_slice(its);
                        from += c.len as usize;
                        !its.is_empty()
                    });
                    data = some;
                    if chunks.is_empty() {
                        return None;
                    }
                }
            }
            let expects = |c: &OneOf| (c.file, c.len as usize, t.expects(c.file, c.index));
            let expected: Vec<_> = chunks.iter().map(expects).collect();
            if let Some(s) = t.swarm.as_mut().filter(|_| from.is_some()) {
                let wanted = expected.iter().filter(|(.., e)| matches!(e, Ok(Some(_))));
                s.got += wanted.map(|(_, len, _)| *len as u64).sum::<u64>();
            }
            if !expected.iter().any(|(.., e)| matches!(e, Ok(Some(_)))) {
                return Some(Err(expected));
            }
            let came = Came {
                from,
                expected,
                data,
            };
            t.line.add(came, &all).map(Ok)
        });
        match came.flatten() {
            None => {}
            Some(Ok(came)) => self.write_out(id, came),
            Some(Err(all)) => {
                let none = |(file, _, e): line::Expected| (file, e.map(|_| None));
                if self.wrote(id, from, all.into_iter().map(none).collect()) {
                    self.pump_of(&id);
                }
            }
        }
    }

    /// Write a chunk, if it's wanted.
    fn write(&self, expected: Result<Option<Write>>, data: &[u8]) -> Wrote {
        let Some(w) = expected? else {
            return Ok(None);
        };
        let _writing = self.inner.writing.read().unwrap();
        if self.is_shut_down() {
            return Ok(None);
        }
        let done = w.run(data);
        Ok(Some((w, done)))
    }

    /// Chunks that came together have been written, or couldn't be. Says whether
    /// it goes on.
    fn wrote(&self, id: TransferId, from: Option<PeerId>, all: Vec<(u32, Wrote)>) -> bool {
        let (mut out, mut wrong, mut some) = (ChunkOutcome::default(), None, false);
        {
            let mut st = self.inner.st.lock().unwrap();
            let Some(t) = st.transfers.get_mut(&id) else {
                return false;
            };
            let bad = t.bad;
            for (file, wrote) in all {
                let new = matches!(wrote, Ok(Some(_)));
                let done = match wrote {
                    Ok(Some((w, done))) => t.wrote(w, done, &self.inner.cfg),
                    Ok(None) => Ok(ChunkOutcome::default()),
                    Err(e) => Err(e),
                };
                match done {
                    Ok(done) => {
                        from.iter().filter(|_| new).for_each(|who| t.thanks(who));
                        out.and(done);
                        some = true;
                    }
                    Err(e) => _ = wrong.get_or_insert((file, e)),
                }
            }
            // However many of them are wrong, they're asked for once more.
            t.bad = t.bad.min(bad + 1);
            if let Some(who) = from.filter(|_| t.bad > bad) {
                // The sender has nothing to do with it.
                t.bad = bad;
                wrong = None;
                some = true;
                self.gone(&mut st, &id, &who, true);
            }
        }
        self.took(id, 0, Ok(out));
        if let Some((file, e)) = wrong {
            self.took(id, file, Err(e));
        }
        some
    }

    /// Do this apart from what called it: the disk may take its time.
    fn apart<T: Work>(&self, with: T, what: impl FnOnce(&Node, T) + Send + 'static) {
        #[cfg(test)]
        if let Some(later) = self.inner.apart.lock().unwrap().as_mut() {
            let name = format!("{with:?}");
            later.push_back((name, Box::new(move |node| what(node, with))));
            return;
        }
        let node = self.clone();
        tokio::task::spawn_blocking(move || what(&node, with));
    }

    /// Do this now. Others may have done something since what came before it.
    fn then<T: Work>(&self, with: T, what: impl FnOnce(&Node, T) + Send + 'static) {
        #[cfg(test)]
        if let Some(later) = self.inner.apart.lock().unwrap().as_mut() {
            let name = format!("{with:?}");
            later.push_front((name, Box::new(move |node| what(node, with))));
            return;
        }
        what(self, with);
    }

    /// Make sure that what's here stays, and save which chunks that is.
    fn save_chunks(&self, id: TransferId, all: bool) {
        self.apart(("save", id, all), move |node, (_, id, all)| {
            let every = node.inner.cfg.flush_every;
            let unsaved = node.with(&id, |t| t.take_unsaved(all, every)).flatten();
            let kept = unsaved.and_then(|all| node.make_safe(&id, all));
            node.then(("saved", id, kept), move |node, (_, id, kept)| {
                if let Some(kept) = kept {
                    node.kept(&id, kept, true);
                }
                // Or its drive couldn't be taken out.
                drop(node.with(&id, |t| t.local_paused().then(|| t.close())));
            });
        });
    }

    /// Nothing if FileShare ends.
    fn make_safe(&self, id: &TransferId, all: Vec<Unsafe>) -> Option<Vec<Kept>> {
        let _writing = self.inner.writing.read().unwrap();
        let store = self.inner.store.as_ref();
        (!self.is_shut_down()).then(|| staged::keep(all, id, store))
    }

    /// Those that have all of a file, for good now. `saved`: that's what
    /// `keeping` was about.
    fn kept(&self, id: &TransferId, kept: Vec<Kept>, saved: bool) -> Vec<u32> {
        let (peer, secured) = {
            let mut st = self.inner.st.lock().unwrap();
            let Some(t) = st.transfers.get_mut(id) else {
                if !self.is_shut_down() {
                    // Taken off the list meanwhile, with all that was saved.
                    let _ = self.inner.store.delete_transfer(id);
                }
                return Vec::new();
            };
            t.keeping &= !saved;
            (t.rec.peer, t.kept(kept))
        };
        if let Some(stop) = secured.stop {
            // What was here has just been saved, if that was possible.
            self.stop(*id, stop, false);
        }
        if secured.lost {
            self.emit_update(id);
            self.pump_peer(&peer);
        }
        secured.whole
    }

    /// Delete what's left of a transfer that's over, but not what was received
    /// of it. That may take a while with many files.
    fn clear(&self, t: &mut Transfer) {
        self.delete(vec![self.left(t)]);
    }

    /// The folders that are no longer needed, as it's over.
    fn left(&self, t: &mut Transfer) -> Left {
        t.is_staged();
        t.over();
        let cancelled = matches!(t.rec.status, Status::Cancelled { .. });
        let keep = cancelled && self.inner.cfg.keep_partial_on_cancel;
        let staging = t.staging_dir();
        let staging = staging.filter(|_| t.rec.role == Role::Receiver && !keep);
        let staging = staging.filter(|_| t.rec.staged != Some(false));
        // The next part needs it.
        let staging = staging.filter(|_| t.rec.status != Status::PartDone);
        Left {
            id: t.rec.id,
            dirs: t.rec.made.clone().into_iter().chain(staging).collect(),
            cancelled,
            recent: t.rec.updated_at + crate::store::ENDED_FOR > crate::store::now_secs(),
            forget: false,
            anew: false,
        }
    }

    fn delete(&self, mut left: Vec<Left>) {
        left.retain(|left| !left.dirs.is_empty() || left.forget);
        if left.is_empty() {
            return;
        }
        self.apart(("clear", left), move |node, (_, left)| {
            for left in left {
                let id = left.id;
                let _alone = left.anew.then(|| node.inner.making.lock().unwrap());
                // It may have been offered or tried once more meanwhile.
                let again = {
                    let st = node.inner.st.lock().unwrap();
                    let t = st.transfers.get(&id);
                    let p = st.preparing.get(&id);
                    t.is_some_and(|t| !t.rec.status.is_final()) || p.is_some_and(|p| p.is_coming())
                };
                if again {
                    continue;
                }
                let gone = |dir: &PathBuf| match std::fs::remove_dir_all(dir) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        !node.inner.drives.may_have(dir)
                    }
                    done => done.is_ok(),
                };
                let store = node.inner.store.as_ref();
                let made = |t: &mut Transfer| t.rec.made.is_some();
                let noted = |t: &mut Transfer| made(t) || t.rec.staged != Some(false);
                if left.dirs.iter().filter(|dir| !gone(dir)).count() > 0 {
                    if left.cancelled || left.recent || node.with(&id, made) == Some(true) {
                        node.inner.st.lock().unwrap().left.push(left);
                    }
                } else if left.forget {
                    if let Err(e) = store.delete_transfer(&id) {
                        tracing::warn!("forgetting transfer {id}: {e}");
                    }
                } else if node.with(&id, noted) == Some(true) {
                    node.with(&id, |t| {
                        t.rec.made = None;
                        t.rec.staged = Some(false);
                        let _ = t.save_record(store);
                    });
                }
            }
        });
    }

    /// What came of a chunk. Says whether it goes on.
    fn took(&self, id: TransferId, file: u32, r: Result<ChunkOutcome>) {
        match r {
            Err(e @ Error::Integrity(_)) => {
                let st = self.inner.st.lock().unwrap();
                let t = st.transfers.get(&id);
                let (peer, bad) = (t.map(|t| t.rec.peer), t.is_some_and(|t| t.bad >= MAX_BAD));
                drop(st);
                self.emit(Event::Warning {
                    id: Some(id),
                    peer,
                    message: e.to_string(),
                });
                if bad {
                    self.on_metadata_error(&id, file, e);
                }
            }
            Err(e @ Error::Io(_)) => {
                // Disk full, folder gone, no permission: nothing received so
                // far is lost, so pause with the reason instead of failing.
                if let Some(stop) = self.with(&id, |t| t.not_saved(file, &e, false)).flatten() {
                    self.stop(id, stop, true);
                }
            }
            Err(e) => self.fail(&id, e.to_string()),
            Ok(out) => self.apply_outcome(id, out),
        }
    }

    fn apply_outcome(&self, id: TransferId, out: ChunkOutcome) {
        if let Some(stop) = out.stop {
            self.stop(id, stop, true);
        }
        if out.keep {
            self.save_chunks(id, false);
        }
        if out.finish {
            self.finish_ready(id);
        }
        for (index, path) in out.files_completed {
            self.emit(Event::FileCompleted { id, index, path });
        }
        self.emit_progress(id, out.progress);
        if out.transfer_completed {
            let _ = std::fs::remove_file(self.sealed_path(&id));
            self.emit_update(&id);
        }
    }

    /// All of it is here. Not to be told later: until then the others would hear
    /// that it isn't.
    fn completes(&self, st: &mut State, id: &TransferId) {
        if let Some(t) = st.transfers.get_mut(id) {
            self.hand_over(t);
            self.clear(t);
        }
        st.keep_for_others(id);
        st.tell_end(id);
    }

    /// Sender: the receiver confirms chunks it has verified and stored.
    fn on_have(&self, ctx: &SessCtx, id: TransferId, file: u32, ranges: Vec<ChunkRange>) {
        let progress = self.with_transfer(&ctx.peer, &id, |st, id| {
            let t = st.transfers.get_mut(&id).unwrap();
            // Of one that was cancelled all may have arrived before they heard.
            let cancelled = matches!(t.rec.status, Status::Cancelled { .. });
            let ours = t.rec.role == Role::Sender && (cancelled || !t.rec.status.is_final());
            if !ours || (file as usize) >= t.acked.len() {
                return None;
            }
            // Nothing of it was ever sent.
            if t.manifest.files[file as usize].is_unread() {
                return None;
            }
            t.chunks(file, self.inner.store.as_ref());
            let count = t.file_chunk_count(file as usize)?;
            let bm = t.acked[file as usize].get_or_insert_with(|| Bitmap::new(count));
            for r in &ranges {
                bm.set_range(r.start, r.start.saturating_add(r.count as u64));
            }
            t.peer_acks = true;
            // It had arrived already when it couldn't be read here any more.
            let full = bm.is_full();
            if full {
                t.unsettled.remove(&file);
            }
            let arrived = full && t.rec.failed.remove(&file).is_some();
            if arrived {
                t.touch(self.inner.store.as_ref());
            }
            Some((arrived, t.more()))
        });
        let Some((arrived, more)) = progress.flatten() else {
            return;
        };
        self.emit_progress(id, more);
        if arrived {
            self.emit_update(&id);
        }
    }

    fn on_control(&self, ctx: &SessCtx, id: TransferId, c: Control) {
        let cancelled = matches!(c, Control::Cancel { .. });
        let mut of = id;
        if cancelled {
            let mut st = self.inner.st.lock().unwrap();
            if !st.transfers.contains_key(&id) {
                // It overtook the offer, or they said it of the part before,
                // while the next was on its way. That's all one to the users.
                of = st.beside(&ctx.peer, &id).unwrap_or(id);
                st.is_over(&ctx.peer, id);
                // A stranger could say it of any number.
                if st.peers.get(&ctx.peer).is_some_and(|p| !p.is_stranger()) {
                    let said = st.said_over.entry(ctx.peer).or_default();
                    *said += 1;
                    if *said <= MAX_SAID_OVER {
                        self.note_ended(&mut st, id);
                    }
                }
            }
        }
        let id = of;
        let changed = self.with_transfer(&ctx.peer, &id, |st, id| {
            let t = st.transfers.get_mut(&id).unwrap();
            if t.rec.status.is_final() {
                return false;
            }
            let failed = matches!(t.rec.status, Status::Failed { .. });
            let again = c == Control::Resume && t.goes_on();
            let knows = matches!(
                c,
                Control::Cancel { .. }
                    | Control::PauseFor {
                        why: PauseWhy::Failed
                    }
            );
            if failed && !knows {
                ctx.ctl.reply(t.hold(&ctx.feats));
            }
            let why = PauseWhy::CantSave;
            if c == (Control::PauseFor { why }) && ctx.feats.is_newer() {
                t.wants_another().into_iter().for_each(|m| ctx.ctl.reply(m));
            }
            match c {
                // Pause state is repeated periodically: only a change counts.
                // A plain Pause from a peer that gave a reason before keeps it.
                Control::Pause if t.rec.paused_remote => return false,
                Control::PauseFor { why }
                    if t.rec.paused_remote && t.rec.remote_pause == Some(why) =>
                {
                    return false
                }
                Control::Resume if !t.rec.paused_remote && !again => return false,
                Control::Pause => {
                    t.rec.paused_remote = true;
                    t.rec.remote_pause = None;
                }
                Control::PauseFor { why } => {
                    t.rec.paused_remote = true;
                    t.rec.remote_pause = Some(why);
                }
                Control::Resume => {
                    t.rec.paused_remote = false;
                    t.rec.remote_pause = None;
                }
                Control::Cancel { reason } => {
                    t.rec.status = Status::Cancelled {
                        by_local: false,
                        reason,
                    };
                    self.clear(t);
                }
            }
            t.inflight.clear();
            t.touch(self.inner.store.as_ref());
            true
        });
        if changed == Some(true) {
            self.emit_update(&id);
            self.pump_peer(&ctx.peer);
        }
    }

    /// The peer goes on with a transfer that we don't have.
    fn not_here(&self, ctx: &SessCtx, id: TransferId) {
        // Not "unknown": cleared by our shutdown. A cancel here would end a
        // transfer that resumes fine after the restart.
        if self.is_shut_down() {
            return;
        }
        let next = {
            let st = self.inner.st.lock().unwrap();
            let next = st.beside(&ctx.peer, &id);
            next.map(|next| st.transfers[&next].rec.status.clone())
        };
        let reason = match next {
            Some(Status::Cancelled { reason, .. } | Status::Rejected { reason }) => reason,
            // Of the part before: it took longer to get here than the rest.
            Some(_) => return,
            None => "unknown transfer".into(),
        };
        let control = Control::Cancel { reason };
        ctx.ctl.reply(Msg::Control { id, control });
    }

    fn on_resume(&self, ctx: &SessCtx, id: TransferId, role: Role, digest: Hash, paused: bool) {
        let mut changed = false;
        let r = self.with_transfer(&ctx.peer, &id, |st, id| {
            let t = st.transfers.get_mut(&id).unwrap();
            if t.digest != digest || t.rec.role == role {
                return Some(Msg::Error {
                    id: Some(id),
                    code: ErrorCode::NotAuthorized,
                    message: "manifest mismatch".into(),
                });
            }
            let failed = matches!(t.rec.status, Status::Failed { .. });
            let again = t.goes_on();
            if (t.rec.paused_remote != paused || again) && !t.rec.status.is_final() {
                t.rec.paused_remote = paused;
                if !paused {
                    t.rec.remote_pause = None;
                }
                t.touch(self.inner.store.as_ref());
                changed = true;
            }
            match &t.rec.status {
                Status::Completed | Status::PartDone if t.rec.role == Role::Receiver => {
                    return Some(Msg::Done { id })
                }
                // Give the original reason: this reply can overtake the
                // pending cancel notice sent on session start, and the peer
                // keeps whichever arrives first.
                Status::Cancelled { reason, .. } | Status::Rejected { reason } => {
                    return Some(Msg::Control {
                        id,
                        control: Control::Cancel {
                            reason: reason.clone(),
                        },
                    })
                }
                _ => {}
            }
            if failed {
                // Not a cancel: it can be retried here. Hold it there until
                // it is (a cancel would end it for good, retry or not).
                ctx.ctl.reply(t.hold(&ctx.feats));
            }
            // An accepted-but-unacknowledged offer: the receiver resuming
            // proves acceptance (its Accept reply may have been lost).
            None
        });
        match r {
            None => self.not_here(ctx, id),
            Some(Some(m)) => {
                ctx.ctl.reply(m);
                if changed {
                    self.emit_update(&id);
                }
            }
            Some(None) => {
                self.emit_update(&id);
                self.pump_peer(&ctx.peer);
            }
        }
    }

    /// The peer knows how one ended.
    fn on_told(&self, ctx: &SessCtx, n: u64) {
        let mut st = self.inner.st.lock().unwrap();
        let owed = |t: &&Transfer| t.rec.peer == ctx.peer && t.rec.notify_pending;
        let mut owed = st.transfers.going().filter(owed);
        let it = owed.find(|t| t.told_ping() == n).map(|t| t.rec.id);
        drop(owed);
        if let Some(id) = it {
            self.told(&mut st, &id);
        }
    }

    fn told(&self, st: &mut State, id: &TransferId) {
        let t = st.transfers.get_mut(id).unwrap();
        t.rec.notify_pending = false;
        if !t.rec.removed {
            let _ = t.save_record(self.inner.store.as_ref());
        } else if let Err(e) = self.forget(st, id, true) {
            tracing::warn!("forgetting transfer {id}: {e}");
        }
    }

    fn note_ended(&self, st: &mut State, id: TransferId) {
        if st.ended.insert(id) {
            if let Err(e) = self.inner.store.save_ended(&id) {
                tracing::warn!("noting that {id} ended: {e}");
            }
        }
    }

    /// But not on the disk before what takes its place is `saved`.
    fn forget(&self, st: &mut State, id: &TransferId, saved: bool) -> Result<()> {
        let mut forgets = true;
        if let Some(mut t) = st.transfers.remove(id) {
            if t.rec.role == Role::Receiver && t.manifest.part.is_none() {
                self.note_ended(st, *id);
            }
            let mut left = self.left(&mut t);
            // Its folder may be on a drive that's away, or FileShare ends before
            // it's deleted.
            left.forget = (left.cancelled || left.recent) && !left.dirs.is_empty();
            forgets = !left.forget;
            if left.forget {
                t.rec.removed = true;
                let _ = t.save_record(self.inner.store.as_ref());
            }
            self.delete(vec![left]);
            self.inner.shown.write().unwrap().forget(&t);
            st.is_over(&t.rec.peer, *id);
            // If it ended before the last part, the next may be on its way.
            let next = t.manifest.part.as_ref().and_then(|p| p.next());
            if let Some(next) = next.filter(|_| t.rec.status.is_final()) {
                st.is_over(&t.rec.peer, next);
            }
        }
        let _ = std::fs::remove_file(self.sealed_path(id));
        match forgets && saved {
            true => self.inner.store.delete_transfer(id),
            false => Ok(()),
        }
    }

    fn on_done(&self, ctx: &SessCtx, id: TransferId) {
        let changed = self.with_transfer(&ctx.peer, &id, |st, id| {
            let t = st.transfers.get_mut(&id).unwrap();
            let more = t.rec.next.is_some();
            let known = match t.rec.status {
                Status::Completed | Status::PartDone => true,
                // That's still in time for the parts that follow. But for the
                // last one it came too late: they have the files.
                Status::Cancelled { .. } => more,
                _ => false,
            };
            if t.rec.role != Role::Sender || known {
                return false;
            }
            t.rec.failed.append(&mut t.unsettled);
            // They've said which are there.
            let known = t.peer_acks && !t.acked.is_empty();
            let here = |f: u32| t.acked[f as usize].as_ref().is_some_and(|b| b.is_full());
            let not = t.live_files().filter(|&f| known && !here(f));
            let not: Vec<_> = not
                .map(|f| (f, "They didn't want this file.".into()))
                .collect();
            t.rec.failed.extend(not);
            t.rec.status = match more {
                true => Status::PartDone,
                false => Status::Completed,
            };
            // Now it has to be ready.
            t.later = None;
            t.rec.updated_at = crate::store::now_secs();
            self.clear(t);
            self.told(st, &id);
            true
        });
        if changed == Some(true) {
            self.emit_update(&id);
            self.turn(&id);
        }
    }

    fn on_error(&self, ctx: &SessCtx, id: Option<TransferId>, code: ErrorCode, message: String) {
        let Some(id) = id else { return };
        match code {
            ErrorCode::SourceChanged => {
                if self.with_transfer(&ctx.peer, &id, |_, _| ()).is_some() {
                    self.fail(&id, format!("sender reports: {message}"));
                }
            }
            ErrorCode::UnknownTransfer if self.is_shared(&id) => {
                let mut st = self.inner.st.lock().unwrap();
                if let Some(own) = self.shared(&st, &ctx.peer, &id) {
                    self.gone(&mut st, &own, &ctx.peer, false);
                }
            }
            ErrorCode::UnknownTransfer => self.emit(Event::Warning {
                id: Some(id),
                peer: Some(ctx.peer),
                message: "The other device no longer has this transfer (it was removed or cancelled there).".into(),
            }),
            _ => self.emit(Event::Warning { id: Some(id), peer: Some(ctx.peer), message: format!("The other device reported a problem: {message}") }),
        }
    }

    /// The sender's chunk list for a file couldn't be taken: say why, in
    /// words, and what to do.
    fn on_metadata_error(&self, id: &TransferId, file: u32, e: Error) {
        let (name, dir) = {
            let st = self.inner.st.lock().unwrap();
            let Some(t) = st.transfers.get(id) else {
                return;
            };
            let name = t
                .manifest
                .files
                .get(file as usize)
                .map(|f| f.path.clone())
                .unwrap_or_default();
            (name, self.inner.cfg.state_dir.clone())
        };
        match e {
            Error::Io(_) => self.pause_with_reason(*id, describe_write_error(&e, &name, &dir, "save progress into")),
            Error::Integrity(_) => self.fail(
                id,
                format!(
                    "What the sender sends of \"{name}\" doesn't match what they offered, so it wasn't kept. \
                     This points to a bug or tampering on their side; ask them to send it again."
                ),
            ),
            other => self.fail(id, format!("Couldn't use the sender's details for \"{name}\": {other}")),
        }
    }

    // ----- scheduling ------------------------------------------------------

    /// Ask this device for more, and if there's a limit for all of them together,
    /// whoever got the least so far: or it would all go to those who are far
    /// away, as something of theirs comes at any time.
    fn pump_peer(&self, peer: &PeerId) {
        let limit = self.inner.policy.limits().download;
        let (copies, seeks) = {
            let mut st = self.inner.st.lock().unwrap();
            // Those of others can't ask for anything if nothing is left of it.
            let limited = {
                let mut buckets = self.inner.policy.buckets.lock().unwrap();
                let left = buckets.1.available(limit, Instant::now());
                left.is_some_and(|left| left > 0.0)
            };
            let going = st.transfers.going().filter(|t| {
                (limited || t.rec.peer == *peer)
                    && t.rec.role == Role::Receiver
                    && t.rec.status == Status::Active
                    && (!st.sessions(&t.rec.peer).is_empty() || t.swarm.is_some())
            });
            // They share the connections, and the speed they may have: the one
            // with the least on the way asks first, and of those the one that
            // has waited longest, or one could take all there is.
            let first = |t: &Transfer| match limited {
                true => t.had.max(st.had),
                false => t.load(),
            };
            let ids = going.map(|t| (first(t), t.turn, t.rec.id, t.rec.peer));
            let mut ids: Vec<_> = ids.collect();
            if ids.is_empty() {
                return;
            }
            ids.sort();
            let (mut copies, mut seeks) = (Vec::new(), Vec::new());
            let keeps = self.inner.changers.all().iter().any(|c| c.does().keep);
            let now = Instant::now();
            let st = &mut *st;
            let (mut load, mut full) = (st.load(), st.full());
            let mut paths: HashMap<PeerId, (Vec<Sess>, Vec<Lane>, Allow)> = HashMap::new();
            for (.., id, peer) in ids {
                let (sessions, lanes, room) = paths.entry(peer).or_insert_with(|| {
                    let sessions = st.sessions(&peer).to_vec();
                    let lanes = st.lanes(&mut load, &sessions, now);
                    let asked = st.transfers.going().filter(|t| t.rec.peer == peer);
                    let asked = asked.flat_map(|t| t.hash_inflight.values());
                    let asked = asked.map(|(.., size)| size).sum();
                    let lists = MAX_ASKED.saturating_sub(asked);
                    (sessions, lanes, Allow { lists, bytes: 0 })
                });
                let t = st.transfers.get_mut(&id).unwrap();
                if !keeps {
                    t.seek.clear();
                }
                // First of all the others: the sender has the most to do.
                for who in t.asks(now) {
                    let theirs = st.sessions(&who).to_vec();
                    let mut lanes = st.lanes(&mut load, &theirs, now);
                    if !lanes.is_empty() && lanes.iter().all(|l| l.silent) {
                        let t = st.transfers.get_mut(&id).unwrap();
                        t.rests(&who, &theirs);
                        continue;
                    }
                    let whom = (Some(&who), sessions.is_empty());
                    let from = (&theirs[..], &mut lanes[..]);
                    copies.extend(self.pump_from(st, &id, whom, from, (room, &mut full)));
                    // They may be asked for some of another transfer, too.
                    load.extend(lanes.iter().map(|l| (l.sess, (l.chunks, l.queued))));
                }
                if !sessions.is_empty() {
                    let from = (&sessions[..], &mut lanes[..]);
                    let room = (room, &mut full);
                    copies.extend(self.pump_from(st, &id, (None, false), from, room));
                }
                let t = &st.transfers[&id];
                if !t.seek.is_empty() && !t.local_paused() {
                    seeks.push(id);
                }
            }
            (copies, seeks)
        };
        seeks.iter().for_each(|id| self.seek(id));
        for (id, copies) in copies {
            self.apart(("copy", id, copies), move |node, (_, id, copies)| {
                for copy in copies {
                    node.copy(&id, copy);
                }
                if let Some(t) = node.inner.st.lock().unwrap().transfers.get_mut(&id) {
                    t.copying = false;
                }
                node.pump_of(&id);
            });
        }
    }

    /// Ask the sender for more, or one of the others who are sent the same.
    /// Chunks identical to ones we already hold are copied locally instead of
    /// fetched: those are what comes back.
    fn pump_from(
        &self,
        st: &mut State,
        id: &TransferId,
        whom: (Option<&PeerId>, bool),
        (sessions, lanes): (&[Sess], &mut [Lane]),
        (room, full): (&mut Allow, &mut Full),
    ) -> Option<(TransferId, Vec<(u32, u64, u32, u64)>)> {
        let (now, limit) = (Instant::now(), self.inner.policy.limits().download);
        let mut app = self.inner.policy.buckets.lock().unwrap();
        let t = st.transfers.get_mut(id)?;
        let peer = whom.0.copied().unwrap_or(t.rec.peer);
        if whom.0.is_none() {
            t.sender_lists();
        }
        // Download limits pace what we ask for: the sender only sends what was
        // requested.
        let peer_limit = st.peers.get(&peer).and_then(|p| p.limits.download);
        let peer_bucket = st.peer_down.entry(peer).or_default();
        let allowance = tightest([
            app.1.available(limit, now),
            peer_bucket.available(peer_limit, now),
            t.bucket.available(t.rec.rate_limit, now),
        ]);
        let budget = allowance.map(|a| if a > 0.0 { a.ceil() as u64 } else { 0 });
        let (mut requested, had) = (0u64, t.load());
        room.bytes = match t.stalls && budget.is_some() {
            true => (had == 0).into(),
            false => full.room(had),
        };
        let asks = t.pump(&self.inner.cfg, lanes, budget, room, &mut requested, whom);
        full.bytes += t.load() - had;
        let lists = asks.iter().filter_map(|(_, m)| match m {
            Msg::GetChunkMap { file, .. } => Some(*file),
            _ => None,
        });
        if let Some(who) = whom.0 {
            t.asked_lists(who, lists);
        }
        t.tells_asked(&asks, |who, m| {
            let mut all = st.sessions.get(who).into_iter().flatten();
            if let Some(s) = all.find(|s| s.feats.is_newer()) {
                s.ctl.send(m);
            }
        });
        for (si, m) in asks {
            sessions[si].ctl.send(m);
        }
        if requested > 0 {
            t.turn = Some(now);
            if limit.is_some() {
                // Who had nothing for a while doesn't get all of it now.
                st.had = t.had.max(st.had);
                t.had = st.had + requested;
            }
            let requested = requested as i64;
            app.1.charge(limit, requested, now);
            peer_bucket.charge(peer_limit, requested, now);
            t.bucket.charge(t.rec.rate_limit, requested, now);
        }
        drop(app);
        for (l, s) in lanes.iter_mut().zip(sessions) {
            if l.was_idle && l.chunks > 0 {
                l.was_idle = false;
                s.speed.lock().unwrap().asked(now);
            }
        }
        (!t.copies.is_empty()).then(|| {
            t.copying = true;
            (*id, std::mem::take(&mut t.copies))
        })
    }

    /// Ask for more of it, whoever that is of.
    fn pump_of(&self, id: &TransferId) {
        let peer = self.with(id, |t| t.rec.peer);
        if let Some(peer) = peer {
            self.pump_peer(&peer);
        }
    }

    /// Fill a chunk found identical to one already stored, by copying it from
    /// disk. One that can't be read back (or no longer matches) is forgotten,
    /// and the chunk is fetched from the sender instead.
    fn copy(&self, id: &TransferId, (file, index, from, nth): (u32, u64, u32, u64)) {
        let (expected, at) = {
            let mut st = self.inner.st.lock().unwrap();
            let Some(t) = st.transfers.get_mut(id) else {
                return;
            };
            (t.expects(file, index), t.stored(from, nth))
        };
        let Ok(Some(w)) = expected else {
            return;
        };
        let mut buf = Vec::new();
        let mut read = at.into_iter().filter_map(|(path, at)| {
            buf.resize(w.what.len as usize, 0);
            fsio::read_at(&File::open(path).ok()?, &mut buf, at).ok()?;
            meter().add(Io::DiskRead, buf.len());
            Some(std::mem::take(&mut buf))
        });
        let read = read.next();
        let hash = w.what.hash;
        let done = match read {
            Some(data) => self.fill(id, w, &data),
            None => {
                self.with(id, |t| t.writing.remove(&(file, index)));
                false
            }
        };
        if !done {
            self.with(id, |t| t.have_at.remove(&hash));
        }
    }

    /// Write a chunk that didn't have to be sent. Whether that worked.
    fn fill(&self, id: &TransferId, w: Write, data: &[u8]) -> bool {
        let (at, w) = ((w.file, w.what.index), Write { copied: true, ..w });
        let done = self.write(Ok(Some(w)), data);
        let written = matches!(&done, Ok(Some((_, Ok(())))));
        match written {
            true => _ = self.wrote(*id, None, vec![(at.0, done)]),
            false => _ = self.with(id, |t| t.writing.remove(&at)),
        }
        written
    }

    fn spawn_ticker(&self) {
        let node = self.clone();
        let mut shut = self.inner.shutdown.subscribe();
        tokio::spawn(async move {
            let mut iv = tokio::time::interval(node.inner.cfg.tick);
            iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            node.keep_announcing();
            let mut awake = crate::store::now_secs();
            loop {
                tokio::select! {
                    _ = iv.tick() => {},
                    _ = node.inner.wake.notified() => {},
                    _ = shut.changed() => return,
                }
                // The device slept, or a phone froze the app: what was
                // connected may be gone without a word.
                let now = crate::store::now_secs();
                if now > std::mem::replace(&mut awake, now) + 15 {
                    node.network_changed();
                }
                node.tick();
                for (id, what) in node.missing() {
                    let node = node.clone();
                    tokio::task::spawn_blocking(move || node.look_again(id, what));
                }
                node.prepare_parts();
                node.watch_network();
            }
        });
    }

    /// Notice the network changing under us (Ethernet unplugged while
    /// Wi-Fi is up, a phone moving between Wi-Fi and cellular) and recover
    /// in seconds rather than waiting for timeouts: advertise the new
    /// addresses at once, probe every session and drop those that went
    /// silent, and redial without backoff.
    fn watch_network(&self) {
        let now = Instant::now();
        let changed = {
            let mut w = self.inner.net.lock().unwrap();
            if let Some(mut probe) = w.probe.take() {
                let passed = now.duration_since(probe.began);
                let timeout = self.inner.cfg.probe_timeout;
                let st = self.inner.st.lock().unwrap();
                let carried =
                    |s: &Sess| s.speed.lock().unwrap().received() + s.taken.load(Ordering::Relaxed);
                if passed > timeout / 2 && probe.halfway.is_none() {
                    let all = st.sessions.values().flatten();
                    probe.halfway = Some(all.map(|s| (s.id, carried(s))).collect());
                }
                if passed <= timeout {
                    w.probe = Some(probe);
                } else if let Some(halfway) = probe.halfway {
                    for s in st.sessions.values().flatten() {
                        // Bluetooth isn't on the network that changed.
                        let works = Kind::of(&s.info) == Kind::Nearby
                            || s.probe_ack.load(Ordering::Relaxed) >= PROBE_PING | probe.since_ms
                            || halfway.get(&s.id).is_some_and(|then| carried(s) > *then);
                        if !works {
                            let _ = s.close.send(true);
                        }
                    }
                    w.probe = probe.then.map(Probe::new);
                }
            }
            if w.checked
                .is_some_and(|t| now.duration_since(t) < Duration::from_secs(2))
            {
                return;
            }
            w.checked = Some(now);
            let sig = crate::transport::interface_signature();
            let changed = w.sig.as_ref().is_some_and(|old| *old != sig);
            w.sig = Some(sig);
            changed
        };
        if changed {
            self.network_changed();
        }
    }

    /// Tell the node the network changed (apps can call this from OS
    /// connectivity callbacks; the node also notices by itself within a
    /// couple of seconds). Sessions that stay silent for `probe_timeout`
    /// are dropped and redialled.
    pub fn network_changed(&self) {
        let since_ms = self.inner.epoch.elapsed().as_millis() as u64;
        let at = (Instant::now(), since_ms);
        match &mut self.inner.net.lock().unwrap().probe {
            Some(probe) => probe.then = Some(at),
            none => *none = Some(Probe::new(at)),
        }
        tracing::info!("network changed; re-announcing and checking connections");
        {
            let mut ls = self.inner.listeners.lock().unwrap();
            let mut g = self.inner.listen_addrs.lock().unwrap();
            for (old, source) in ls.iter_mut() {
                let Some(source) = source else { continue };
                let new = source();
                g.retain(|a| !old.contains(a) || new.contains(a));
                for a in &new {
                    if !g.contains(a) {
                        g.push(a.clone());
                    }
                }
                *old = new;
            }
        }
        {
            let mut st = self.inner.st.lock().unwrap();
            st.backoff.clear();
            st.widen.clear();
            for (_, looks) in st.widening.drain() {
                looks.abort();
            }
            for peer in st.dialing.keys().copied().collect::<Vec<_>>() {
                self.dial_again(&mut st, peer);
            }
            for s in st.sessions.values().flatten() {
                let n = PROBE_PING | since_ms;
                s.ctl.send(Msg::Ping { n });
            }
        }
        for transport in self.inner.transports.all() {
            transport.network_changed();
        }
        self.inner.networks.send_modify(|n| *n += 1);
        self.keep_announcing();
    }

    /// Changes each time this device may be on another network, or has slept.
    pub fn networks(&self) -> watch::Receiver<u64> {
        self.inner.networks.subscribe()
    }

    fn tick(&self) {
        if self.is_shut_down() {
            return;
        }
        let hashing: Vec<_> = {
            let st = self.inner.st.lock().unwrap();
            let sends = st.preparing.iter();
            let sends = sends.filter(|(_, p)| !p.pending.later() && p.waits.is_none());
            let sends = sends.filter_map(|(id, p)| Some((*id, p.hashing()?)));
            let checks = st.transfers.going();
            let checks = checks.filter_map(|t| Some((t.rec.id, t.hashing()?)));
            sends.chain(checks).collect()
        };
        for (id, hashing) in hashing {
            self.emit(Event::Hashing { id, hashing });
        }
        self.note_peers();
        let now = Instant::now();
        let mut peers_to_pump = HashSet::new();
        let mut ready = Vec::new();
        let mut more = Vec::new();
        let mut others = Vec::new();
        let mut failed = Vec::new();
        let mut only = Vec::new();
        let mut keep = Vec::new();
        {
            let mut st = self.inner.st.lock().unwrap();
            let timeout = self.inner.cfg.request_timeout;
            let st = &mut *st;
            let node_limit = self.inner.policy.limits().download;
            for s in st.sessions.values().flatten() {
                s.speed.lock().unwrap().look(now);
            }
            // The others may have what didn't come of the limits.
            let mut give_back = |back: HashMap<PeerId, u64>| -> u64 {
                for (who, bytes) in &back {
                    let theirs = st.peers.get(who).and_then(|p| p.limits.download);
                    let bucket = st.peer_down.entry(*who).or_default();
                    bucket.charge(theirs, -(*bytes as i64), now);
                }
                let all = back.values().sum();
                let mut app = self.inner.policy.buckets.lock().unwrap();
                app.1.charge(node_limit, -(all as i64), now);
                all
            };
            give_back(st.transfers.given_up());
            for t in st.transfers.going_mut() {
                if t.stale && t.save_at.is_none_or(|at| at <= now) {
                    let _ = t.save_record(self.inner.store.as_ref());
                }
                // A download held back by a speed limit asks for more as its
                // allowance comes back.
                let limited = node_limit.is_some()
                    || t.rec.rate_limit.is_some()
                    || st
                        .peers
                        .get(&t.rec.peer)
                        .is_some_and(|p| p.limits.download.is_some());
                if limited && t.rec.role == Role::Receiver && t.rec.status == Status::Active {
                    peers_to_pump.insert(t.rec.peer);
                }
                let before = t.inflight.len() + t.hash_inflight.len();
                // Of the others too, if they're sent the same.
                let mut whose = vec![t.rec.peer];
                let mut patience_with = HashMap::new();
                if let Some(s) = t.swarm.as_ref().filter(|_| before > 0) {
                    whose.extend(s.others());
                    for who in &whose[1..] {
                        let theirs = st.sessions.get(who).into_iter().flatten();
                        patience_with.extend(theirs.map(|on| (on.id, s.patience(who))));
                    }
                }
                let paths = whose.iter().filter_map(|p| st.sessions.get(p)).flatten();
                let is_coming = |sess: u64, at: Instant| {
                    paths.clone().any(|s| {
                        let speed = s.speed.lock().unwrap();
                        s.id == sess && speed.is_coming(now, at, timeout)
                    })
                };
                let mut late = HashSet::new();
                t.inflight.gives_up(|_, c| {
                    let late_one = now >= c.until && !is_coming(c.sess, c.at);
                    late.extend(late_one.then_some(c.sess));
                    late_one
                });
                t.stalls |= !late.is_empty();
                // There may be a better path for a list. If not, asking again
                // and again would only make it slower.
                let theirs = st.sessions.get(&t.rec.peer).map_or(&[][..], |s| s);
                let patience = PATIENCE * (1 << t.late_lists.len().min(8));
                let mut lists = BTreeSet::new();
                t.hash_inflight.retain(|_, (at, sess, size)| {
                    let since = now.duration_since(*at);
                    let others = theirs.len() > 1 && theirs.iter().any(|s| s.id == *sess);
                    let long = match patience_with.get(sess) {
                        Some(long) => *long,
                        None if others => patience,
                        None => Duration::MAX,
                    };
                    let waits = *size == KEPT || since < timeout.min(long);
                    waits || since < long && is_coming(*sess, *at) || {
                        lists.extend(others.then_some(*sess));
                        late.insert(*sess);
                        false
                    }
                });
                t.late_lists.extend(lists);
                let back = t.inflight.given_up();
                if !back.is_empty() {
                    let back = give_back(back);
                    t.had = t.had.saturating_sub(back);
                    t.bucket.charge(t.rec.rate_limit, -(back as i64), now);
                }
                for who in whose.iter().skip(1) {
                    let theirs = st.sessions.get(who).map_or(&[][..], |s| s);
                    if theirs.iter().any(|s| late.contains(&s.id)) {
                        t.rests(who, theirs);
                    }
                }
                // Requests timed out, or an active download has nothing in
                // flight (e.g. after a retry or a lost reply): ask again. Or
                // not all of it was looked at yet for what to ask for.
                let idle = t.rec.role == Role::Receiver
                    && t.rec.status == Status::Active
                    && !t.local_paused()
                    && !t.rec.paused_remote
                    && t.inflight.is_empty()
                    && t.hash_inflight.is_empty();
                // Several paths: see whether one has gone silent.
                let several = !t.inflight.is_empty()
                    && st.sessions.get(&t.rec.peer).is_some_and(|s| s.len() > 1)
                    || t.swarm.is_some();
                let fewer = before != t.inflight.len() + t.hash_inflight.len();
                if let Some(s) = t.swarm.as_mut().filter(|_| fewer) {
                    s.lost_some();
                }
                if idle || several || fewer || t.far.is_some() {
                    peers_to_pump.insert(t.rec.peer);
                }
                if t.is_due(false, self.inner.cfg.flush_every).next().is_some() {
                    keep.push(t.rec.id);
                }
                if t.ready > 0 && t.finishes_now() {
                    ready.push(t.rec.id);
                }
                if t.untold {
                    more.push((t.rec.id, t.more()));
                }
                if std::mem::take(&mut t.others_wait) {
                    others.push(t.rec.id);
                }
                if !t.unsettled.is_empty() && t.settles_now() {
                    failed.push(t.rec.id);
                }
                if let Some(said) = t.only_theirs() {
                    only.push((t.rec.peer, said));
                }
                if t.only_aside() {
                    t.try_aside();
                    ready.push(t.rec.id);
                    peers_to_pump.insert(t.rec.peer);
                }
            }
            for (peer, said) in only {
                st.send_peer(&peer, said);
            }
            for id in std::mem::take(&mut st.gave) {
                let t = st.transfers.get(&id);
                more.push((id, t.map(|t| (t.bytes_done(), t.bytes_total()))));
            }
            let (near, changed) = self.share_tick(st, now);
            others.extend(changed);
            // Tell senders which chunks arrived (peers that understand it).
            for t in st
                .transfers
                .going_mut()
                .filter(|t| !t.unreported.is_empty())
            {
                let sessions = st
                    .sessions
                    .get(&t.rec.peer)
                    .map(|v| v.as_slice())
                    .unwrap_or(&[]);
                if sessions.is_empty() {
                    // They're told of all of it on connecting.
                    t.unreported.clear();
                    continue;
                }
                let batch = std::mem::take(&mut t.unreported);
                let Some(s) = sessions.iter().find(|s| s.feats.said_hello()) else {
                    continue;
                };
                for m in have_messages(t.rec.id, batch) {
                    s.ctl.send(m);
                }
            }
            let mut reassert = Vec::new();
            for t in st.transfers.going_mut() {
                if !t.rec.status.is_terminal() && t.pause_reassert.is_some_and(|at| at <= now) {
                    t.pause_reassert = Some(now + self.inner.cfg.keepalive);
                    reassert.push((t.rec.peer, t.rec.id, t.pause_why()));
                }
            }
            for (peer, id, why) in reassert {
                st.send_pause(&peer, id, why);
            }
            let wants = st.transfers.going().filter(|t| t.wants_connection());
            let coming = st.preparing.values().filter(|p| p.is_coming());
            let wanted: HashSet<PeerId> = wants
                .map(|t| t.rec.peer)
                .chain(coming.map(|p| p.pending.peer))
                .chain(near)
                .chain(st.wanted.iter().copied())
                .collect();
            for p in wanted {
                let blocked = st.peers.get(&p).is_some_and(|e| e.blocked);
                if blocked || !st.sessions(&p).is_empty() || st.dialing.contains_key(&p) {
                    continue;
                }
                let due = st.backoff.get(&p).is_none_or(|(_, at)| *at <= now);
                if due {
                    self.dial(st, p);
                }
            }
            for p in st.more_paths(self.peer_id(), now, &self.inner.cfg) {
                let node = self.clone();
                let looks = tokio::spawn(async move {
                    node.add_paths(p).await;
                    let mut st = node.inner.st.lock().unwrap();
                    let mine = |t: &AbortHandle| t.id() == tokio::task::id();
                    if st.widening.get(&p).is_some_and(mine) {
                        st.widening.remove(&p);
                    }
                });
                st.widening.insert(p, looks.abort_handle());
            }
            st.transfers.sort();
        }
        for (id, more) in more {
            self.emit_progress(id, more);
        }
        for id in others {
            self.emit_update(&id);
        }
        for id in failed {
            self.settle_failed(&id);
        }
        self.update_holds();
        for id in keep {
            self.save_chunks(id, false);
        }
        for id in ready {
            self.finish_ready(id);
        }
        for p in peers_to_pump {
            self.pump_peer(&p);
        }
    }

    // ----- public transfer API ---------------------------------------------

    /// Offer files/directories to a peer. Returns as soon as the manifest is
    /// built and persisted; delivery, consent and transfer proceed in the
    /// background and survive restarts.
    pub async fn send(
        &self,
        peer: PeerId,
        paths: Vec<PathBuf>,
        opts: SendOptions,
    ) -> Result<TransferId> {
        let id = self
            .register_send(self.pending_send(peer, paths, opts))
            .await?;
        self.prepare(id).await?;
        Ok(id)
    }

    /// Like [`Node::send`], but returns as soon as the transfer exists.
    /// While its files are read and hashed it shows as preparing, with
    /// progress, and can be cancelled; if they can't be read it fails with
    /// the reason. Problems found right away (a path that doesn't exist,
    /// nothing to send) are returned here.
    pub async fn start_send(
        &self,
        peer: PeerId,
        paths: Vec<PathBuf>,
        opts: SendOptions,
    ) -> Result<TransferId> {
        self.start(self.pending_send(peer, paths, opts)).await
    }

    async fn start(&self, pending: PendingSend) -> Result<TransferId> {
        let id = self.register_send(pending).await?;
        let node = self.clone();
        tokio::spawn(async move {
            let _ = node.prepare(id).await;
        });
        Ok(id)
    }

    fn pending_send(&self, peer: PeerId, paths: Vec<PathBuf>, opts: SendOptions) -> PendingSend {
        PendingSend {
            id: TransferId::random(),
            peer,
            paths,
            message: opts.message,
            created_at: crate::store::now_secs(),
            modules: Some(opts.modules.unwrap_or_else(|| self.inner.changers.usual())),
            part: None,
            failed: None,
            had: None,
            paused: false,
            anyway: false,
            drives: Vec::new(),
            share: opts.share,
            rate_limit: None,
        }
    }

    /// List the files, remember the send (so it starts over after a
    /// restart) and show it as preparing.
    async fn register_send(&self, pending: PendingSend) -> Result<TransferId> {
        self.list_send(pending, None).await
    }

    /// `listed`: it's shown already, and the user may stop it meanwhile.
    async fn list_send(
        &self,
        mut pending: PendingSend,
        listed: Option<&Arc<manifest::HashProgress>>,
    ) -> Result<TransferId> {
        if pending.peer == self.peer_id() {
            return Err(Error::Other("That's this device itself.".into()));
        }
        if self.is_blocked(&pending.peer) {
            return Err(Error::Other(
                "You blocked this device: unblock it to send to it.".into(),
            ));
        }
        let (paths, had, anyway) = (pending.paths.clone(), pending.had, pending.anyway);
        let node = self.clone();
        let on = self.inner.drives.only(&pending.drives);
        // What's sent once more was picked before.
        let picked = pending.drives.is_empty();
        let drives = on.clone();
        let (paths, files, ahead) = tokio::task::spawn_blocking(move || -> Result<_> {
            let mut out = Vec::with_capacity(paths.len());
            for p in paths {
                match std::fs::canonicalize(&p) {
                    Ok(real) => {
                        node.note_drive(&real);
                        // Its user picked what's there now, whatever was before.
                        let new = had.is_none() && picked && holds(&real);
                        match new && node.inner.drives.away(&real).is_some() {
                            true => _ = on.note(&real),
                            false => on.add(node.inner.drives.of(&real)),
                        }
                        out.push(real);
                    }
                    // Listed, for both users to know of it.
                    Err(_) if anyway => out.push(p),
                    Err(e) => return Err(node.unreadable(&on, p, e)),
                }
            }
            let (files, ahead) = node.first_files(&out, anyway, &on)?;
            let first = out.first().filter(|_| !anyway);
            let had = had.filter(|had| *had != Prep::count(&files));
            if let Some(first) = had.and(first) {
                let other = std::io::Error::other("it isn't what it was");
                return Err(Error::Unreadable(first.clone(), other));
            }
            if files.is_empty() {
                let what = ahead.passed.told();
                let what = what.unwrap_or_else(|| "nothing to send: the folders are empty".into());
                return Err(Error::NotFound(what));
            }
            Ok((out, files, ahead))
        })
        .await
        .map_err(|e| Error::Other(e.to_string()))??;
        pending.paths = paths;
        pending.drives = drives.waited();
        // Also if some of them are left out now.
        pending.had.get_or_insert(Prep::count(&files));
        let id = pending.id;
        {
            let mut st = self.inner.st.lock().unwrap();
            // Its user may have said that meanwhile.
            if let Some(p) = st.preparing.get(&id) {
                pending.rate_limit = p.pending.rate_limit;
            }
            if self.is_shut_down() {
                return Err(Error::Other(
                    "FileShare is shutting down; send again once it has restarted.".into(),
                ));
            }
            if let Some(progress) = listed {
                let p = st.prep(&id, progress);
                p.filter(|p| p.status == Status::Offered)
                    .ok_or_else(stopped)?;
            }
            self.inner.store.save_pending_send(&pending)?;
            // Someone in a group may not even be known by name.
            if pending.share.is_none() {
                st.deals_with(pending.peer);
            }
            let mut prep = Prep::new(pending);
            prep.list(files);
            prep.ahead = ahead;
            if let Some(before) = st.preparing.get_mut(&id) {
                (prep.tries, prep.told) = (before.tries, before.told.take());
            }
            st.preparing.insert(id, prep);
        }
        self.inner.wake.notify_one();
        self.emit_update(&id);
        Ok(id)
    }

    /// Register and prepare a send, showing a failure to start as a failed
    /// transfer (after a restart or a retry nobody is waiting for an error).
    async fn run_send(&self, pending: PendingSend) {
        let id = pending.id;
        let listed = {
            let st = self.inner.st.lock().unwrap();
            st.preparing.get(&id).map(|p| p.progress.clone())
        };
        let Some(listed) = listed else {
            return;
        };
        match self.list_send(pending, Some(&listed)).await {
            Ok(_) => _ = self.prepare(id).await,
            Err(e) => self.prep_failed(&id, &listed, &e),
        }
    }

    /// Hash the files of a registered send and turn it into an offer. For a
    /// later part, what to do if that fails is up to who called.
    async fn prepare(&self, tid: TransferId) -> Result<()> {
        let progress = {
            let st = self.inner.st.lock().unwrap();
            let p = st.preparing.get(&tid);
            p.ok_or_else(stopped)?.progress.clone()
        };
        let done = self.hash_and_offer(tid, &progress).await;
        if let Err(e) = &done {
            // What else was at it can stop.
            progress.cancel.store(true, Ordering::Relaxed);
            self.prep_failed(&tid, &progress, e);
        }
        done
    }

    /// How they can take the files. They're being connected meanwhile, and say
    /// it then: with much to read that's worth waiting for.
    async fn how_to_cut(
        &self,
        id: &TransferId,
        progress: &Arc<manifest::HashProgress>,
    ) -> Result<How> {
        let until = Instant::now() + Duration::from_secs(5);
        loop {
            {
                let mut st = self.inner.st.lock().unwrap();
                let p = st.prep(id, progress).ok_or_else(stopped)?;
                let (peer, sizes) = (p.pending.peer, p.files.iter().map(|f| f.2));
                let (all, largest) = (sizes.clone().sum(), sizes.max().unwrap_or(0));
                let knows = st.peers.get(&peer).is_some_and(|p| p.cuts);
                let said = knows || st.sessions(&peer).iter().any(|s| s.feats.said_hello());
                if said || cdc::is_small(all) || Instant::now() > until {
                    let how = self.inner.cfg.cut.for_whom(knows, largest);
                    return how.fits(largest).then_some(how).ok_or_else(|| {
                        Error::Other("One of the files is too large to be sent.".into())
                    });
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    async fn hash_and_offer(
        &self,
        tid: TransferId,
        progress: &Arc<manifest::HashProgress>,
    ) -> Result<()> {
        let modules = self.change_first(tid, progress).await?;
        let how = self.how_to_cut(&tid, progress).await?;
        let (pending, sources) = {
            let mut st = self.inner.st.lock().unwrap();
            let p = st.prep(&tid, progress).ok_or_else(stopped)?;
            (p.pending.clone(), p.sources.clone())
        };
        let peer = pending.peer;
        let id = self.inner.identity.clone();
        // Of so many files, one that can't be read doesn't stop the others. Nor
        // of a few, if the user knows. Then also what may be back later.
        let leaves = {
            let mut st = self.inner.st.lock().unwrap();
            let p = st.prep(&tid, progress);
            let some = |p: &&mut Prep| p.ahead.anyway || p.ahead.parts(&p.pending).0.is_some();
            p.filter(some).map(|p| p.ahead.anyway)
        };
        let (msg, paths) = (pending.message.clone(), pending.paths.clone());
        let drives = self.inner.drives.only(&pending.drives);
        let (policy, reading) = (self.inner.policy.clone(), progress.clone());
        let (node, whole) = (self.clone(), !pending.later());
        let hashing = tokio::task::spawn_blocking(move || -> Result<_> {
            let mut unread = BTreeMap::new();
            let passes = |path: &Path, e: &std::io::Error| {
                let place = paths.iter().find(|p| path.starts_with(p));
                let place = place.map_or(Path::new(""), |p| p);
                Unread::of(&drives, place, path, e).passes(leaves == Some(true))
            };
            let failed: Option<manifest::Unreadable> = leaves.map(|_| (&mut unread, &passes as _));
            let mut m = Manifest::new(&id, how.version(), Some(peer), how.alone(), msg);
            let shared = policy.hashing.reader(reading.clone());
            let chunks = m.add(&sources, &reading, failed, |path, meta| {
                shared.read((path, meta, how), |p| manifest::hash_file(path, how, p))
            })?;
            // But it does if none of them can be.
            let none = unread.len() == sources.len() && whole;
            if none || !unread.is_empty() && !paths.iter().any(|p| p.exists()) {
                let first = sources
                    .iter()
                    .find_map(|s| Some((s, reads(&s.path).err()?)));
                let (path, e) = first.map_or_else(
                    || (paths[0].clone(), std::io::ErrorKind::NotFound.into()),
                    |(s, e)| (s.path.clone(), e),
                );
                return Err(node.unreadable(&drives, path, e));
            }
            Ok((m, chunks, unread))
        });
        let hashing = async { joined(hashing.await) };
        let ((mut m, chunks, failed), ()) =
            tokio::try_join!(hashing, self.count_all(&tid, progress))?;
        m.transfer_id = tid;
        let (part, next, walk, sources, passed, drives) = {
            let mut st = self.inner.st.lock().unwrap();
            let p = st.prep(&tid, progress).ok_or_else(stopped)?;
            let (part, next) = p.ahead.parts(&p.pending);
            let sources = p.sources.iter().map(|s| s.path.clone()).collect();
            let drives = p.pending.drives.clone();
            (
                part,
                next,
                p.ahead.walk.take(),
                sources,
                p.ahead.passed,
                drives,
            )
        };
        m.part = part;
        // What a module makes of it only this one can read.
        let same = modules.iter().all(|m| m == ZSTD);
        let share = pending.share.as_ref();
        m.share = share.filter(|s| same && s.with.contains(&peer)).cloned();
        m.validate()?;
        // Better now than once it was accepted there.
        if self.inner.st.lock().unwrap().knows(&peer) {
            let about = About::of(&m, Role::Sender, peer);
            self.agree(about, &modules).await?;
        }
        let signed = m.sign(&self.inner.identity)?;
        let rec = TransferRecord {
            role: Role::Sender,
            peer,
            status: Status::Offered,
            sources,
            finished: vec![],
            failed,
            created_at: pending.created_at,
            modules,
            made: Some(self.made(&tid)).filter(|d| d.exists()),
            picked: Some(Picked {
                paths: pending.paths.clone(),
                modules: pending.modules.clone(),
                share: pending.share.clone(),
            }),
            next,
            drives,
            ..TransferRecord::incoming(&m)
        };
        let ready = Ready {
            rec,
            manifest: m,
            signed,
            chunks,
            walk,
        };
        let (node, before, progress) = (self.clone(), pending.before(), progress.clone());
        let offered = move || node.prepared(&progress, before, ready);
        joined(tokio::task::spawn_blocking(offered).await)?;
        if let Some(message) = passed.told() {
            self.emit(Event::Warning {
                id: Some(tid),
                peer: None,
                message,
            });
        }
        Ok(())
    }

    /// Save what was prepared, and offer it, or keep it until it's the turn of
    /// this part. Large lists take the disk a while: nobody else waits for it.
    fn prepared(
        &self,
        progress: &Arc<manifest::HashProgress>,
        before: Option<TransferId>,
        ready: Ready,
    ) -> Result<()> {
        let (tid, store) = (ready.rec.id, self.inner.store.as_ref());
        // The one before a retry may still be at the same files.
        let _alone = self.inner.making.lock().unwrap();
        // Nothing stays of a send that was cancelled.
        let going = |st: &mut State| {
            let p = st.prep(&tid, progress);
            p.is_some_and(|p| p.status == Status::Offered && !self.is_shut_down())
        };
        {
            let mut st = self.inner.st.lock().unwrap();
            if st.transfers.contains_key(&tid) {
                return Err(Error::protocol("the other device has its id already"));
            }
            going(&mut st).then_some(()).ok_or_else(stopped)?;
        }
        let saved = ready.save(store, &self.inner.drives);
        let mut st = self.inner.st.lock().unwrap();
        let saved = match going(&mut st) {
            true => saved,
            false => Err(stopped()),
        };
        let done = match (saved, before) {
            (Ok(t), None) => self.offer(&mut st, t),
            (Ok(t), Some(before)) => {
                st.preparing.get_mut(&tid).unwrap().ready = Some(t);
                drop(st);
                self.turn(&before);
                return Ok(());
            }
            (Err(e), _) => Err(e),
        };
        if done.is_err() {
            let _ = store.delete_transfer(&tid);
        }
        drop(st);
        done?;
        self.emit_update(&tid);
        Ok(())
    }

    /// Offer what was prepared and saved.
    fn offer(&self, st: &mut State, mut t: Transfer) -> Result<()> {
        let (tid, peer, store) = (t.rec.id, t.rec.peer, self.inner.store.as_ref());
        let first = st.preparing.get(&tid).filter(|p| !p.pending.later());
        if let Some(p) = first {
            t.rec.rate_limit = p.pending.rate_limit;
        }
        // Last: from then on it doesn't start over after a crash.
        store.save_transfer(&t.rec)?;
        st.preparing.remove(&tid);
        // Held from the start on a metered network (see accept).
        t.held = self.inner.policy.holding() && !t.rec.allow_metered;
        let held = t.held.then(|| t.pause_why());
        let manifest = t.signed.clone();
        self.keep(st, t);
        // What's there may have become known, or changed, since it was asked.
        if st.knows(&peer) {
            if let Some(t) = st.transfers.get_mut(&tid) {
                self.agree_now(t);
            }
        }
        st.send_peer(&peer, Msg::Offer { manifest });
        if let Some(why) = held {
            st.send_pause(&peer, tid, why);
        }
        st.backoff.remove(&peer);
        self.inner.wake.notify_one();
        // The transfer is saved: no need to start over after a restart.
        // Under the lock, so whoever sees it offered finds nothing left.
        let _ = store.delete_pending_send(&tid);
        Ok(())
    }

    /// Preparing stopped with `e`: say why, unless it was cancelled or we are
    /// shutting down (then it starts over after the restart). If something can't
    /// be read, it waits for that.
    fn prep_failed(&self, id: &TransferId, progress: &Arc<manifest::HashProgress>, e: &Error) {
        let waits = match e {
            Error::Unreadable(path, _) | Error::Away(path) => Some(path.clone()),
            _ => None,
        };
        let new = {
            let mut st = self.inner.st.lock().unwrap();
            let Some(p) = st.prep(id, progress) else {
                return;
            };
            if p.status != Status::Offered || p.pending.later() || self.is_shut_down() {
                return;
            }
            self.delete(vec![Left::made(*id, self.made(id))]);
            let reason = match waits {
                None => format!("The files couldn't be prepared, so nothing was sent: {e}"),
                Some(path) => {
                    // Or nothing would be left to send.
                    let more = p.pending.paths.len() > 1 || p.files.len() > 1;
                    let resume = match more {
                        true => " Resume to go on without what can't be read.",
                        false => "",
                    };
                    let reason = format!("{e}. Nothing was sent yet. Paused: it goes on by itself once that's over.{resume}");
                    // It may be readable, but not all of it.
                    let next = p.next_look();
                    // Then all of them are read again.
                    p.progress = Arc::default();
                    p.waits = Some(Wait {
                        path: Some(path),
                        why: Some(reason.clone()),
                        look_at: Some(next),
                    });
                    reason
                }
            };
            if p.waits.is_none() {
                // Under the lock: whoever sees it failed finds nothing to resume.
                p.fail(reason.clone());
                let _ = self.inner.store.save_pending_send(&p.pending);
            }
            let known = p.told.replace(reason.clone());
            (known.as_ref() != Some(&reason)).then_some(reason)
        };
        if let Some(message) = new {
            self.emit(Event::Warning {
                id: Some(*id),
                peer: None,
                message,
            });
        }
        self.emit_update(id);
    }

    /// If it's the drive that's away, that's why.
    fn unreadable(&self, drives: &Drives, path: PathBuf, e: std::io::Error) -> Error {
        let away = drives.away(&path);
        match away.or_else(|| self.inner.drives.away(&path)) {
            Some(at) => Error::Away(at),
            None if e.kind() == std::io::ErrorKind::NotFound && self.inner.drives.once(&path) => {
                Error::NotFound(pick_again(&path))
            }
            None => Error::Unreadable(path, e),
        }
    }

    /// Whether what was picked is there as it was. If it isn't, it may be on its
    /// way back, or another drive is there.
    fn is_the_same(&self, pending: &PendingSend) -> Result<bool, String> {
        let drives = self.inner.drives.only(&pending.drives);
        let Ok((files, _)) = self.first_files(&pending.paths, false, &drives) else {
            return Ok(false);
        };
        let same = pending.had.is_none_or(|had| had == Prep::count(&files));
        let first = pending.paths.first().map(|p| different(p));
        same.then_some(true).ok_or(first.unwrap_or_default())
    }

    /// Stop a send that is still being prepared. False if `id` isn't one.
    fn cancel_prep(&self, id: &TransferId) -> bool {
        let mut st = self.inner.st.lock().unwrap();
        let Some(p) = st.preparing.get_mut(id) else {
            return false;
        };
        if p.status == Status::Offered {
            p.progress.cancel.store(true, Ordering::Relaxed);
            p.status = Status::Cancelled {
                by_local: true,
                reason: "Cancelled while its files were being prepared.".into(),
            };
            let _ = self.inner.store.delete_pending_send(id);
            if p.ready.take().is_some() {
                let _ = self.inner.store.delete_transfer(id);
            }
            self.delete(vec![Left::made(*id, self.made(id))]);
        }
        true
    }

    /// Its user doesn't want it to go on by itself.
    fn pause_prep(&self, id: &TransferId) -> bool {
        {
            let mut st = self.inner.st.lock().unwrap();
            let p = st.preparing.get_mut(id);
            let Some(p) = p.filter(|p| p.status == Status::Offered && !p.pending.later()) else {
                return false;
            };
            p.progress.cancel.store(true, Ordering::Relaxed);
            p.progress = Arc::default();
            p.waits = Some(Wait::default());
            p.pending.paused = true;
            if let Err(e) = self.inner.store.save_pending_send(&p.pending) {
                tracing::warn!("noting that {id} is paused: {e}");
            }
        }
        self.emit_update(id);
        true
    }

    /// Prepare a send again, if it failed. Or if it `waits`, and whether to do
    /// without what can't be read.
    fn prepare_again(&self, id: &TransferId, waits: Option<bool>) -> bool {
        let Some(pending) = self.prep_again(id, waits) else {
            return false;
        };
        self.emit_update(id);
        let node = self.clone();
        tokio::spawn(async move { node.run_send(pending).await });
        true
    }

    fn prep_again(&self, id: &TransferId, waits: Option<bool>) -> Option<PendingSend> {
        let mut st = self.inner.st.lock().unwrap();
        let p = st.preparing.get_mut(id)?;
        let over = matches!(p.status, Status::Failed { .. } | Status::Cancelled { .. });
        // By itself it doesn't end what its user paused.
        let lacks = p.waits.as_ref().is_some_and(|w| w.path.is_some());
        let is = match waits {
            Some(true) => !over && p.waits.is_some(),
            Some(false) => !over && lacks,
            None => over,
        };
        if !is {
            return None;
        }
        let (tries, told) = (p.tries, p.told.take());
        let anyway = !over && (p.pending.anyway || waits == Some(true) && lacks);
        let had = p.pending.had.filter(|_| !over);
        let drives = p.pending.drives.clone();
        *p = Prep::new(PendingSend {
            failed: None,
            paused: false,
            had,
            anyway,
            drives: if over { Vec::new() } else { drives },
            ..p.pending.clone()
        });
        // The user may know that by now.
        if waits == Some(false) {
            (p.tries, p.told) = (tries, told);
        }
        // What its user said stays said.
        if let Err(e) = self.inner.store.save_pending_send(&p.pending) {
            tracing::warn!("noting that {id} goes on: {e}");
        }
        Some(p.pending.clone())
    }

    /// Sends that were still being prepared when we stopped start over.
    fn resume_pending_sends(&self) {
        let pending = match self.inner.store.load_pending_sends() {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!("cannot read sends to resume: {e}");
                return;
            }
        };
        for mut p in pending {
            p.paths = p.paths.into_iter().map(fsio::relocated).collect();
            {
                let mut st = self.inner.st.lock().unwrap();
                if st.transfers.contains_key(&p.id) {
                    drop(st);
                    let _ = self.inner.store.delete_pending_send(&p.id);
                    continue;
                }
                // Listed (and cancellable) at once; the files are filled in
                // when they have been found again.
                let mut prep = Prep::new(p.clone());
                let rests = p.failed.is_some() || p.paused;
                if p.paused {
                    prep.waits = Some(Wait::default());
                }
                if let Some(reason) = p.failed.clone() {
                    prep.fail(reason);
                }
                st.preparing.insert(p.id, prep);
                if rests {
                    continue;
                }
            }
            let node = self.clone();
            tokio::spawn(async move { node.run_send(p).await });
        }
    }

    /// Accept an offer (optionally a subset, optionally into a chosen dir).
    pub fn accept(&self, id: TransferId, opts: AcceptOptions) -> Result<()> {
        self.accept_inner(id, opts, true)
    }

    /// `asked`: by the user, who deals with whoever sends it.
    fn accept_inner(&self, id: TransferId, opts: AcceptOptions, asked: bool) -> Result<()> {
        let dest = opts.dest_dir.or_else(|| {
            let st = self.inner.st.lock().unwrap();
            let t = st.transfers.get(&self.now(id));
            t.map(|t| self.dest_of(&st, &t.rec))
        });
        let dest = dest.ok_or_else(no_transfer)?;
        let (there, drives) = waiting(|| {
            // Or it was. A link leads to where that is.
            let drives = &self.inner.drives;
            let there = dest.exists() || dest.is_symlink() || drives.away(&dest).is_some();
            self.note_drive(&dest);
            (there, drives.only(&drives.of(&dest)))
        });
        let (id, peer, unused) = {
            let mut st = self.inner.st.lock().unwrap();
            let id = self.now(id);
            let t = st.transfers.get_mut(&id).ok_or_else(no_transfer)?;
            if t.rec.status != Status::AwaitingDecision {
                return Err(Error::Other(
                    "This offer was already answered (accepted, declined or withdrawn).".into(),
                ));
            }
            let n = t.manifest.files.len() as u32;
            let mut files: Vec<u32> = opts.files.unwrap_or_else(|| (0..n).collect());
            files.retain(|f| *f < n);
            files.sort_unstable();
            files.dedup();
            if files.is_empty() {
                return Err(Error::Other("Pick at least one file to accept.".into()));
            }
            if let Some(p) = &t.manifest.part {
                if files.len() < n as usize {
                    return Err(whole());
                }
                let agreed = &mut t.rec.before.get_or_insert_default().agreed;
                // Asked again, there's more than they first said.
                *agreed = Some(agreed.map_or((p.files, p.bytes), |_| (u64::MAX, u64::MAX)));
            }
            // The parts before went elsewhere, and are where they belong.
            let elsewhere = t.rec.dest_dir.as_ref().is_some_and(|was| *was != dest);
            let unused = t.staging_dir().filter(|_| elsewhere);
            if elsewhere {
                (t.rec.there, t.rec.staged) = (false, None);
            }
            t.is_on(drives);
            t.take(files.clone(), (dest, there));
            t.touch(self.inner.store.as_ref());
            // Held from the start on a metered network, before anything is
            // asked for; the tick would only catch it up to 500 ms later.
            t.held = self.inner.policy.holding() && !t.rec.allow_metered;
            let held = t.held.then(|| t.pause_why());
            let (peer, alone) = (t.rec.peer, t.manifest.share.is_none());
            st.send_peer(
                &peer,
                Msg::OfferReply {
                    id,
                    reply: OfferReply::Accept { files },
                },
            );
            if let Some(why) = held {
                st.send_pause(&peer, id, why);
            }
            if alone && asked {
                st.deals_with(peer);
            }
            (id, peer, unused)
        };
        if let Some(unused) = unused {
            let _ = waiting(|| std::fs::remove_dir_all(unused));
        }
        // Zero-length-only transfers may already be complete, and data that
        // arrived in a sealed mailbox box needs no network.
        self.recheck(Some(id));
        self.emit_update(&id);
        self.pump_peer(&peer);
        Ok(())
    }

    // ---- Sealed (mailbox) transfers -------------------------------------

    fn sealed_path(&self, id: &TransferId) -> PathBuf {
        self.inner
            .cfg
            .state_dir
            .join("sealed")
            .join(format!("{id}.box"))
    }

    /// Seal an outgoing transfer (manifest plus all file data) to its
    /// recipient, for delivery through an untrusted mailbox while the peer is
    /// offline. Fails if the sealed box would exceed `max_bytes` or a source
    /// changed since it was offered. The transfer stays `Offered`, so a
    /// direct connection later still works; whichever path finishes first wins.
    pub async fn seal_outgoing(&self, id: TransferId, max_bytes: usize) -> Result<Vec<u8>> {
        let (peer, signed, sources, m, lists) = {
            let mut st = self.inner.st.lock().unwrap();
            let t = st.transfers.get_mut(&self.now(id));
            let t = t.ok_or_else(no_transfer)?;
            if t.rec.role != Role::Sender || t.rec.status != Status::Offered {
                return Err(Error::Other(
                    "Only offers still waiting for an answer can be left in the mailbox.".into(),
                ));
            }
            if t.manifest.part.is_some() {
                return Err(Error::Unsupported(
                    "transfer too large for the mailbox".into(),
                ));
            }
            if !t.rec.modules.is_empty() {
                return Err(Error::Unsupported(format!(
                    "{} changes this transfer on its way, which the mailbox has no way to do",
                    t.rec.modules.join(", ")
                )));
            }
            let files = t.manifest.files.len() as u64;
            let total = t.manifest.total_size() + t.signed.bytes.len() as u64 + 256 * files;
            if total + sealed::SEAL_OVERHEAD as u64 > max_bytes as u64 {
                return Err(Error::Unsupported(format!(
                    "transfer too large for the mailbox ({total} > {max_bytes} bytes)"
                )));
            }
            let store = self.inner.store.as_ref();
            let lists: Vec<_> = (0..files as u32).map(|f| t.chunks(f, store)).collect();
            (
                t.rec.peer,
                t.signed.clone(),
                t.rec.sources.clone(),
                t.manifest.clone(),
                lists,
            )
        };
        let payload = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
            let mut data = Vec::with_capacity(m.files.len());
            for (list, path) in lists.iter().zip(&sources) {
                let bytes = std::fs::read(path)?;
                let lens = list.iter().flat_map(|c| c.list()).map(|c| c.0);
                let now = Chunks::of(&bytes, lens);
                let same = now.filter(|now| list.as_deref() == Some(now));
                let changed = || {
                    let path = path.display();
                    Error::Integrity(format!("source file {path} changed after it was offered"))
                };
                data.push((bytes.into(), same.ok_or_else(changed)?));
            }
            mailed::pack(signed, m.version, data)
        })
        .await
        .map_err(|e| Error::Other(e.to_string()))??;
        let out = sealed::seal(&peer, &payload)?;
        if out.len() > max_bytes {
            return Err(Error::Unsupported(
                "transfer too large for the mailbox".into(),
            ));
        }
        Ok(out)
    }

    /// Import a sealed transfer fetched from a mailbox. It becomes a normal
    /// incoming offer (consent rules apply; trusted peers auto-accept), and
    /// on acceptance its files are written without any network. Returns
    /// `None` if that's nothing new: it came directly before, which it now
    /// needs nobody to finish for, or it's over.
    ///
    /// [`Error::Io`], [`Error::Closed`] and [`Error::Refused`] say nothing about
    /// the box: it can be taken later. With any other it's worthless.
    pub fn import_sealed(&self, boxed: &[u8]) -> Result<Option<TransferId>> {
        let plain = sealed::open(&self.inner.identity, boxed)?;
        let (signed, m, _) = mailed::unpack(&plain)?;
        let me = self.peer_id();
        if m.recipient != Some(me) {
            return Err(Error::Auth(
                "sealed transfer is addressed to another device".into(),
            ));
        }
        if m.part.is_some() {
            return Err(Error::malformed("part of a transfer"));
        }
        let id = m.transfer_id;
        let sender = m.sender;
        let age = crate::store::now_secs().saturating_sub(m.created_at);
        // Whether it's known, or nothing if it isn't wanted.
        let takes = |st: &mut State| {
            if self.is_shut_down() {
                return Err(Error::Closed);
            }
            if st.ended.contains(&id) {
                return Ok(None);
            }
            // Whether it ended isn't known any more.
            if age > crate::store::ENDED_FOR && !st.transfers.contains_key(&id) {
                return Err(Error::Integrity("it was offered too long ago".into()));
            }
            let known = st.transfers.get(&id);
            let known = known.map(|t| t.signed.bytes == signed.bytes && !t.rec.status.is_final());
            if known == Some(false) {
                return Ok(None);
            }
            if st.peers.get(&sender).is_some_and(|p| p.blocked) {
                return Err(Error::Auth("sealed transfer from a blocked device".into()));
            }
            if known.is_none() && !self.make_room(st, &sender, signed.bytes.len()) {
                let why = "too many offers from this device wait for an answer";
                return Err(Error::Refused(why.into()));
            }
            Ok(Some(known.is_some()))
        };
        // Not for two at once, or one would get what the other one's box has.
        let _alone = self.inner.importing.lock().unwrap();
        if takes(&mut self.inner.st.lock().unwrap())?.is_none() {
            return Ok(None);
        }
        let path = self.sealed_path(&id);
        #[cfg(all(test, target_os = "linux"))]
        disk::waits();
        std::fs::create_dir_all(path.parent().unwrap())?;
        crate::store::write_atomic(&path, boxed)?;
        let mut st = self.inner.st.lock().unwrap();
        // That took a while.
        let known = match takes(&mut st) {
            Ok(Some(known)) => known,
            no => {
                drop(st);
                let _ = std::fs::remove_file(&path);
                return no.map(|_| None);
            }
        };
        if known {
            drop(st);
            self.fill_from_sealed(&id);
            self.emit_update(&id);
            return Ok(None);
        }
        let store = self.inner.store.as_ref();
        let rec = TransferRecord::incoming(&m);
        store.save_manifest(&id, &signed)?;
        store.save_transfer(&rec)?;
        let t = Transfer::new(rec, m, signed, &self.inner.drives);
        st.transfers.insert(id, t);
        st.remember(sender).last_seen = crate::store::now_secs();
        self.take_or_ask(st, &sender, id)?;
        Ok(Some(id))
    }

    /// Write the accepted files of a transfer from the box a mailbox had, if
    /// there is one.
    fn fill_from_sealed(&self, id: &TransferId) {
        let path = self.sealed_path(id);
        let Ok(boxed) = std::fs::read(&path) else {
            return;
        };
        let payload = sealed::open(&self.inner.identity, &boxed);
        let payload = payload.and_then(|plain| mailed::unpack(&plain));
        let (_, _, files) = match payload {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!("what the mailbox had of {id} is damaged, the sender has to: {e}");
                let _ = std::fs::remove_file(&path);
                return;
            }
        };
        let store = self.inner.store.as_ref();
        for (f, (data, chunks)) in (0..).zip(&files) {
            match self.going(id, |t| t.on_pieces(f, chunks, store)) {
                Some(Ok(())) => {}
                Some(Err(e)) => return self.on_metadata_error(id, f, e),
                None => return,
            }
            let mut rest = &data[..];
            for (index, (len, _)) in (0..).zip(chunks.list()) {
                let (piece, after) = rest.split_at(*len as usize);
                rest = after;
                let Some(expected) = self.going(id, |t| t.expects(f, index)) else {
                    return;
                };
                let wrote = self.write(expected, piece);
                if !self.wrote(*id, None, vec![(f, wrote)]) {
                    return;
                }
            }
        }
        self.save_chunks(*id, true);
    }

    /// Do this to a transfer, if it's still there.
    fn with<R>(&self, id: &TransferId, what: impl FnOnce(&mut Transfer) -> R) -> Option<R> {
        let mut st = self.inner.st.lock().unwrap();
        st.transfers.get_mut(id).map(what)
    }

    /// Do this to a transfer, unless it's paused here, or over by now.
    fn going<R>(&self, id: &TransferId, what: impl FnOnce(&mut Transfer) -> R) -> Option<R> {
        let mut st = self.inner.st.lock().unwrap();
        let t = st.transfers.get_mut(id)?;
        let goes = t.rec.status == Status::Active && !t.rec.paused_local;
        (goes && t.folder == Folder::There).then(|| what(t))
    }

    /// Finish what needs nothing more from the sender: files without content,
    /// and what a crash cut short after the last of it came.
    fn finish_ready(&self, id: TransferId) {
        self.secure(id, None, Vec::new());
    }

    /// Make sure that what was written of the files that are all here stays,
    /// and then give those their place.
    fn secure(&self, id: TransferId, from: Option<u32>, whole: Vec<u32>) {
        self.apart(
            ("finish", id, from, whole),
            move |node, (_, id, from, mut whole)| {
                let ready = node.with(&id, |t| {
                    if from.is_none() && std::mem::replace(&mut t.finishing, true) {
                        // There may be one more since that looked: with the next
                        // tick.
                        t.ready = t.ready.max(1);
                        return None;
                    }
                    Some(t.take_ready(from))
                });
                let Some(ready) = ready.flatten() else {
                    return;
                };
                let last = ready.last().map(|of| of.file);
                let more = ready.len() == SAFE_TOGETHER;
                let Some(kept) = node.make_safe(&id, ready) else {
                    return;
                };
                node.then(("kept", id, kept), move |node, (_, id, kept)| {
                    whole.extend(node.kept(&id, kept, false));
                    match more {
                        true => node.secure(id, last, whole),
                        false => node.give_places(id, whole),
                    }
                });
            },
        );
    }

    /// Move these to where they belong. The disk may take its time for that:
    /// others go on meanwhile, and may end the transfer.
    fn give_places(&self, id: TransferId, whole: Vec<u32>) {
        let wanted = self.with(&id, |t| t.places(&whole)).unwrap_or_default();
        let spots = fsio::as_it_waits(&wanted, |(_, from, to)| {
            let to = to.as_ref().ok()?;
            // Or a folder would be made where its drive belongs.
            if !from.exists() {
                return Some(Err(std::io::ErrorKind::NotFound.into()));
            }
            let made = to.parent().map_or(Ok(()), std::fs::create_dir_all);
            #[cfg(all(test, target_os = "linux"))]
            let made = made.and_then(|()| disk::takes(to));
            Some(made.map(|()| Spot::at(to)))
        });
        let found = wanted.into_iter().zip(spots).map(|((f, from, to), spot)| {
            let spot = to.and_then(|_| Ok(spot.transpose()?.flatten()));
            (f, from, spot)
        });
        let found = found.collect();
        let noted = self.with(&id, |t| {
            let noted = t.note(found, self.inner.store.as_ref());
            let dest = t.rec.dest_dir.clone().unwrap_or_default();
            (noted, t.staging.clone(), dest)
        });
        let Some(((moves, stop), staging, dest)) = noted else {
            return;
        };
        self.then(
            ("move", id, moves, stop),
            move |node, (_, id, moves, stop)| {
                let writing = node.inner.writing.read().unwrap();
                if node.is_shut_down() {
                    return;
                }
                let over = || staging.over.load(Ordering::SeqCst) || node.is_shut_down();
                let there = fsio::as_it_waits(&moves, |m| {
                    let mut there = match over() {
                        true => Ok(false),
                        false => match m.to.fill(&m.from, &over) {
                            Err(_) if over() => Ok(false),
                            Err(e) => Err(aside::if_its_folder(e, &m.from, m.to.path())),
                            Ok(there) => Ok(there.is_some()),
                        },
                    };
                    // To another disk that takes a while. Only what nobody wants any
                    // more: at the end of FileShare it's noted as being there.
                    let cancelled = staging.over.load(Ordering::SeqCst);
                    if matches!(there, Ok(true)) && cancelled {
                        let _ = std::fs::remove_file(m.to.path());
                        there = Ok(false);
                    }
                    if let Ok(true) = there {
                        fsio::apply_metadata(m.to.path(), m.mode, m.mtime);
                    }
                    there
                });
                let moved = moves.into_iter().zip(there);
                let moved = moved.map(|(m, there)| (m.file, m.to, there));
                let moved: Vec<Moved> = moved.collect();
                // Before it's said that they're there. A folder may be new too.
                let within = |at: &&Path| at.starts_with(&dest);
                let dirs = moved.iter();
                let dirs = dirs.flat_map(|(_, to, _)| to.path().ancestors().skip(1));
                let dirs = Vec::from_iter(HashSet::<_>::from_iter(dirs.filter(within)));
                fsio::at_once(&dirs, |dir| fsio::sync_dir(dir));
                drop(writing);
                node.then(
                    ("moved", id, moved, stop),
                    move |node, (_, id, moved, stop)| {
                        node.moved(id, moved, stop);
                    },
                );
            },
        );
    }

    fn moved(&self, id: TransferId, moved: Vec<Moved>, stop: Option<Stop>) {
        let done = {
            let mut st = self.inner.st.lock().unwrap();
            let done = st.transfers.get_mut(&id).map(|t| {
                let inner = &self.inner;
                let out = t.moved(moved, stop, &inner.changers, inner.store.as_ref());
                (t.rec.peer, out)
            });
            if done.as_ref().is_some_and(|(_, out)| out.transfer_completed) {
                self.completes(&mut st, &id);
            }
            done
        };
        if let Some((peer, out)) = done {
            if out.failed {
                self.inner.st.lock().unwrap().tell_failed(&id);
                self.emit_update(&id);
            }
            self.apply_outcome(id, out);
            self.pump_peer(&peer);
        }
    }

    pub fn reject(&self, id: TransferId, reason: impl Into<String>) -> Result<()> {
        let reason = reason.into();
        {
            let mut st = self.inner.st.lock().unwrap();
            let id = self.now(id);
            let t = st.transfers.get_mut(&id).ok_or_else(no_transfer)?;
            if t.rec.status != Status::AwaitingDecision {
                return Err(Error::Other(
                    "This offer was already answered (accepted, declined or withdrawn).".into(),
                ));
            }
            t.rec.status = Status::Rejected { reason };
            t.rec.notify_pending = true;
            t.touch(self.inner.store.as_ref());
            // Of the parts before.
            self.clear(t);
            let _ = std::fs::remove_file(self.sealed_path(&id));
            st.tell_end(&id);
        }
        self.emit_update(&id);
        Ok(())
    }

    pub fn pause(&self, id: TransferId) -> Result<()> {
        self.set_paused(id, true, None)
    }

    pub fn resume(&self, id: TransferId) -> Result<()> {
        self.set_paused(id, false, None)
    }

    /// `over`: only if it's still for this reason, which is over.
    fn set_paused(&self, id: TransferId, paused: bool, over: Option<Option<String>>) -> Result<()> {
        let again = match paused {
            true => self.pause_prep(&id),
            false => self.prepare_again(&id, Some(over.is_none())),
        };
        if again {
            return Ok(());
        }
        let peer = {
            let mut st = self.inner.st.lock().unwrap();
            let id = self.now(id);
            let t = st.transfers.get_mut(&id).ok_or_else(no_transfer)?;
            if t.rec.status.is_terminal() {
                return Err(Error::Other("This transfer has already finished.".into()));
            }
            if let Some(why) = &over {
                // By now there may be another, which somebody else takes care of.
                let waits = t.rec.paused_reason.is_some() && t.rec.paused_reason == *why;
                if !waits && !t.resumes || t.folder != Folder::There {
                    return Ok(());
                }
                t.away.clear();
                t.aside.unread.clear();
                if t.rec.role == Role::Sender {
                    t.aside.told.clear();
                    t.rec.went_on = true;
                }
            }
            t.later = None;
            t.rec.lost.clear();
            t.rec.away = None;
            if paused && t.rec.role == Role::Sender {
                // What they were told of isn't on the screen any more.
                t.away.retain(|_, without| *without);
                t.aside.told.clear();
            }
            if !paused && over.is_none() {
                // The user knows what isn't there, and wants the rest.
                t.away.values_mut().for_each(|without| *without = true);
                t.rec.went_on = false;
                t.anyway |= t.rec.role == Role::Sender && t.waits_for_next();
            }
            if !paused && !t.aside.told.is_empty() {
                t.try_aside();
            }
            match (&t.folder, paused) {
                (Folder::There, _) => t.tried = false,
                // It isn't known yet whether that's possible.
                (folder, false) => {
                    let knows = t.rec.paused_reason == Some(t.is_away());
                    let knows = knows && *folder == Folder::Unknown(t.is_away());
                    t.folder = if knows || *folder == Folder::Without {
                        Folder::Without
                    } else {
                        Folder::Unknown(t.is_away())
                    };
                    t.anyway |= std::mem::take(&mut t.told_unread);
                    t.resumes = true;
                    drop(st);
                    self.look_for(id);
                    return Ok(());
                }
                (Folder::Without, true) => t.folder = Folder::Unknown(t.is_away()),
                (Folder::Unknown(_) | Folder::New, true) => {}
            }
            let was = t.local_paused();
            t.resumes = false;
            t.rec.paused_local = paused;
            t.rec.paused_reason = None;
            t.pause_reassert = Some(Instant::now() + self.inner.cfg.keepalive);
            // What came already doesn't have to come again.
            t.inflight.clear();
            t.touch(self.inner.store.as_ref());
            let peer = t.rec.peer;
            let now_paused = t.local_paused();
            if now_paused != was || paused {
                let why = t.pause_why();
                st.send_pause(&peer, id, why);
            }
            if !paused {
                st.backoff.remove(&peer);
                self.inner.wake.notify_one();
            }
            peer
        };
        self.save_chunks(id, true);
        self.emit_update(&id);
        match paused {
            true => self.pump_peer(&peer),
            false => self.go_on(&id, &peer),
        }
        Ok(())
    }

    /// After whatever stopped a transfer: also finish what couldn't be, all of
    /// which may be here already.
    fn go_on(&self, id: &TransferId, peer: &PeerId) {
        let id = self.now(*id);
        if self.with(&id, |t| t.folder != Folder::There) == Some(true) {
            self.look_for(id);
        }
        self.finish_ready(id);
        self.fill_from_sealed(&id);
        self.pump_peer(peer);
    }

    /// Pause on our side and tell the user why (shown until resumed).
    fn pause_with_reason(&self, id: TransferId, reason: String) {
        self.pause_for(id, reason);
        self.save_chunks(id, true);
    }

    fn pause_for(&self, id: TransferId, reason: String) {
        let new = {
            let mut st = self.inner.st.lock().unwrap();
            self.pause_now(&mut st, &id, &reason)
        };
        self.paused(id, reason, new);
    }

    /// Whether it wasn't paused yet, if there's anything new.
    fn pause_now(&self, st: &mut State, id: &TransferId, reason: &str) -> Option<bool> {
        let t = st.transfers.get_mut(id)?;
        let same = t.rec.paused_local && t.rec.paused_reason.as_deref() == Some(reason);
        if same || t.rec.status.is_terminal() {
            return None;
        }
        let was = t.local_paused();
        t.resumes = false;
        t.rec.paused_local = true;
        t.rec.paused_reason = Some(reason.into());
        t.pause_reassert = Some(Instant::now() + self.inner.cfg.keepalive);
        t.stops();
        t.touch(self.inner.store.as_ref());
        let (peer, why) = (t.rec.peer, t.pause_why());
        st.send_pause(&peer, *id, why);
        Some(!was)
    }

    /// What to say of [`pause_now`](Self::pause_now).
    fn paused(&self, id: TransferId, reason: String, new: Option<bool>) {
        if new == Some(true) {
            self.emit(Event::Warning {
                id: Some(id),
                peer: None,
                message: reason,
            });
        }
        if new.is_some() {
            self.emit_update(&id);
        }
    }

    // -- Speed limits, metered networks, priorities ----------------------

    /// Node-wide speed limits (all peers, all transfers).
    pub fn rate_limits(&self) -> RateLimits {
        self.inner.policy.limits()
    }

    /// The app-wide rules this node follows (shared with nodes built with
    /// [`NodeBuilder::policy`]).
    pub fn policy(&self) -> Arc<SharedPolicy> {
        self.inner.policy.clone()
    }

    pub fn set_rate_limits(&self, limits: RateLimits) {
        self.inner.policy.set_limits(limits);
        let peers: Vec<PeerId> = self
            .inner
            .st
            .lock()
            .unwrap()
            .sessions
            .keys()
            .copied()
            .collect();
        for p in peers {
            self.pump_peer(&p);
        }
    }

    /// Limits for one device; see [`PeerEntry::limits`].
    pub fn set_peer_rate_limits(&self, peer: PeerId, limits: RateLimits) -> Result<()> {
        let saved = self.set_peer(peer, |e| e.limits = limits);
        self.pump_peer(&peer);
        saved
    }

    /// One transfer's own limit (upload if we send, download if we receive).
    pub fn set_transfer_rate_limit(&self, id: TransferId, limit: Option<u64>) -> Result<()> {
        let limit = limit.filter(|&l| l > 0);
        let peer = {
            let mut st = self.inner.st.lock().unwrap();
            let id = self.now(id);
            // One that was cancelled isn't saved again.
            let over = |p: &Prep| matches!(p.status, Status::Cancelled { .. });
            if let Some(p) = st.preparing.get_mut(&id).filter(|p| !over(p)) {
                p.pending.rate_limit = limit;
                self.inner.store.save_pending_send(&p.pending)?;
                p.pending.peer
            } else {
                let t = st.transfers.get_mut(&id).ok_or_else(no_transfer)?;
                t.rec.rate_limit = limit;
                t.touch(self.inner.store.as_ref());
                t.rec.peer
            }
        };
        self.emit_update(&id);
        self.pump_peer(&peer);
        Ok(())
    }

    /// Download order of files, like a torrent client: higher priority
    /// files are fetched first (each finishes, and can be opened, before
    /// lower ones), and `Skip` ones not at all. Only the receiver decides.
    pub fn set_file_priority(
        &self,
        id: TransferId,
        files: &[u32],
        priority: FilePriority,
    ) -> Result<()> {
        let (peer, out) = {
            let mut st = self.inner.st.lock().unwrap();
            let id = self.now(id);
            let t = st.transfers.get_mut(&id).ok_or_else(no_transfer)?;
            if t.rec.role != Role::Receiver {
                return Err(Error::Other(
                    "Only the receiving side can choose the order of files.".into(),
                ));
            }
            if t.rec.status.is_terminal() {
                return Err(Error::Other("This transfer has already finished.".into()));
            }
            if t.manifest.part.is_some() {
                return Err(whole());
            }
            for &f in files {
                if f as usize >= t.manifest.files.len() {
                    return Err(Error::NotFound(format!("file {f}")));
                }
                if priority == FilePriority::Normal {
                    t.rec.priority.remove(&f);
                } else {
                    t.rec.priority.insert(f, priority);
                }
            }
            t.open = None;
            // Skipped files no longer hold the transfer open.
            let mut out = ChunkOutcome::default();
            if t.rec.status == Status::Active {
                out.transfer_completed = t.settle(&self.inner.changers) == Some(true);
            }
            t.touch(self.inner.store.as_ref());
            let peer = t.rec.peer;
            st.tell_wanted(&id);
            st.tell_failed(&id);
            if out.transfer_completed {
                self.completes(&mut st, &id);
            }
            (peer, out)
        };
        self.apply_outcome(id, out);
        self.emit_update(&id);
        self.pump_peer(&peer);
        Ok(())
    }

    /// Tell the node whether the current network is metered (mobile data,
    /// a metered hotspot). The platform layer watches for changes.
    pub fn set_metered(&self, metered: bool) {
        if self.inner.policy.set_metered(metered) {
            self.update_holds();
        }
    }

    pub fn is_metered(&self) -> bool {
        self.inner.policy.metered()
    }

    /// Whether transfers wait for an unmetered network.
    pub fn set_pause_on_metered(&self, on: bool) {
        self.inner.policy.set_pause_on_metered(on);
        self.update_holds();
    }

    pub fn pause_on_metered(&self) -> bool {
        self.inner.policy.pause_on_metered()
    }

    /// Let one transfer use a metered network anyway (or stop letting it).
    pub fn set_allow_metered(&self, id: TransferId, allow: bool) -> Result<()> {
        {
            let mut st = self.inner.st.lock().unwrap();
            let id = self.now(id);
            let t = st.transfers.get_mut(&id).ok_or_else(no_transfer)?;
            t.rec.allow_metered = allow;
            t.touch(self.inner.store.as_ref());
        }
        self.update_holds();
        self.emit_update(&id);
        Ok(())
    }

    /// Hold or release transfers for the metered-network rule. The peer
    /// sees an ordinary pause, so it stops sending (or asking) too.
    fn update_holds(&self) {
        let holding = self.inner.policy.holding();
        let now = Instant::now();
        let mut changed = Vec::new();
        {
            let mut st = self.inner.st.lock().unwrap();
            let st = &mut *st;
            let mut msgs = Vec::new();
            for t in st.transfers.going_mut() {
                let hold = holding && !t.rec.allow_metered && !t.rec.status.is_terminal();
                if hold == t.held {
                    continue;
                }
                let was = t.local_paused();
                t.held = hold;
                if t.local_paused() != was {
                    t.inflight.clear();
                    t.pause_reassert = Some(now + self.inner.cfg.keepalive);
                }
                // Sent even when a user pause already holds it: the
                // reason shown on the other side may change.
                msgs.push((t.rec.peer, t.rec.id, t.pause_why()));
                changed.push((t.rec.id, t.rec.peer));
            }
            for (peer, id, why) in msgs {
                st.send_pause(&peer, id, why);
            }
        }
        for (id, peer) in changed {
            self.save_chunks(id, true);
            self.emit_update(&id);
            self.pump_peer(&peer);
        }
    }

    /// How long to wait before sending `n` more bytes of `id` to `peer`, or that
    /// many fewer than was said before.
    fn upload_wait(&self, peer: PeerId, id: &TransferId, n: i64) -> Duration {
        let limit = self.inner.policy.limits().upload;
        let now = Instant::now();
        let mut st = self.inner.st.lock().unwrap();
        let st = &mut *st;
        let peer_limit = st.peers.get(&peer).and_then(|p| p.limits.upload);
        let mut wait = self
            .inner
            .policy
            .buckets
            .lock()
            .unwrap()
            .0
            .charge(limit, n, now);
        wait = wait.max(
            st.peer_up
                .entry(peer)
                .or_default()
                .charge(peer_limit, n, now),
        );
        if let Some(t) = st.transfers.get_mut(id) {
            wait = wait.max(t.bucket.charge(t.rec.rate_limit, n, now));
        }
        wait
    }

    /// After a restart, re-read the chunks each unfinished download already
    /// has and check them against their hashes, in the background. A
    /// staging file damaged while we were away (power cut on a disk that
    /// ignores flushes, edited by hand ...) then costs only its bad chunks,
    /// and never ends up in a finished file. What nobody has touched since
    /// all was closed properly needs no check. Or only of one of them, whose
    /// drive is back.
    fn recheck(&self, only: Option<TransferId>) {
        // For each drive on its own: one may not answer.
        let mut on: BTreeMap<_, (Vec<_>, Vec<TransferId>)> = BTreeMap::new();
        let mut cut = Vec::new();
        {
            let mut st = self.inner.st.lock().unwrap();
            for t in st.transfers.going_mut() {
                if only.is_some_and(|id| t.rec.id != id) {
                    continue;
                }
                cut.append(&mut t.cut);
                if t.folder != Folder::There {
                    continue;
                }
                let dir = t.staging_dir().unwrap_or_default();
                let (jobs, open) = on.entry(self.inner.drives.of(&dir)).or_default();
                if t.rec.role == Role::Receiver && t.rec.status == Status::Active {
                    open.push(t.rec.id);
                }
                t.uncheck();
                let progress = Arc::new(manifest::HashProgress::default());
                let mut todo = Vec::new();
                let mut nothing = Vec::new();
                let mut files: Vec<u32> = t.checking.iter().copied().collect();
                files.sort_unstable();
                for f in files {
                    let fi = f as usize;
                    let (Some(Some(rf)), Some(path)) = (t.files.get(fi), t.part_path(f)) else {
                        nothing.push(f);
                        continue;
                    };
                    let chunks: Vec<_> = rf.bitmap.ones().collect();
                    let chunks = chunks.into_iter().filter_map(|i| t.span(fi, i));
                    let chunks: Vec<_> = chunks.collect();
                    todo.push(Check {
                        id: t.rec.id,
                        file: f,
                        at: path,
                        chunks,
                        with: progress.clone(),
                        anyway: t.anyway,
                    });
                }
                // Nothing to read for these: don't hold them back.
                for f in nothing {
                    t.checking.remove(&f);
                }
                if !todo.is_empty() {
                    let bytes = todo
                        .iter()
                        .flat_map(|j| j.chunks.iter())
                        .map(|c| c.len as u64)
                        .sum();
                    t.check_progress = Some((progress, bytes, todo.len() as u32));
                }
                // The least first: large ones would hold the others up for long.
                let paused = t.local_paused();
                jobs.extend(todo.into_iter().map(|job| {
                    let bytes: u64 = job.chunks.iter().map(|c| c.len as u64).sum();
                    ((paused, bytes), job)
                }));
            }
        }
        for id in on.values().flat_map(|(_, open)| open) {
            self.finish_ready(*id);
        }
        if only.is_none() {
            // A crash may have come before this when they ended.
            let mut st = self.inner.st.lock().unwrap();
            let ended = st.transfers.values_mut();
            let ended = ended.filter(|t| t.rec.status.is_final());
            let since = crate::store::now_secs().saturating_sub(crate::store::ENDED_FOR);
            let mut forgotten = Vec::new();
            let left = ended.map(|t| {
                let mut left = self.left(t);
                left.forget = t.rec.removed && !t.rec.notify_pending;
                if left.forget {
                    forgotten.push((t.rec.id, t.rec.updated_at < since));
                }
                left
            });
            let left = left.collect();
            for (id, old) in forgotten {
                if let Some(t) = st.transfers.remove(&id) {
                    self.inner.shown.write().unwrap().forget(&t);
                }
                // Nobody has that drive any more.
                if old {
                    let _ = self.inner.store.delete_transfer(&id);
                }
            }
            drop(st);
            self.delete(left);
        }
        if !cut.is_empty() {
            self.apart(("cut", cut), |_, (_, cut)| {
                cut.iter().for_each(|at| _ = std::fs::remove_file(at));
            });
        }
        for (mut jobs, open) in on.into_values() {
            jobs.sort_by_key(|(first, _)| *first);
            self.check(jobs.into_iter().map(|(_, job)| job).collect(), open);
        }
    }

    /// Read these, one after the other, and then look for what else is here of
    /// the transfers in `open`.
    fn check(&self, jobs: VecDeque<Check>, open: Vec<TransferId>) {
        self.apart(("check", jobs, open), move |node, (_, mut jobs, open)| {
            let Some(job) = jobs.pop_front() else {
                for id in &open {
                    node.fill_from_sealed(id);
                }
                return;
            };
            if node.is_shut_down() {
                return;
            }
            let bad = match job.with.cancel.load(Ordering::Relaxed) {
                true => Err(std::io::ErrorKind::Interrupted.into()),
                false => node.read_again(&job),
            };
            node.then(
                ("checked", job, bad, jobs),
                move |node, (_, job, bad, jobs)| {
                    node.checked(&job, bad);
                    node.check(jobs, open);
                },
            );
        });
    }

    /// Those that aren't there after all.
    fn read_again(&self, job: &Check) -> std::io::Result<Vec<u64>> {
        #[cfg(all(test, target_os = "linux"))]
        disk::waits();
        let read = |n: u64| _ = job.with.bytes.fetch_add(n, Ordering::Relaxed);
        let open = || {
            #[cfg(all(test, target_os = "linux"))]
            disk::answers(&job.at);
            #[cfg(all(test, target_os = "linux"))]
            disk::reads(&job.at)?;
            File::open(&job.at)
        };
        let file = match open() {
            Err(_) if job.anyway => return Ok(job.chunks.iter().map(|c| c.index).collect()),
            file => file?,
        };
        let of = (job.id, job.file);
        let closed = self.inner.closed.lock().unwrap().get(&of).copied();
        let is = file.metadata()?;
        // Only this page gets to a page's files, and what's noted as here was
        // flushed before that.
        let ours = cfg!(target_os = "wasi")
            && (job.chunks.iter()).all(|c| c.at + c.len as u64 <= is.len());
        if ours || closed.is_some() && closed == Stamp::of(&is) {
            read(job.chunks.iter().map(|c| c.len as u64).sum());
            return Ok(Vec::new());
        }
        let mut bad = Vec::new();
        let mut buf = Vec::new();
        for c in &job.chunks {
            if job.with.cancel.load(Ordering::Relaxed) {
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            match c.is_in(&file, &mut buf) {
                Ok(true) => {}
                Err(e) if !job.anyway => return Err(e),
                _ => bad.push(c.index),
            }
            read(c.len as u64);
        }
        Ok(bad)
    }

    fn checked(&self, job: &Check, bad: std::io::Result<Vec<u64>>) {
        // It has been looked for again since, or it's over.
        let is_still = |t: &mut Transfer| {
            let with = t.check_progress.as_ref().map(|(with, ..)| with);
            with.is_some_and(|with| Arc::ptr_eq(with, &job.with))
        };
        if self.with(&job.id, is_still) != Some(true) {
            return;
        }
        match bad {
            Ok(bad) => {
                job.with.files_done.fetch_add(1, Ordering::Relaxed);
                let mut closed = self.inner.closed.lock().unwrap();
                closed.remove(&(job.id, job.file));
                drop(closed);
                self.finish_recheck(job.id, job.file, bad);
            }
            // That says nothing of what's there.
            Err(e) => {
                let stop = self.with(&job.id, |t| {
                    t.uncheck();
                    t.unread_here(job.file, &e.into())
                });
                if let Some(stop) = stop.flatten() {
                    self.stop(job.id, stop, true);
                }
            }
        }
    }

    fn finish_recheck(&self, id: TransferId, f: u32, bad: Vec<u64>) {
        let (peer, name) = {
            let mut st = self.inner.st.lock().unwrap();
            let Some(t) = st.transfers.get_mut(&id) else {
                return;
            };
            t.checking.remove(&f);
            if t.checking.is_empty() {
                t.check_progress = None;
                t.anyway = false;
            }
            let name = t
                .manifest
                .files
                .get(f as usize)
                .map(|e| e.path.clone())
                .unwrap_or_default();
            if !bad.is_empty() {
                t.lose(f, &bad);
            }
            (t.rec.peer, name)
        };
        if !bad.is_empty() {
            let n = bad.len();
            self.emit(Event::Warning {
                id: Some(id),
                peer: None,
                message: format!(
                    "{n} piece{} of \"{name}\" didn't match after the restart (damaged on disk) and will be downloaded again.",
                    if n == 1 { "" } else { "s" }
                ),
            });
        }
        self.finish_ready(id);
        self.emit_update(&id);
        self.pump_peer(&peer);
    }

    pub fn cancel(&self, id: TransferId, reason: impl Into<String>) -> Result<()> {
        let reason = reason.into();
        if self.cancel_prep(&id) {
            self.emit_update(&id);
            return Ok(());
        }
        {
            let mut st = self.inner.st.lock().unwrap();
            let id = self.now(id);
            let t = st.transfers.get_mut(&id).ok_or_else(no_transfer)?;
            if t.rec.status.is_terminal() {
                return Ok(());
            }
            t.cancel(reason, self.inner.store.as_ref());
            self.clear(t);
            let _ = std::fs::remove_file(self.sealed_path(&id));
            st.tell_end(&id);
        }
        self.emit_update(&id);
        Ok(())
    }

    /// Forget a finished transfer (keeps received files). If the peer doesn't
    /// know yet how it ended, it's only out of sight until it does.
    pub fn remove(&self, id: TransferId) -> Result<()> {
        let mut st = self.inner.st.lock().unwrap();
        if let Some(p) = st.preparing.get(&id) {
            if !p.status.is_terminal() {
                return Err(Error::Other(
                    "Its files are still being prepared: cancel it first, then remove it.".into(),
                ));
            }
            st.preparing.remove(&id);
            let _ = self.inner.store.delete_pending_send(&id);
            self.delete(vec![Left::made(id, self.made(&id))]);
            self.emit(Event::removed(id));
            return Ok(());
        }
        let (shown, id) = (id, self.now(id));
        let t = st.transfers.get_mut(&id).filter(|t| !t.rec.removed);
        let t = t.ok_or_else(no_transfer)?;
        if !t.rec.status.is_terminal() {
            return Err(Error::Other(
                "This transfer is still going: cancel it first, then remove it.".into(),
            ));
        }
        t.rec.removed = true;
        st.keep_no_more(&shown);
        let t = st.transfers.get_mut(&id).ok_or_else(no_transfer)?;
        if matches!(t.rec.status, Status::Failed { .. }) {
            // The peer holds it for a retry, which won't come now.
            t.cancel("removed".into(), self.inner.store.as_ref());
            self.clear(t);
            st.tell_end(&id);
        } else if t.rec.notify_pending {
            let _ = t.save_record(self.inner.store.as_ref());
        } else {
            self.forget(&mut st, &id, true)?;
        }
        self.emit(Event::removed(shown));
        Ok(())
    }

    fn fail(&self, id: &TransferId, reason: String) {
        {
            let mut st = self.inner.st.lock().unwrap();
            let Some(t) = st.transfers.get_mut(id) else {
                return;
            };
            if t.rec.status.is_terminal() || t.rec.status == Status::PartDone {
                return;
            }
            t.rec.status = Status::Failed {
                reason: reason.clone(),
            };
            t.stops();
            t.touch(self.inner.store.as_ref());
            // Hold it on the other side until it is retried here.
            let peer = t.rec.peer;
            st.send_pause(&peer, *id, Some(PauseWhy::Failed));
        }
        self.save_chunks(*id, true);
        self.emit(Event::Warning {
            id: Some(*id),
            peer: None,
            message: reason,
        });
        self.emit_update(id);
    }

    /// Restart a failed transfer (e.g. after the user restored a source
    /// file or after a hash-list mismatch). Progress is kept.
    pub fn retry(&self, id: TransferId) -> Result<()> {
        if self.prepare_again(&id, None) {
            return Ok(());
        }
        let (peer, paused) = {
            let mut st = self.inner.st.lock().unwrap();
            let id = self.now(id);
            let t = st.transfers.get_mut(&id).ok_or_else(no_transfer)?;
            if !matches!(t.rec.status, Status::Failed { .. }) {
                return Err(Error::Other(
                    "Only transfers that failed can be retried.".into(),
                ));
            }
            t.retry();
            t.touch(self.inner.store.as_ref());
            let (peer, why, paused) = (t.rec.peer, t.pause_why(), t.rec.paused_local);
            // Release the hold the failure put on the other side, unless
            // there's another.
            st.send_pause(&peer, id, why);
            (peer, paused)
        };
        // It may have been paused before it failed, for whatever reason.
        if paused {
            return self.resume(id);
        }
        self.emit_update(&id);
        self.go_on(&id, &peer);
        Ok(())
    }

    /// Try one again that failed. One that wasn't wanted, or that was cancelled,
    /// is sent once more instead, as a new one: this is its number.
    pub async fn try_again(&self, id: TransferId) -> Result<TransferId> {
        let Some(once_more) = self.picked_for(&id)? else {
            return self.retry(id).map(|()| id);
        };
        let new = self.start(once_more).await;
        if new.is_err() {
            self.with(&self.now(id), |t| t.again = false);
        }
        let new = new?;
        let _ = self.remove(id);
        Ok(new)
    }

    /// What was sent with one that's over, and nobody failed at. Only for one:
    /// it takes a while to list that, and nobody wants it twice.
    fn picked_for(&self, id: &TransferId) -> Result<Option<PendingSend>> {
        let mut st = self.inner.st.lock().unwrap();
        let t = st.transfers.get_mut(&self.now(*id));
        let Some(Transfer {
            rec,
            manifest,
            again,
            ..
        }) = t
        else {
            return Ok(None);
        };
        let ended = matches!(
            rec.status,
            Status::Rejected { .. } | Status::Cancelled { .. }
        );
        if rec.role != Role::Sender || !ended {
            return Ok(None);
        }
        // An older version only noted what became of it.
        let whole = rec.before.is_none() && rec.next.is_none();
        let as_it_was = whole && rec.made.is_none() && rec.modules.is_empty();
        let picks = || Picked {
            paths: picks(manifest, &rec.sources),
            modules: Some(Vec::new()),
            share: None,
        };
        let picked = rec.picked.clone().or_else(|| as_it_was.then(picks));
        let Some(Picked {
            paths,
            modules,
            share,
        }) = picked
        else {
            let why = "It isn't known any more what was picked. Send it again.";
            return Err(Error::Other(why.into()));
        };
        if std::mem::replace(again, true) {
            return Err(Error::Other("It's being sent again already.".into()));
        }
        let paths = paths.into_iter().map(fsio::relocated).collect();
        let how = SendOptions {
            message: manifest.message.clone(),
            modules,
            share,
        };
        Ok(Some(PendingSend {
            drives: rec.drives.clone(),
            ..self.pending_send(rec.peer, paths, how)
        }))
    }

    // ----- queries ---------------------------------------------------------

    /// All of them, each with its first files (see [`TransferSummary::short`]).
    pub fn transfers(&self) -> Vec<TransferSummary> {
        let st = self.inner.st.lock().unwrap();
        let mut v: Vec<_> = st
            .transfers
            .keys()
            .chain(
                st.preparing
                    .iter()
                    .filter(|(_, p)| !p.pending.later())
                    .map(|(id, _)| id),
            )
            .filter_map(|id| self.summary_locked(&st, id, FIRST_FILES))
            .collect();
        v.sort_by_key(|s| std::cmp::Reverse(s.created_at));
        v
    }

    /// One of them, with all its files.
    pub fn transfer(&self, id: &TransferId) -> Option<TransferSummary> {
        let st = self.inner.st.lock().unwrap();
        self.summary_locked(&st, &self.now(*id), usize::MAX)
    }

    fn emit_progress(&self, id: TransferId, now: Option<(u64, u64)>) {
        if let Some((bytes_done, bytes_total)) = now {
            self.emit(Event::Progress {
                id,
                bytes_done,
                bytes_total,
            });
        }
    }

    fn emit_offer(&self, st: &State, id: &TransferId) {
        if let Some(transfer) = self.summary_locked(st, id, FIRST_FILES) {
            self.emit(Event::OfferReceived { transfer });
        }
    }

    /// While it can't change, so that what's told is in the order it was: a
    /// transfer that's gone doesn't come back.
    fn emit_update(&self, id: &TransferId) {
        let st = self.inner.st.lock().unwrap();
        if let Some(transfer) = self.summary_locked(&st, &self.now(*id), FIRST_FILES) {
            self.emit(Event::TransferUpdated { transfer });
        }
    }

    /// Where what comes in goes: where it was told to, or what's from this
    /// device does, or everything.
    fn dest_of(&self, st: &State, rec: &TransferRecord) -> PathBuf {
        let peer = || st.peers.get(&rec.peer)?.dest_dir.clone();
        rec.dest_dir.clone().or_else(peer).unwrap_or_else(|| {
            let all = self.download_dir();
            match self.inner.cfg.folder_each {
                true => all.join(rec.id.to_string()),
                false => all,
            }
        })
    }

    /// With so many of its files at most.
    fn summary_locked(&self, st: &State, id: &TransferId, most: usize) -> Option<TransferSummary> {
        let Some(t) = st.transfers.get(id) else {
            let prep = st.preparing.get(id);
            return prep.map(|p| self.prep_summary(st, id, p, most));
        };
        if t.rec.removed {
            return None;
        }
        let peer = st.peers.get(&t.rec.peer);
        let dest = self.dest_of(st, &t.rec);
        let count = t.manifest.files.len();
        let short = (count > most).then(|| FileCounts {
            files: count as u64,
            done: (0..count).filter(|i| t.file_complete(*i)).count() as u64,
            failed: t.rec.failed.len() as u64,
        });
        let files = t
            .manifest
            .files
            .iter()
            .take(most)
            .enumerate()
            .map(|(i, f)| {
                let accepted = t.rec.wants(i as u32)
                    || t.rec.status == Status::AwaitingDecision
                    || t.rec.status == Status::Offered;
                FileSummary {
                    index: i as u32,
                    path: f.path.clone(),
                    size: f.size,
                    root: data_encoding::HEXLOWER.encode(&f.root),
                    mime: f.mime.clone(),
                    mtime: f.mtime,
                    accepted,
                    bytes_done: t.file_bytes_done(i),
                    destination: if t.rec.role == Role::Receiver {
                        // It only has another name once it's there.
                        let there = t.file_complete(i).then(|| t.rec.finished[i].clone());
                        let there = there.flatten();
                        there.or_else(|| manifest::safe_join(&dest, &f.path).ok())
                    } else {
                        t.rec.sources.get(i).cloned()
                    },
                    complete: t.file_complete(i),
                    failed: t.rec.failed.get(&(i as u32)).cloned(),
                    waits: t.why_aside(i as u32),
                    priority: t.priority(i as u32),
                }
            })
            .collect();
        Some(TransferSummary {
            unheard: t.is_unheard(),
            id: t.shown(),
            as_of: events::now(),
            role: t.rec.role,
            peer: t.rec.peer,
            peer_name: st.names.shown(&t.rec.peer),
            peer_fingerprint: t.rec.peer.fingerprint(),
            peer_verified: peer.is_some_and(|p| p.verified),
            stranger: peer.is_none_or(PeerEntry::is_stranger),
            sas: PeerId::sas(&self.peer_id(), &t.rec.peer),
            status: t.shown_status(),
            paused_local: t.rec.paused_local,
            paused_remote: t.rec.paused_remote,
            remote_pause: if t.rec.paused_remote {
                t.rec.remote_pause
            } else {
                None
            },
            message: t.manifest.message.as_deref().map(manifest::shown_text),
            files,
            short,
            parts: t.parts(),
            bytes_total: t.bytes_total(),
            bytes_done: t.bytes_done(),
            dest_dir: (t.rec.role == Role::Receiver).then_some(dest),
            paths: st
                .sessions(&t.rec.peer)
                .iter()
                .map(|s| s.info.clone())
                .collect(),
            created_at: t.rec.created_at,
            paused_reason: t.rec.paused_reason.clone(),
            waiting_for_unmetered: t.held,
            allow_metered: t.rec.allow_metered,
            rate_limit: t.rec.rate_limit,
            checking: !t.checking.is_empty(),
            checking_progress: t.hashing(),
            preparing: None,
            shared: t.sent_together(),
        })
    }

    /// A send still being prepared (or that stopped while it was).
    fn prep_summary(&self, st: &State, id: &TransferId, p: &Prep, most: usize) -> TransferSummary {
        let peer_id = p.pending.peer;
        let peer = st.peers.get(&peer_id);
        let bytes_total = p.files.iter().map(|f| f.2).sum();
        TransferSummary {
            unheard: true,
            id: *id,
            as_of: events::now(),
            role: Role::Sender,
            peer: peer_id,
            peer_name: st.names.shown(&peer_id),
            peer_fingerprint: peer_id.fingerprint(),
            peer_verified: peer.is_some_and(|p| p.verified),
            stranger: peer.is_none_or(PeerEntry::is_stranger),
            sas: PeerId::sas(&self.peer_id(), &peer_id),
            status: p.status.clone(),
            paused_local: p.waits.is_some(),
            paused_remote: false,
            remote_pause: None,
            message: p.pending.message.clone(),
            short: (p.files.len() > most).then(|| FileCounts {
                files: p.files.len() as u64,
                ..FileCounts::default()
            }),
            files: p
                .files
                .iter()
                .take(most)
                .enumerate()
                .map(|(i, (name, path, size))| FileSummary {
                    index: i as u32,
                    path: name.clone(),
                    size: *size,
                    root: String::new(),
                    mime: None,
                    mtime: None,
                    accepted: true,
                    bytes_done: 0,
                    destination: Some(path.clone()),
                    complete: false,
                    failed: None,
                    waits: None,
                    priority: FilePriority::Normal,
                })
                .collect(),
            parts: None,
            bytes_total,
            bytes_done: 0,
            dest_dir: None,
            paths: Vec::new(),
            created_at: p.pending.created_at,
            paused_reason: p.waits.as_ref().and_then(|wait| wait.why.clone()),
            waiting_for_unmetered: false,
            allow_metered: false,
            rate_limit: p.pending.rate_limit,
            checking: false,
            checking_progress: None,
            preparing: p.hashing(),
            shared: p.pending.share.as_ref().map(Shared::of),
        }
    }
}

/// The next message on a session. None: not a byte came for `idle`.
async fn next_message(
    rx: &mut dyn crypto::FrameReceiver,
    received: &AtomicU64,
    idle: Duration,
) -> Option<Result<Vec<u8>>> {
    let mut message = rx.recv();
    loop {
        let before = received.load(Ordering::Relaxed);
        match tokio::time::timeout(idle, &mut message).await {
            Ok(m) => return Some(m),
            Err(_) if received.load(Ordering::Relaxed) == before => return None,
            Err(_) => {}
        }
    }
}

/// `ch` once they said something on it, or an error if they don't.
async fn first_word(mut ch: SecureChannel, within: Duration) -> Result<SecureChannel> {
    struct Said(Option<Vec<u8>>, Box<dyn crypto::FrameReceiver>);
    #[async_trait::async_trait]
    impl crypto::FrameReceiver for Said {
        async fn recv(&mut self) -> Result<Vec<u8>> {
            match self.0.take() {
                Some(first) => Ok(first),
                None => self.1.recv().await,
            }
        }
    }
    let first = next_message(ch.rx.as_mut(), &ch.received, within).await;
    ch.rx = Box::new(Said(Some(first.ok_or(Error::Timeout)??), ch.rx));
    Ok(ch)
}

/// A chunk asked for: of which session, and when to ask again.
struct InFlight {
    at: Instant,
    until: Instant,
    /// When it should be here.
    due: Instant,
    /// How long it had been asked for by then, over other paths.
    waited: Duration,
    who: PeerId,
    sess: u64,
    len: u64,
}

/// How much of what a peer asked for may wait to be sent before we stop
/// listening to it. More than a device asks for at once (see [`MAX_ASKED`]),
/// or two that ask each other for a lot would both stop.
const MAX_DUE: usize = 4 << 20;
/// How many files of each transfer are in events and lists. With all of them, one
/// of many files would take megabytes each time.
const FIRST_FILES: usize = 100;
/// How many chunks are on their way for one transfer at most, however small.
const MAX_INFLIGHT: usize = 512;
/// How many chunks that can't be asked for are looked at each time, from the start
/// and from where that got to.
const LOOK: usize = 1 << 14;
/// Transfers that something is read of side by side for one connection. One that
/// takes longer isn't counted, but for so many.
const SERVES: usize = 4;
const SERVES_SLOW: usize = 32;
const SLOW: Duration = Duration::from_millis(100);
/// How much of hashes to ask a peer for at once, give or take a message.
const MAX_ASKED: usize = 2 << 20;

/// Where the messages of a session wait to be sent, in order.
#[derive(Clone)]
struct Ctl {
    queue: mpsc::UnboundedSender<(Msg, Option<Due>)>,
    /// How much of it is replies.
    due: watch::Sender<usize>,
}

/// A reply that isn't sent yet, and about how much memory it takes.
struct Due(watch::Sender<usize>, usize);

impl Drop for Due {
    fn drop(&mut self) {
        self.0.send_modify(|due| *due -= self.1);
    }
}

impl Ctl {
    fn new() -> (Self, mpsc::UnboundedReceiver<(Msg, Option<Due>)>) {
        let (queue, rx) = mpsc::unbounded_channel();
        let due = watch::Sender::new(0);
        (Self { queue, due }, rx)
    }

    fn send(&self, m: Msg) {
        let _ = self.queue.send((m, None));
    }

    /// Say something only because the peer said something. It could go on
    /// without ever reading that.
    fn reply(&self, m: Msg) {
        let size = 64
            + match &m {
                Msg::Hashes { hashes, .. } => size_of_val(&hashes[..]),
                Msg::ChunkMap { chunks, .. } => size_of_val(&chunks[..]),
                Msg::Signal { data } => data.len(),
                Msg::Shares {
                    what: crate::wire::Sharing::Has { ranges },
                    ..
                } => size_of_val(&ranges[..]),
                Msg::OfferReply {
                    reply: OfferReply::Accept { files },
                    ..
                } => size_of_val(&files[..]),
                _ => 0,
            };
        self.due.send_modify(|due| *due += size);
        let _ = self.queue.send((m, Some(Due(self.due.clone(), size))));
    }

    /// Wait until the peer has read most of its replies. False: for `idle`,
    /// it didn't read any.
    async fn caught_up(&self, idle: Duration) -> bool {
        let mut due = self.due.subscribe();
        while *due.borrow_and_update() > MAX_DUE {
            if tokio::time::timeout(idle, due.changed()).await.is_err() {
                return false;
            }
        }
        true
    }
}

#[derive(Clone)]
struct SessCtx {
    peer: PeerId,
    sid: u64,
    ctl: Ctl,
    asked: Arc<Asked>,
    /// What its Hello says it can do.
    feats: Arc<Feats>,
    probe_ack: Arc<AtomicU64>,
}

#[derive(Default)]
struct Feats {
    /// It came.
    hello: AtomicBool,
    /// [`FEATURE_0_3`].
    newer: AtomicBool,
    /// Its modules that change chunks, and what each says.
    changers: Mutex<HashMap<String, String>>,
}

impl Feats {
    fn said_hello(&self) -> bool {
        self.hello.load(Ordering::Relaxed)
    }
    fn is_newer(&self) -> bool {
        self.newer.load(Ordering::Relaxed)
    }
    /// A pause, with the reason if it's known by then that they can read it.
    fn pause(&self, why: PauseWhy) -> Control {
        match self.said_hello() {
            true => Control::PauseFor { why },
            false => Control::Pause,
        }
    }
}

/// First try for more paths to a connected device, then less often.
const WIDEN: Duration = Duration::from_secs(5);
/// How much later the second of the two devices first tries.
const WIDEN_SECOND: Duration = Duration::from_secs(4);
/// If it takes longer than this until everything is here, there may be more paths
/// than usual for a moment, to see which are the best.
const LONG: Duration = Duration::from_secs(30);
/// How long a new connection is waited for to carry their first word, before
/// others are tried as well.
const FIRST_WORD: Duration = Duration::from_secs(3);
/// How long a relay has to keep up a connection to be worth using again.
const LASTS: Duration = Duration::from_secs(30);
/// Why a session ends on which nothing came for too long.
const SILENCE: &str = "idle timeout";
/// How long a Bluetooth link stays after its last transfer.
const NEARBY_IDLE: Duration = Duration::from_secs(30);

/// The first up to `n` that `is` true for, as it is for all that follow.
fn first(n: u64, is: impl Fn(u64) -> bool) -> u64 {
    let (mut from, mut to) = (0, n);
    while from < to {
        let middle = from + (to - from) / 2;
        match is(middle) {
            true => to = middle,
            false => from = middle + 1,
        }
    }
    from
}

/// Add the one after these, unless they'd be more than `most` ranges.
fn add_chunk(ranges: &mut Vec<ChunkRange>, index: u64, most: usize) -> bool {
    let many = ranges.len();
    match ranges.last_mut() {
        Some(r) if r.start + r.count as u64 == index && r.count < u32::MAX => r.count += 1,
        _ if many < most => ranges.push(ChunkRange {
            start: index,
            count: 1,
        }),
        _ => return false,
    }
    true
}

/// Group confirmed chunks into Have messages (sorted runs, bounded size).
fn have_messages(id: TransferId, mut batch: Vec<(u32, u64)>) -> Vec<Msg> {
    batch.sort_unstable();
    batch.dedup();
    let mut out: Vec<Msg> = Vec::new();
    for (file, index) in batch {
        if let Some(Msg::Have {
            file: f, ranges, ..
        }) = out.last_mut()
        {
            if *f == file && add_chunk(ranges, index, MAX_RANGES) {
                continue;
            }
        }
        let mut ranges = Vec::new();
        add_chunk(&mut ranges, index, 1);
        out.push(Msg::Have { id, file, ranges });
    }
    out
}

/// What goes out for chunks that were asked for: they, with their size on the
/// wire, and what's said of others.
#[derive(Debug, Default)]
struct Served {
    said: Vec<Msg>,
    chunks: Option<(Msg, u64)>,
}

impl Served {
    /// Said once, not for each chunk that was asked for.
    fn lost(&mut self, said: Msg, req: &ServeReq, asked: &Asked) {
        asked.withdraw(|other| (other.id, other.file) == (req.id, req.file));
        if !self.said.contains(&said) {
            self.said.push(said);
        }
    }
}

/// A chunk that was asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct ServeReq {
    id: TransferId,
    file: u32,
    index: u64,
}

// ---------------------------------------------------------------------------
// Per-transfer state machine
// ---------------------------------------------------------------------------

/// Files that are all here are finished once there are so many of them.
const FINISH_TOGETHER: usize = if cfg!(test) { 2 } else { 64 };

/// How many are open until then: some systems allow no more than 256.
const OPEN_TOGETHER: usize = if cfg!(test) { 1 } else { 64 };

/// How many are made safe at once.
const SAFE_TOGETHER: usize = if cfg!(test) { 2 } else { 4096 };

/// What the peer is told of a file whose hashes aren't there any more.
const LOST: &str = "What's in it was lost. Send it again.";

/// How many chunks may be wrong before it's no use asking again: they're
/// checked before they're sent, so none should be.
const MAX_BAD: u32 = if cfg!(test) { 2 } else { 8 };

/// What says that it's 0.2 doesn't say what's newer.
#[cfg(test)]
const OLD: &str = "0.2";

#[cfg(test)]
type Apart = Box<dyn FnOnce(&Node) + Send>;
/// By session, how many chunks are on their way, and their bytes.
type Load = HashMap<u64, (usize, u64)>;

/// So much is taken of the limits before something is read to be sent, until it's
/// known how much it is or one of these is gone: what comes next waits for it, also
/// over another path.
#[derive(Clone)]
struct Held {
    node: Node,
    peer: PeerId,
    id: TransferId,
    since: Instant,
    over: Arc<std::sync::atomic::AtomicBool>,
}

impl Held {
    const SIZE: i64 = manifest::MAX_CHUNK_SIZE as i64;

    fn new(node: &Node, peer: PeerId, id: TransferId) -> Self {
        node.upload_wait(peer, &id, Self::SIZE);
        Self {
            node: node.clone(),
            peer,
            id,
            since: Instant::now(),
            over: Arc::default(),
        }
    }

    fn over(&self) {
        if !self.over.swap(true, Ordering::SeqCst) {
            self.node.upload_wait(self.peer, &self.id, -Self::SIZE);
        }
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.over();
    }
}

/// What may be asked of a device, besides what the paths to it have room for.
#[derive(Clone)]
struct Allow {
    /// Of lists of chunks, in bytes.
    lists: usize,
    /// And of the chunks of one transfer.
    bytes: u64,
}

#[cfg(test)]
impl Allow {
    const MOST: Self = Self {
        lists: usize::MAX,
        bytes: u64::MAX / 2,
    };
}

struct RecvFile {
    /// As much of the list of its chunks as came so far, and how many bytes of
    /// the file that is.
    partial: Vec<(u32, Hash)>,
    listed: u64,
    bitmap: Bitmap,
    noted: OnceLock<Arc<Noted>>,
    handle: Option<Arc<Staged>>,
    /// Chunks that are here, but may not stay (see [`staged`]).
    fresh: Vec<u64>,
    /// How much came since that was last saved.
    came: u64,
    /// Some of them were written before it was closed.
    again: bool,
    /// What says if one of these is lost.
    volume: Option<Arc<Volume>>,
    /// How often chunks that were here were lost.
    lost: u32,
    /// Since when some of it may have to be saved.
    since: Instant,
}

impl RecvFile {
    fn close(&mut self) -> Option<Arc<Staged>> {
        self.again |= !self.fresh.is_empty();
        self.volume = None;
        self.handle.take()
    }

    /// Of what does it say if some of what's new is lost?
    fn volume(&self) -> Option<Arc<Volume>> {
        let Some(handle) = &self.handle else {
            return self.volume.clone();
        };
        let known = |v: &Arc<Volume>| {
            let old = self.volume.as_ref();
            old.map_or(!self.again, |old| Arc::ptr_eq(old, v))
        };
        handle.volume().filter(known)
    }

    /// Not open any more, but all of it is about to be safe.
    fn rest(&mut self) {
        let volume = self.volume();
        self.close();
        self.volume = volume;
    }

    /// Some of what was new is safe now, or lost.
    fn settled(&mut self) {
        if self.fresh.is_empty() {
            self.again = false;
            self.volume = None;
        }
    }

    /// Enough came to save which chunks are here. With millions of them that's a
    /// lot to write each time, and little of what comes until the next.
    fn is_much(&self, every: u64) -> bool {
        self.came >= every.max(256 * self.bitmap.len() / 8)
    }
}

struct Transfer {
    rec: TransferRecord,
    manifest: Manifest,
    signed: SignedManifest,
    digest: Hash,
    /// What each file is cut into, as far as it's known. The sender reads it
    /// when it's needed.
    chunks: Vec<Option<Arc<Chunks>>>,
    /// Receiver: per-file progress (index-aligned with manifest files).
    files: Vec<Option<RecvFile>>,
    /// Sender: chunks sent so far, per file (in memory; for progress).
    sent: Vec<Option<Bitmap>>,
    /// Sender: how compression has been going, per file.
    zstats: Vec<ZStats>,
    /// Sender: what changes its chunks, once that's agreed on.
    chain: Option<Vec<Arc<dyn Changer>>>,
    /// How often that had to be agreed on anew, and whether it is right now.
    anew: u64,
    agreeing: bool,
    /// Receiver: the changers that were told of it.
    begun: HashSet<String>,
    /// Receiver: one of them is being told.
    begins: Arc<tokio::sync::Mutex<()>>,
    /// Receiver: chunks that weren't what was offered.
    bad: u32,
    /// Files that are all here, and wait to be finished together.
    ready: usize,
    /// When that was done last.
    finished_at: Option<Instant>,
    /// Files that failed since that was last saved and told.
    unsettled: BTreeMap<u32, String>,
    /// Receiver: files that can't be saved.
    aside: aside::Aside,
    settled_at: Option<Instant>,
    /// Receiver: the files [`to_get`](Self::to_get), as long as that's what
    /// they are. Asking for each chunk would take long with many.
    open: Option<Vec<u32>>,
    /// Receiver: files whose hashes came. Someone here may have their chunks.
    seek: BTreeSet<u32>,
    /// Receiver: chunks someone here has, being read. All of a file's until
    /// it's known which.
    kept: HashSet<(u32, u64)>,
    /// Bytes of chunk data on the wire, and the same chunks uncompressed.
    wire_bytes: u64,
    raw_bytes: u64,
    /// Sender: chunks the receiver confirmed (Have), per file.
    acked: Vec<Option<Bitmap>>,
    /// Sender: the receiver sends Have, so `acked` is the real progress.
    peer_acks: bool,
    /// Receiver: verified chunks not yet confirmed to the sender.
    unreported: Vec<(u32, u64)>,
    /// Receiver: where a verified copy of each chunk hash is stored.
    have_at: HashMap<Hash, (u32, u64)>,
    /// Receiver: where `pump` got to, which looks at so many at a time.
    far: Option<(u32, u64)>,
    /// How many chunks that took.
    #[cfg(test)]
    looked: u64,
    /// Receiver: chunks to copy from an identical one, found by `pump`.
    copies: Vec<(u32, u64, u32, u64)>,
    /// Receiver: when it last asked for chunks, and how much that was in all
    /// while there was a limit for all downloads.
    turn: Option<Instant>,
    had: u64,
    /// Receiver: chunks filled by copying, per file, and their bytes.
    deduped: Vec<Option<Bitmap>>,
    dedup_bytes: u64,
    /// It couldn't be looked for what it waits for: next time then, not only when
    /// all others are due.
    look_next: bool,
    /// Receiver: chunks that were asked for, until they come.
    inflight: OnTheWay,
    /// What was asked for last didn't come. If there's a limit, one chunk at a time
    /// is enough until something does.
    stalls: bool,
    /// Receiver: chunks that are being written, or wait for that.
    writing: HashSet<(u32, u64)>,
    line: Line,
    /// When hashes were asked for, on which session, and how much that is.
    hash_inflight: HashMap<u32, (Instant, u64, usize)>,
    /// Sessions that let a list of chunks wait, since the last one came. Lists
    /// are asked for where that was the least often.
    late_lists: Vec<u64>,
    last_progress: Option<Instant>,
    /// More is there by now than was said then.
    untold: bool,
    /// Others wait by now than the apps know of: the next tick tells them.
    others_wait: bool,
    /// After a local pause or resume, when to repeat our pause state. A
    /// Pause and a later Resume can be reordered across two sessions, or the
    /// Resume lost on a session that died, leaving the peer paused while the
    /// new session stays healthy; repeating the latest state heals that.
    pause_reassert: Option<Instant>,
    /// This transfer's own speed limit bucket.
    bucket: Bucket,
    /// Held back by the node (metered network), apart from any user pause.
    held: bool,
    /// Receiver: files whose stored chunks are being re-checked after a
    /// restart; they are not finalised until that is done.
    checking: HashSet<u32>,
    /// Receiver: what of them can't be read isn't there, says the user, who
    /// was told of it.
    /// Sender: its user doesn't want to wait for what can't be read of the next
    /// part.
    anyway: bool,
    told_unread: bool,
    /// Sender: what isn't there, as its user was told, and whether they want to
    /// go on without what's in it. An empty one stands for all single files
    /// that an older device can't wait for.
    away: BTreeMap<PathBuf, bool>,
    /// Sender: one that it's paused for, and which chunk.
    /// Receiver: what a move to another disk may have left when it was cut
    /// short.
    cut: Vec<PathBuf>,
    /// How far that check has got: (progress, bytes to check, files to check).
    check_progress: Option<(Arc<manifest::HashProgress>, u64, u32)>,
    /// Sender: it's being sent once more, as a new one.
    again: bool,
    /// Sender: finds the files of the next part.
    walk: Option<manifest::Sources>,
    /// Sender: when to prepare the next part again.
    later: Option<parts::Later>,
    /// Sender: the folder all files are in, once that's asked for.
    place: Option<PathBuf>,
    /// Receiver: modules are being told what came, and how often they were.
    handing: bool,
    handed: u8,
    /// Receiver: files of which more is here than was saved.
    unsaved: BTreeSet<u32>,
    /// Receiver: which chunks are here is being saved.
    keeping: bool,
    /// Receiver: files are being finished.
    finishing: bool,
    /// Receiver: some are on their way to their place.
    moving: Vec<u32>,
    folder: Folder,
    /// Receiver: what was wrong with it wasn't cured by looking at what's there
    /// and opening it again.
    tried: bool,
    /// Receiver: its user wants to go on, and it's being looked at whether that's
    /// possible.
    resumes: bool,
    /// Receiver: for those who write what came of it.
    staging: Arc<Staging>,
    /// Receiver: chunks are being copied from identical ones.
    copying: bool,
    /// What's saved of it isn't what's so.
    stale: bool,
    /// When to try that again.
    save_at: Option<Instant>,
    /// Others are sent the same.
    swarm: Option<Box<Swarm>>,
}

/// Whether what was received so far is there, in a folder of its own.
#[derive(Clone, Debug, Default, PartialEq)]
enum Folder {
    #[default]
    There,
    /// Nobody has looked since the start, and whatever was wrong then may be
    /// over.
    New,
    /// Something's wrong with it, and it has to be looked at. This is what it
    /// was.
    Unknown(String),
    /// The user knows that it isn't, and wants to go on without it.
    Without,
}

/// What a paused transfer waits for.
enum Missing {
    /// Where it's received.
    Folder,
    /// A file to send, if it isn't known which. Or it's about others.
    Any(Lost),
    These(Vec<Lost>),
    /// One that was picked, while it's prepared.
    Picked(PathBuf, PendingSend),
}

/// A file to send, how long it was, and one of its chunks.
type Lost = (PathBuf, u64, Option<(u64, u32, Hash)>);

/// A file to check: of which transfer, which one, where it is, and its chunks
/// that should be there.
struct Check {
    id: TransferId,
    file: u32,
    at: PathBuf,
    chunks: Vec<Span>,
    /// It's only for this. If that's something else by now, it's no longer
    /// needed.
    with: Arc<manifest::HashProgress>,
    /// What can't be read isn't there: its user said so.
    anyway: bool,
}

impl std::fmt::Debug for Check {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let (n, with) = (self.chunks.len(), Arc::as_ptr(&self.with));
        write!(
            f,
            "{n} of {} {} for {with:?} {}",
            self.file, self.anyway, self.id
        )
    }
}

/// A chunk to be written.
struct Write {
    file: u32,
    what: Span,
    to: Arc<Staged>,
    /// It didn't have to be sent.
    copied: bool,
}

impl Write {
    fn run(&self, data: &[u8]) -> Result<()> {
        let Span { index, at, len, .. } = self.what;
        if data.len() != len as usize || manifest::chunk_hash(data) != self.what.hash {
            let file = self.file;
            return Err(Error::Integrity(format!(
                "chunk {index} of file {file} failed verification; re-requesting"
            )));
        }
        Ok(self.to.write(data, at)?)
    }
}

impl std::fmt::Debug for Write {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let (at, copied) = (Arc::as_ptr(&self.to), self.copied);
        write!(
            f,
            "chunk {} of {} {at:?} {copied}",
            self.what.index, self.file
        )
    }
}

/// What [`Node::apart`] works with. In words it says what's done, for tests.
trait Work: std::fmt::Debug + Send + 'static {}

impl<T: std::fmt::Debug + Send + 'static> Work for T {}

/// What became of a chunk, if it was wanted.
type Wrote = Result<Option<(Write, Result<()>)>>;

/// A file on its way to its place.
#[derive(Debug)]
struct Move {
    file: u32,
    from: PathBuf,
    to: Spot,
    mode: Option<u32>,
    mtime: Option<i64>,
}

/// What became of that: whether nothing else was there.
type Moved = (u32, Spot, std::io::Result<bool>);

/// What came of making chunks safe.
#[derive(Default)]
struct Secured {
    /// Files of which all is here, for good.
    whole: Vec<u32>,
    /// Some have to be sent again.
    lost: bool,
    stop: Option<Stop>,
}

/// It can't go on.
#[derive(Debug)]
enum Stop {
    /// For this reason.
    Pause(String),
    /// Before that's settled: see [`Node::look_for`].
    Look,
    /// This couldn't be noted of a file.
    State(u32, Error),
}

/// Adaptive compression for one file: a file that keeps failing to shrink
/// (already compressed, encrypted, random) is only probed now and then.
#[derive(Default)]
struct ZStats {
    misses: u8,
    tries: u64,
}

impl ZStats {
    fn note(&mut self, compressed: Option<bool>) {
        self.tries += 1;
        match compressed {
            Some(true) => self.misses = 0,
            Some(false) => self.misses = self.misses.saturating_add(1),
            None => {}
        }
    }
}

#[derive(Default)]
struct ChunkOutcome {
    files_completed: Vec<(u32, PathBuf)>,
    transfer_completed: bool,
    /// Nothing of it could be received.
    failed: bool,
    /// As in [`Transfer::more`].
    progress: Option<(u64, u64)>,
    /// Received data can't be stored right now.
    stop: Option<Stop>,
    /// It's time to save which chunks are here.
    keep: bool,
    /// There are files to finish.
    finish: bool,
}

impl ChunkOutcome {
    /// What came of another chunk, too.
    fn and(&mut self, other: Self) {
        self.files_completed.extend(other.files_completed);
        self.transfer_completed |= other.transfer_completed;
        self.failed |= other.failed;
        self.progress = other.progress.or(self.progress);
        self.stop = other.stop.or(self.stop.take());
        self.keep |= other.keep;
        self.finish |= other.finish;
    }
}

fn different(path: &Path) -> String {
    let name = path.file_name().unwrap_or(path.as_os_str());
    format!("{} isn't what it was", name.to_string_lossy())
}

/// It was only there to be sent, see [`NodeConfig::picked`].
fn pick_again(path: &Path) -> String {
    let name = path.file_name().unwrap_or(path.as_os_str());
    let name = name.to_string_lossy();
    format!("{name} isn't there any more. Pick it again to send it.")
}

/// A source file edited after it was offered can't be sent as offered.
fn changed(path: &Path) -> String {
    let name = path.file_name().unwrap_or(path.as_os_str());
    let name = name.to_string_lossy();
    format!("{name} was changed on the sending device after it was offered, so it can't be sent as offered. Send it again to share the new version.")
}

/// What to tell the user when received data can't be written: which file,
/// which folder, what went wrong and what to do about it.
fn describe_write_error(e: &Error, file: &str, dir: &Path, doing: &str) -> String {
    let dir = dir.display();
    match e {
        Error::Io(io) if fsio::is_storage_full(io) => {
            format!("Not enough free space in {dir} to save \"{file}\". Paused: free up some space, then resume.")
        }
        Error::Io(io)
            if io.kind() == std::io::ErrorKind::PermissionDenied
                || io.kind() == std::io::ErrorKind::ReadOnlyFilesystem =>
        {
            format!("FileShare isn't allowed to write to {dir} (to save \"{file}\"). Paused: allow access, then resume.")
        }
        Error::Io(io) if io.kind() == std::io::ErrorKind::NotFound => {
            format!("What had arrived of \"{file}\" keeps disappearing from {dir}. Paused: resume to get it once more.")
        }
        Error::Io(io) => {
            format!("Couldn't {doing} {dir} for \"{file}\": {io}. Paused: resume to try again.")
        }
        other => {
            format!("Couldn't {doing} {dir} for \"{file}\": {other}. Paused: resume to try again.")
        }
    }
}

/// Instead of the size of a list that was asked for: it's here, and being saved.
const KEPT: usize = 0;

fn not_its_list() -> Error {
    Error::Integrity("the list of chunks isn't the one that was signed".into())
}

/// What to say to ask each path for these chunks.
fn requests(id: TransferId, asks: &[Vec<(u32, u64)>]) -> Vec<(usize, Msg)> {
    let mut out = Vec::new();
    for (si, chunks) in asks.iter().enumerate() {
        for batch in chunks.chunks(8) {
            // In this order, which is that on the other one's disk.
            let mut by_file: Vec<(u32, Vec<ChunkRange>)> = Vec::new();
            for &(f, idx) in batch {
                if by_file.last().is_none_or(|(last, _)| *last != f) {
                    by_file.push((f, Vec::new()));
                }
                add_chunk(&mut by_file.last_mut().unwrap().1, idx, usize::MAX);
            }
            for (file, ranges) in by_file {
                out.push((si, Msg::Request { id, file, ranges }));
            }
        }
    }
    out
}

/// Whether that can be read: a folder too, as far as that is known without
/// reading all of it.
fn reads(path: &Path) -> std::io::Result<()> {
    match path.is_dir() {
        true => std::fs::read_dir(path).map(drop),
        false => manifest::open(path).map(drop),
    }
}

/// Whether there's a file, or something in the folder.
fn holds(path: &Path) -> bool {
    std::fs::read_dir(path).map_or(true, |mut all| all.next().is_some())
}

/// Whether it's there, and what was offered.
fn is_back((path, size, chunk): &Lost) -> std::io::Result<bool> {
    reads(path)?;
    if std::fs::metadata(path)?.len() != *size {
        return Ok(false);
    }
    let Some((off, len, hash)) = chunk else {
        return Ok(true);
    };
    let mut buf = vec![0; *len as usize];
    read_source(path, &mut buf, *off)?;
    Ok(manifest::chunk_hash(&buf) == *hash)
}

/// Ask a disk that may take its time, without holding up others.
fn waiting<R>(what: impl FnOnce() -> R) -> R {
    use tokio::runtime::{Handle, RuntimeFlavor};
    match Handle::try_current().map(|h| h.runtime_flavor()) {
        Ok(RuntimeFlavor::MultiThread) => tokio::task::block_in_place(what),
        _ => what(),
    }
}

fn read_source(path: &Path, buf: &mut [u8], off: u64) -> std::io::Result<()> {
    #[cfg(all(test, target_os = "linux"))]
    disk::answers(path);
    fsio::read_at(&manifest::open(path)?, buf, off)?;
    meter().add(Io::DiskRead, buf.len());
    Ok(())
}

impl Transfer {
    fn new(
        rec: TransferRecord,
        manifest: Manifest,
        signed: SignedManifest,
        drives: &Drives,
    ) -> Self {
        let n = manifest.files.len();
        let staging = Staging::on(&drives.only(&rec.drives));
        let swarm = manifest.recipient.and_then(|me| Swarm::new(&manifest, me));
        Self {
            digest: signed.digest(),
            rec,
            manifest,
            signed,
            chunks: vec![None; n],
            files: (0..n).map(|_| None).collect(),
            sent: (0..n).map(|_| None).collect(),
            zstats: (0..n).map(|_| ZStats::default()).collect(),
            chain: None,
            anew: 0,
            agreeing: false,
            begun: HashSet::new(),
            begins: Arc::default(),
            bad: 0,
            ready: 0,
            finished_at: None,
            unsettled: BTreeMap::new(),
            aside: Default::default(),
            settled_at: None,
            seek: BTreeSet::new(),
            kept: HashSet::new(),
            wire_bytes: 0,
            raw_bytes: 0,
            acked: (0..n).map(|_| None).collect(),
            peer_acks: false,
            unreported: Vec::new(),
            have_at: HashMap::new(),
            far: None,
            #[cfg(test)]
            looked: 0,
            copies: Vec::new(),
            deduped: (0..n).map(|_| None).collect(),
            dedup_bytes: 0,
            inflight: OnTheWay::default(),
            stalls: false,
            writing: HashSet::new(),
            line: Line::default(),
            look_next: false,
            hash_inflight: HashMap::new(),
            late_lists: Vec::new(),
            pause_reassert: None,
            open: None,
            last_progress: None,
            untold: false,
            others_wait: false,
            bucket: Bucket::default(),
            held: false,
            checking: HashSet::new(),
            check_progress: None,
            again: false,
            walk: None,
            later: None,
            place: None,
            handing: false,
            handed: 0,
            unsaved: BTreeSet::new(),
            turn: None,
            had: 0,
            keeping: false,
            finishing: false,
            moving: Vec::new(),
            folder: Folder::default(),
            anyway: false,
            away: BTreeMap::new(),
            told_unread: false,
            cut: Vec::new(),
            save_at: None,
            tried: false,
            resumes: false,
            staging,
            copying: false,
            stale: false,
            swarm,
        }
    }

    fn restore(
        rec: TransferRecord,
        signed: SignedManifest,
        store: &dyn StateStore,
        me: &PeerId,
        drives: &Drives,
    ) -> Result<Self> {
        let m = signed.verify()?;
        if rec.owner(&m).is_some_and(|owner| owner != *me) {
            return Err(Error::Auth("it's another identity's".into()));
        }
        if m.transfer_id != rec.id {
            return Err(Error::Integrity("record/manifest id mismatch".into()));
        }
        let mut t = Self::new(rec, m, signed, drives);
        if t.rec.drives.is_empty() && !t.rec.status.is_final() {
            // Older versions didn't note them.
            let at = match t.rec.role {
                Role::Receiver => t.rec.dest_dir.clone().unwrap_or_default(),
                Role::Sender => t.place().to_owned(),
            };
            drives.note(&at);
            t.is_on(drives.only(&drives.of(&at)));
        }
        // What its user was told, and may answer now.
        match &t.rec.away {
            Some(at) => _ = t.away.insert(at.clone(), false),
            None => {
                let unread = t.rec.lost.iter();
                t.aside.unread = unread.map(|(f, i)| (*f, (*i, String::new()))).collect();
                t.aside.told = t.aside.unread.keys().copied().collect();
            }
        }
        // Older versions took one part for all of it.
        let more = t.manifest.part.as_ref().is_some_and(|p| p.last.is_none());
        if more && t.rec.role == Role::Receiver && t.rec.status == Status::Completed {
            t.rec.status = Status::PartDone;
        }
        if t.rec.role == Role::Receiver && !t.rec.accepted.is_empty() {
            let going = t.staging_dir().filter(|_| t.rec.status == Status::Active);
            if let Some(staging) = going {
                let drives = t.staging.drives.clone();
                let mut found = Found::at(&drives, (&staging, t.nth()), None);
                if t.rec.staged.is_none() && t.to_get().is_empty() {
                    // Version 0.2 deletes it, and only then notes that all is there.
                    found.folder |= t.rec.finished.iter().flatten().any(|at| at.exists());
                }
                t.find(&found, store);
                if let (Some(_), Folder::There) = (&t.rec.paused_reason, &t.folder) {
                    t.folder = Folder::New;
                    t.checking.clear();
                } else if t.folder != Folder::There && !t.rec.paused_local {
                    t.rec.paused_local = true;
                    t.rec.paused_reason = Some(t.is_away());
                }
            } else if !t.rec.status.is_final() {
                t.init_receiver(Some(store), None);
                t.checking.clear();
                if matches!(t.rec.status, Status::Failed { .. }) {
                    t.folder = Folder::New;
                }
            }
        }
        Ok(t)
    }

    /// From now on it waits for these.
    fn is_on(&mut self, drives: Arc<Drives>) {
        self.rec.drives = drives.waited();
        self.staging = Staging::on(&drives);
    }

    fn staging_dir(&self) -> Option<PathBuf> {
        self.rec
            .dest_dir
            .as_ref()
            .map(|d| d.join(format!(".fileshare-{}", self.shown())))
    }

    /// The chunk there, once it's known what it is.
    fn span(&self, fi: usize, index: u64) -> Option<Span> {
        let (at, len, hash) = self.chunk(fi, index)?;
        Some(Span {
            index,
            at,
            len,
            hash,
        })
    }

    /// Which part of a very large transfer it is.
    fn nth(&self) -> u32 {
        self.manifest.part.as_ref().map_or(0, |p| p.nth)
    }

    fn part_path(&self, f: u32) -> Option<PathBuf> {
        let name = staged::part_name(self.nth(), f);
        self.staging_dir().map(|d| d.join(name))
    }

    /// Nothing is to be done about it any more.
    fn is_over(&self) -> bool {
        let owes = self.rec.notify_pending || !self.rec.owed.is_empty() || self.stale;
        self.rec.status.is_final() && !owes
    }

    /// Only what's shown of it is needed from here on.
    fn let_go(&mut self) {
        self.chunks = Vec::new();
        self.files = Vec::new();
        self.sent = Vec::new();
        self.acked = Vec::new();
        self.zstats = Vec::new();
        self.unreported = Vec::new();
        self.have_at = HashMap::new();
        self.inflight = OnTheWay::default();
        self.hash_inflight = HashMap::new();
        self.kept = HashSet::new();
        self.open = None;
        self.walk = None;
        self.alone();
        if self.dedup_bytes == 0 {
            self.deduped = Vec::new();
        }
    }

    fn file_chunk_count(&self, fi: usize) -> Option<u64> {
        self.chunks.get(fi)?.as_ref().map(|c| c.count())
    }

    /// Where a chunk of a file begins, how long it is, and its hash.
    fn chunk(&self, fi: usize, index: u64) -> Option<(u64, u32, Hash)> {
        self.chunks.get(fi)?.as_ref()?.get(index)
    }

    /// The chunks of a file as the offer says, or as they were saved, if they're
    /// right.
    fn saved(&self, file: u32, store: Option<&dyn StateStore>) -> Option<Arc<Chunks>> {
        let (fi, id) = (file as usize, &self.rec.id);
        if self.manifest.files.get(fi)?.is_unread() {
            return None;
        }
        let saved = || store?.load_chunks(id, file).ok()?;
        // Version 0.2 saved those of version 2 as hashes only.
        let old = || {
            let hashes = store?.load_hashes(id, file).ok()??;
            let equal = self.manifest.version == PROTOCOL_VERSION;
            let list = equal.then(|| self.manifest.equal(fi, 0, hashes));
            list?.map(Chunks::new)
        };
        let right = |c: &Chunks| self.manifest.is_list_of(fi, c);
        let known = self.manifest.known(fi);
        let saved = || saved().filter(right).or_else(|| old().filter(right));
        known.or_else(saved).map(Arc::new)
    }

    /// Sender: a chunk of a file, whose list may have to be read first.
    fn sends(&mut self, file: u32, index: u64, store: &dyn StateStore) -> Option<(u64, u32, Hash)> {
        self.chunks(file, store)?.get(index)
    }

    /// The same, but it's only looked for once.
    fn chunks(&mut self, file: u32, store: &dyn StateStore) -> Option<Arc<Chunks>> {
        let fi = file as usize;
        if self.chunks.get(fi)?.is_none() {
            self.chunks[fi] = self.saved(file, Some(store));
        }
        self.chunks[fi].clone()
    }

    /// Sender: the folder all of its files are in. Of different drives, there's
    /// none.
    fn place(&mut self) -> &Path {
        self.place.get_or_insert_with(|| {
            let all = &self.rec.sources;
            let mut dir = all
                .first()
                .and_then(|p| p.parent())
                .unwrap_or(Path::new(""));
            for p in all {
                while !p.starts_with(dir) {
                    dir = dir.parent().unwrap_or(Path::new(""));
                }
            }
            dir.to_owned()
        })
    }

    /// Receiver: go on from what's there of it, after a restart or once its
    /// drive is back.
    fn find(&mut self, found: &Found, store: &dyn StateStore) {
        // A file recorded as finished whose move into place never happened
        // (a crash in between) is still where it was, whatever else is at its
        // place by now. That's put right on disk too, before it can go.
        let mut again = false;
        for &f in &found.parts {
            let here = self.part_path(f).unwrap_or_default();
            let at = self.rec.finished.get_mut(f as usize);
            if let Some(at) = at.and_then(|at| at.take()) {
                self.cut.push(fsio::near(&here, &at));
                again = true;
            }
        }
        if again {
            self.touch(store);
        }
        self.uncheck();
        self.stops();
        self.writing.clear();
        self.init_receiver(Some(store), Some(found));
        self.staging.made.store(found.folder, Ordering::SeqCst);
        self.is_staged();
        self.folder = Folder::There;
        if self.is_gone(found) {
            self.checking.clear();
            self.folder = Folder::Unknown(self.is_away());
        }
    }

    /// Receiver: something of it was there, and more is to come, but where that
    /// was isn't.
    fn is_gone(&self, found: &Found) -> bool {
        let here = |f: &u32| {
            let rf = self.files.get(*f as usize).and_then(|rf| rf.as_ref());
            rf.is_some_and(|rf| rf.bitmap.count() > 0)
        };
        // It's there until all is in its place, and that's noted.
        let placed = self.rec.finished.iter().any(|at| at.is_some());
        let some = placed || self.rec.staged == Some(true) || self.to_get().iter().any(here);
        some && !found.folder || self.rec.there && !found.within
    }

    /// Receiver: note whether there's a folder of its own to be deleted.
    fn is_staged(&mut self) {
        if self.staging.made.load(Ordering::SeqCst) {
            self.rec.staged = Some(true);
            self.rec.there = true;
        }
    }

    /// Receiver: where files are that have got their place, if it matters
    /// whether they're still there.
    fn placed(&self) -> Option<Vec<(u32, PathBuf)>> {
        let placed = (0..).zip(&self.rec.finished);
        let placed = placed.filter_map(|(f, at)| Some((f, at.clone()?)));
        (self.folder == Folder::Without).then(|| placed.collect())
    }

    /// Receiver: files that aren't all here, as they are now. Not those that
    /// weren't checked, unless they're as they were when they were `closed`.
    fn partial(&self, closed: &HashMap<(TransferId, u32), Stamp>) -> Vec<Partial> {
        let id = self.rec.id;
        if self.rec.role != Role::Receiver || self.rec.status.is_final() {
            return Vec::new();
        }
        let away = self.folder != Folder::There;
        let (sure, unsure): (Vec<u32>, Vec<u32>) =
            (self.rec.accepted.iter()).partition(|f| !away && !self.checking.contains(f));
        let unsure = unsure.into_iter();
        let as_before = unsure.filter_map(|f| Some((id, f, *closed.get(&(id, f))?)));
        let here = |f: &u32| {
            let rf = self.files.get(*f as usize).and_then(|rf| rf.as_ref());
            let placed = self.rec.finished.get(*f as usize);
            placed.is_some_and(|at| at.is_none()) && rf.is_some_and(|rf| rf.bitmap.count() > 0)
        };
        let here = sure.into_iter().filter(here);
        let here: Vec<_> = here.filter_map(|f| Some((f, self.part_path(f)?))).collect();
        let now = fsio::at_once(&here, |(_, at)| Stamp::of(&std::fs::metadata(at).ok()?));
        let now = here.iter().zip(now);
        let now = now.filter_map(|((f, _), now)| Some((id, *f, now?)));
        now.chain(as_before).collect()
    }

    /// Whatever is being read again, it's no longer about that.
    fn uncheck(&mut self) {
        if let Some((with, ..)) = self.check_progress.take() {
            with.cancel.store(true, Ordering::Relaxed);
        }
    }

    /// Receiver: something was wrong with its folder, or it's paused because it
    /// isn't there. Now that this is what's there: whether to go on, or to pause
    /// for a reason, or nothing if it has to be looked at again.
    fn back(&mut self, found: Found, store: &dyn StateStore) -> Option<Result<(), String>> {
        let waits = self.rec.paused_local;
        let pauses = waits && self.rec.paused_reason.is_none() && !self.resumes;
        if self.rec.status != Status::Active || pauses {
            return None;
        }
        if self.is_busy() || self.folder == Folder::There {
            return None;
        }
        let (gone, away) = (self.is_gone(&found), self.is_away());
        let told = self.rec.paused_reason.as_ref() == Some(&away);
        let waits_for_it = told || self.resumes;
        let without = self.folder == Folder::Without;
        if without && !found.without {
            // Since then the user said that it's not to be waited for.
            return None;
        }
        if gone && !without {
            self.folder = Folder::Unknown(away.clone());
            self.resumes = false;
            return (!waits || !told).then_some(Err(away));
        }
        if let Folder::Unknown(why) = &self.folder {
            // Only its user can say whether that's over.
            if waits && !waits_for_it {
                return None;
            }
            if !waits && self.tried && *why != away {
                let why = why.clone();
                self.find(&found, store);
                return Some(Err(why));
            }
        }
        self.tried = !waits;
        if !gone {
            self.find(&found, store);
            return Some(Ok(()));
        }
        // All of it once more.
        for &f in &found.moved {
            self.rec.finished[f as usize] = None;
        }
        self.rec.there = false;
        self.rec.drives = self.staging.drives.waited();
        // All that came before was there too, and only this part comes again.
        if let Some(before) = self.rec.before.as_mut().filter(|_| !found.within) {
            before.failed = before.files;
        }
        let empty = Found {
            folder: true,
            within: true,
            ..Found::default()
        };
        self.find(&empty, store);
        self.staging.made.store(false, Ordering::SeqCst);
        // A new one may be made.
        self.rec.staged = None;
        self.touch(store);
        Some(Ok(()))
    }

    /// Receiver: some of it is being made safe, or put where it belongs.
    fn is_busy(&self) -> bool {
        self.keeping || self.finishing || !self.moving.is_empty() || self.copying
    }

    /// Why nothing can be saved while its folder is away.
    fn is_away(&self) -> String {
        let dir = self
            .rec
            .dest_dir
            .as_deref()
            .unwrap_or(Path::new(""))
            .display();
        let before = self.rec.before.as_ref().is_some_and(|b| b.files > 0);
        let resume = match before {
            true => "go on without it: the files before the current ones aren't sent again",
            false => "start over without it",
        };
        format!("What had arrived in {dir} isn't there right now (a removed drive?). Paused: it goes on by itself once that's back. Resume to {resume}.")
    }

    fn init_receiver(&mut self, store: Option<&dyn StateStore>, found: Option<&Found>) {
        self.open = None;
        self.have_at.clear();
        self.unreported.clear();
        self.unsaved.clear();
        self.deduped.fill(None);
        self.dedup_bytes = 0;
        let there = &self.staging.there;
        there.store(self.rec.there, Ordering::SeqCst);
        let made = &self.staging.made;
        made.store(self.rec.staged == Some(true), Ordering::SeqCst);
        for &f in &self.rec.accepted.clone() {
            let fi = f as usize;
            if self.rec.finished.get(fi).cloned().flatten().is_some() {
                continue;
            }
            let chunks = self.saved(f, store);
            let count = chunks.as_ref().map_or(0, |c| c.count());
            // Without a list nobody could check what's there now.
            let bitmap = chunks.as_ref().and_then(|_| {
                let saved = store?.load_bitmap(&self.rec.id, f, count);
                saved.ok().flatten()
            });
            // The staging file vanished (user deleted it?): start over.
            let there = |found: &Found| !found.folder || found.parts.contains(&f);
            let was = bitmap.is_some();
            let bitmap = bitmap.filter(|_| found.is_none_or(there));
            if was && bitmap.is_none() {
                self.unsaved.insert(f);
            }
            let bitmap = bitmap.unwrap_or_else(|| Bitmap::new(count));
            for (i, hash) in bitmap
                .ones()
                .filter_map(|i| Some((i, chunks.as_ref()?.hash(i)?)))
            {
                self.have_at.entry(hash).or_insert((f, i));
            }
            // Someone here may have them.
            if chunks.is_some() {
                self.seek.insert(f);
            }
            self.chunks[fi] = chunks;
            let was = self.files[fi].take();
            self.files[fi] = Some(RecvFile {
                partial: Vec::new(),
                listed: 0,
                bitmap,
                lost: was.as_ref().map_or(0, |rf| rf.lost + 1),
                noted: was.map(|rf| rf.noted).unwrap_or_default(),
                handle: None,
                fresh: Vec::new(),
                came: 0,
                again: false,
                volume: None,
                since: Instant::now(),
            });
        }
        if self.rec.finished.len() != self.manifest.files.len() {
            self.rec.finished.resize(self.manifest.files.len(), None);
        }
        // What was stored is checked again before its file is finalised (see
        // `Node::recheck`). Those that are, are no longer there.
        let files = (0..).zip(self.files.iter().zip(&self.rec.finished));
        let some = |rf: &Option<RecvFile>| rf.as_ref().is_some_and(|rf| rf.bitmap.count() > 0);
        let checks = files.filter(|(_, (rf, at))| at.is_none() && some(rf));
        self.checking = checks.map(|(f, _)| f).collect();
    }

    fn touch(&mut self, store: &dyn StateStore) {
        self.rec.updated_at = crate::store::now_secs();
        let _ = self.save_record(store);
    }

    /// If that isn't possible it's tried again with each tick.
    fn save_record(&mut self, store: &dyn StateStore) -> Result<()> {
        self.is_staged();
        let id = &self.rec.id;
        // Of a new one there's nothing yet.
        let new = self.stale.then(|| store.save_manifest(id, &self.signed));
        let saved = new.unwrap_or(Ok(()));
        let saved = saved.and_then(|()| store.save_transfer(&self.rec));
        if let Err(e) = &saved {
            if self.save_at.is_none() {
                tracing::warn!("persisting transfer {id}: {e}");
            }
        } else if let Some(part) = self.manifest.part.as_ref().filter(|_| self.stale) {
            // Not needed any more, now that this one is there.
            part.before().map(|before| store.delete_transfer(&before));
        }
        self.stale = saved.is_err();
        self.save_at = (self.stale).then(|| Instant::now() + Duration::from_secs(10));
        saved
    }

    /// They haven't said that the offer is there. They do at once, if it gets there.
    fn is_unheard(&self) -> bool {
        self.rec.status == Status::Offered && !self.rec.asked
    }

    /// Paused on this side: by the user, or held by the node.
    fn local_paused(&self) -> bool {
        self.rec.paused_local || self.held
    }

    /// Whether files are on the move, as far as both sides are concerned.
    fn is_moving(&self) -> bool {
        self.rec.status == Status::Active && !self.local_paused() && !self.rec.paused_remote
    }

    /// Why we hold this transfer, for the peer; None when we don't.
    fn pause_why(&self) -> Option<PauseWhy> {
        if self.rec.paused_local {
            Some(if self.rec.paused_reason.is_some() {
                PauseWhy::CantSave
            } else {
                PauseWhy::User
            })
        } else if self.held {
            Some(PauseWhy::Metered)
        } else {
            None
        }
    }

    /// Whether we hold it, and why, as far as the peer can read that.
    fn hold(&self, feats: &Feats) -> Msg {
        let why = match self.rec.status {
            Status::Failed { .. } => Some(PauseWhy::Failed),
            _ => self.pause_why(),
        };
        let control = why.map_or(Control::Resume, |why| feats.pause(why));
        let id = self.rec.id;
        Msg::Control { id, control }
    }

    /// Receiver: files that are wanted and not finished, the most wanted
    /// first, and otherwise in their order.
    fn to_get(&self) -> Vec<u32> {
        let all = self.rec.accepted.iter().copied().filter(|&f| {
            let finished = self.rec.finished.get(f as usize);
            finished.is_some_and(|at| at.is_none())
                && !self.given_up(f)
                && !self.aside.theirs.contains(&f)
                && self.priority(f) != FilePriority::Skip
        });
        let mut all: Vec<_> = all.collect();
        all.sort_by_key(|&f| std::cmp::Reverse(self.priority(f)));
        all
    }

    fn priority(&self, f: u32) -> FilePriority {
        self.rec.priority.get(&f).copied().unwrap_or_default()
    }

    fn wants_connection(&self) -> bool {
        let going = matches!(
            self.rec.status,
            Status::Offered | Status::Active | Status::PartDone
        );
        // Nobody waits for the next part for ever either.
        let lately = || crate::store::now_secs() < self.rec.updated_at + TELL_FOR;
        let waits = self.rec.role == Role::Receiver && self.rec.status == Status::PartDone;
        going && !self.local_paused() && (!waits || lately()) || self.rec.notify_pending && lately()
    }

    /// How it ended, for the peer, and the ping whose answer shows that it
    /// knows.
    fn told_ping(&self) -> u64 {
        told_ping(&self.rec.id, self.rec.status == Status::PartDone)
    }

    /// Receiver: all that's here, for a sender that may have been restarted.
    fn have(&self) -> Vec<Msg> {
        let mut out = Vec::new();
        let ours = self.rec.accepted.iter();
        for &f in ours.filter(|_| self.rec.role == Role::Receiver) {
            let whole = self.rec.finished[f as usize].is_some();
            let some = self.files[f as usize].as_ref().filter(|_| !whole);
            let some = some.into_iter().flat_map(|rf| rf.bitmap.runs());
            let runs: Vec<_> = whole
                .then_some((0, u32::MAX as u64))
                .into_iter()
                .chain(some)
                .collect();
            for some in runs.chunks(MAX_RANGES) {
                let range = |&(start, n): &(u64, u64)| ChunkRange {
                    start,
                    count: n.min(u32::MAX as u64) as u32,
                };
                out.push(Msg::Have {
                    id: self.rec.id,
                    file: f,
                    ranges: some.iter().map(range).collect(),
                });
            }
        }
        out
    }

    fn last_word(&self, feats: &Feats) -> Vec<Msg> {
        let id = self.rec.id;
        let Some(word) = self.reply_for_resent_offer() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if matches!(self.rec.status, Status::Completed | Status::PartDone) {
            // What it was: which files were wanted, and which are there. The
            // sender may have missed the first, and be wrong about the second:
            // a file may be gone by the time a chunk is asked for again.
            out.push(Msg::OfferReply {
                id,
                reply: OfferReply::Accept {
                    files: self.rec.accepted.clone(),
                },
            });
            if feats.said_hello() {
                out.extend(self.have());
            }
            out.extend(self.unplaced());
        }
        out.push(word);
        out.push(Msg::Ping {
            n: self.told_ping(),
        });
        out
    }

    fn on_session_up(&self) -> Vec<Msg> {
        let id = self.rec.id;
        let mut out = Vec::new();
        match (&self.rec.status, self.rec.role) {
            (Status::Offered, Role::Sender) => out.push(Msg::Offer {
                manifest: self.signed.clone(),
            }),
            // Or it would wait for ever, if there's no next part any more.
            (Status::Active, _) | (Status::PartDone, Role::Receiver) => out.push(Msg::Resume {
                id,
                role: self.rec.role,
                manifest_digest: self.digest,
                paused: self.local_paused(),
            }),
            (Status::AwaitingDecision, Role::Receiver) => out.push(Msg::OfferReply {
                id,
                reply: OfferReply::Pending,
            }),
            _ => {}
        }
        if self.rec.status == Status::Active && self.rec.role == Role::Receiver {
            // Re-affirm acceptance in case the sender never got it.
            out.push(Msg::OfferReply {
                id,
                reply: OfferReply::Accept {
                    files: self.rec.accepted.clone(),
                },
            });
        }
        out
    }

    fn reply_for_resent_offer(&self) -> Option<Msg> {
        let id = self.rec.id;
        Some(match &self.rec.status {
            Status::AwaitingDecision => Msg::OfferReply {
                id,
                reply: OfferReply::Pending,
            },
            Status::Active => Msg::OfferReply {
                id,
                reply: OfferReply::Accept {
                    files: self.rec.accepted.clone(),
                },
            },
            Status::Completed | Status::PartDone => Msg::Done { id },
            Status::Rejected { reason } => Msg::OfferReply {
                id,
                reply: OfferReply::Reject {
                    reason: reason.clone(),
                },
            },
            Status::Cancelled { reason, .. } => Msg::Control {
                id,
                control: Control::Cancel {
                    reason: reason.clone(),
                },
            },
            // Failed can still be retried: keep the transfer alive on the
            // sender (the caller also holds it there, saying why).
            Status::Failed { .. } if !self.rec.accepted.is_empty() => Msg::OfferReply {
                id,
                reply: OfferReply::Accept {
                    files: self.rec.accepted.clone(),
                },
            },
            Status::Failed { .. } | Status::Offered => return None,
        })
    }

    /// Whether it won't come any more, even if that isn't settled yet.
    fn given_up(&self, file: u32) -> bool {
        self.rec.failed.contains_key(&file)
            || self.unsettled.contains_key(&file)
            || self.aside.which.contains_key(&file)
    }

    /// Whether files that failed are settled at once.
    fn settles_now(&self) -> bool {
        let at = self.settled_at;
        at.is_none_or(|at| at.elapsed() >= Duration::from_secs(1))
    }

    /// What to say of a file that can't be sent, or whose hashes there are
    /// none of. Later, if it isn't settled yet.
    fn unlisted(&self, id: TransferId, file: u32) -> Option<Msg> {
        self.manifest.files.get(file as usize)?;
        if self.unsettled.contains_key(&file) {
            return None;
        }
        let reason = self.rec.failed.get(&file).cloned();
        let reason = reason.unwrap_or_else(|| LOST.into());
        Some(Msg::FileFailed { id, file, reason })
    }

    /// It's to be received, its hash is known, and it isn't there yet.
    fn misses(&self, file: u32, index: u64) -> bool {
        self.rec.role == Role::Receiver
            && self.rec.status == Status::Active
            && !self.given_up(file)
            && self.files.get(file as usize).is_some_and(|rf| {
                let rf = rf.as_ref();
                rf.is_some_and(|rf| index < rf.bitmap.len() && !rf.bitmap.get(index))
            })
    }

    /// More of what a file is cut into. In version 2 all chunks are equally long,
    /// and only their hashes are said. `full`: it has to be as long as it can be, if
    /// it isn't the last.
    fn on_page(
        &mut self,
        file: u32,
        start: u64,
        list: std::result::Result<Vec<(u32, Hash)>, Vec<Hash>>,
        full: bool,
    ) -> Result<Option<Chunks>> {
        let (fi, version) = (file as usize, self.manifest.version);
        let equal = version == PROTOCOL_VERSION;
        let going = self.rec.role == Role::Receiver && self.rec.status == Status::Active;
        if !going || list.is_err() != equal {
            return Ok(None);
        }
        let Some(Some(rf)) = self.files.get_mut(fi) else {
            return Ok(None);
        };
        if self.chunks[fi].is_some() || start != rf.partial.len() as u64 {
            return Ok(None); // not the page that's asked for now
        }
        if let Some((_, sess, _)) = self.hash_inflight.remove(&file) {
            self.late_lists.retain(|s| *s != sess);
        }
        let FileEntry { size, .. } = &self.manifest.files[fi];
        let list = match list {
            Ok(list) => Some(list),
            Err(hashes) => self.manifest.equal(fi, start, hashes),
        };
        let fits = |list: &Vec<(u32, Hash)>| {
            let lens = list.iter().map(|c| c.0);
            cdc::fits(version, *size, rf.listed, lens)
        };
        let list = list.filter(|list| !list.is_empty());
        let Some((listed, list)) = list.and_then(|list| Some((fits(&list)?, list))) else {
            (rf.partial, rf.listed) = Default::default();
            return Err(Error::Integrity("impossible list of chunks".into()));
        };
        let short = listed < *size && list.len() < MAX_HASHES_PER_MSG as usize;
        rf.listed = listed;
        rf.partial.extend(list);
        if full && short {
            return Err(Error::Integrity("too little of a list of chunks".into()));
        }
        if listed < *size {
            return Ok(None);
        }
        rf.listed = 0;
        Ok(Some(Chunks::new(std::mem::take(&mut rf.partial))))
    }

    /// That's what a file is made of, if it's right.
    fn listed(&mut self, file: u32, all: Option<Chunks>) {
        self.hash_inflight.remove(&file);
        let (fi, going) = (file as usize, self.rec.status == Status::Active);
        let rf = self.files.get_mut(fi).and_then(|rf| rf.as_mut());
        let (Some(rf), Some(all), true) = (rf, all, going) else {
            return;
        };
        if self.chunks[fi].is_none() {
            if let Some(s) = &mut self.swarm {
                s.lost_some();
            }
            rf.bitmap = Bitmap::new(all.count());
            self.chunks[fi] = Some(Arc::new(all));
            self.seek.insert(file);
        }
    }

    /// All pieces of a file at once, whatever was known of them so far.
    fn on_pieces(&mut self, file: u32, all: &Chunks, store: &dyn StateStore) -> Result<()> {
        if let Some(Some(rf)) = self.files.get_mut(file as usize) {
            (rf.partial, rf.listed) = Default::default();
        }
        let list = all.list();
        let equal = self.manifest.version == PROTOCOL_VERSION;
        let list = match equal {
            true => Err(list.iter().map(|c| c.1).collect()),
            false => Ok(list.to_vec()),
        };
        let Some(all) = self.on_page(file, 0, list, false)? else {
            return Ok(());
        };
        if !self.manifest.is_list_of(file as usize, &all) {
            return Err(not_its_list());
        }
        if all.count() > 1 {
            store.save_chunks(&self.rec.id, file, &all)?;
        }
        self.listed(file, Some(all));
        Ok(())
    }

    /// How much of it may be on its way. Of small chunks more can be, or each waits
    /// for the ones before it to come and go.
    fn ahead(&self, cfg: &NodeConfig) -> u64 {
        cfg.max_inflight as u64 * self.manifest.chunk_size as u64
    }

    /// Decide what to request next, highest priority files first, and from
    /// which path. Returns (session index, message) pairs. `byte_budget`
    /// caps the bytes requested (speed limits); what was asked for is added to
    /// `requested`.
    fn pump(
        &mut self,
        cfg: &NodeConfig,
        lanes: &mut [Lane],
        byte_budget: Option<u64>,
        room: &mut Allow,
        requested: &mut u64,
        (of, alone): (Option<&PeerId>, bool),
    ) -> Vec<(usize, Msg)> {
        let mut out = Vec::new();
        if self.rec.status != Status::Active
            || self.local_paused()
            || self.rec.paused_remote
            || self.folder != Folder::There
            || lanes.is_empty()
        {
            return out;
        }
        let whose = of.copied().unwrap_or(self.rec.peer);
        let shared = self.swarm.as_ref().map(|s| s.id);
        lanes.iter_mut().for_each(|l| l.careful = shared.is_some());
        #[cfg(test)]
        {
            self.looked = 0;
        }
        // What one of the others has can be far between: that's not looked for
        // each time something came from anyone.
        if of.is_some() && !paths::have_room(lanes) {
            return out;
        }
        // Nor what one of many can have from the same device, if the others keep
        // the paths to it busy and it's not still asking for lists.
        let waits = !self.inflight.is_empty() && self.hash_inflight.is_empty();
        if waits && paths::pick(lanes, 0, u64::MAX, false).is_none() {
            return out;
        }
        let id = of.and(shared).unwrap_or(self.rec.id);
        let equal = self.manifest.version == PROTOCOL_VERSION;
        let now = Instant::now();
        let mut wanted: Vec<(u32, u64, u64)> = Vec::new();
        // If many have to share what there's room for, that's all of its share.
        let most = self.ahead(cfg).min(self.load() + room.bytes);
        let here = |sess| shared.is_none() || lanes.iter().any(|l| l.sess == sess);
        let coming = self.inflight.values().filter(|c| here(c.sess));
        let ahead = coming.clone().map(|c| c.len).sum::<u64>() + self.line.here();
        let count = coming.count() + self.writing.len() + self.line.unpacked.len();
        let ahead = most.saturating_sub(ahead).min(room.bytes);
        let budget = MAX_INFLIGHT.max(cfg.max_inflight).saturating_sub(count);
        let mut asks: Vec<Vec<(u32, u64)>> = vec![Vec::new(); lanes.len()];
        // Not for every one that arrives: the next few make room too.
        if count > 0 && (ahead < most / 8 || budget < MAX_INFLIGHT / 8) {
            // Unless there's a path with nothing to do, and all of it was asked of
            // others: they may have become slow.
            if lanes.iter().any(|l| l.chunks == 0) && byte_budget != Some(0) {
                self.rescue(cfg, now, (whose, lanes), &mut asks);
            }
            return requests(id, &asks);
        }
        // Hashes already on their way: an identical chunk waits for that one
        // and is then copied locally (dedup) instead of fetched twice.
        let mut busy: HashSet<Hash> = if cfg.dedup {
            self.coming()
                .filter_map(|&(f, i)| self.chunk(f as usize, i).map(|c| c.2))
                .collect()
        } else {
            HashSet::new()
        };
        self.copies.clear();
        let order = self.open.take().unwrap_or_else(|| self.to_get());
        let mut bytes = 0u64;
        let over = |bytes: u64| bytes >= byte_budget.map_or(ahead, |b| b.min(ahead));
        // Of much that's the same, most can't be asked for: it's copied. That it
        // doesn't go through all of it each time, it looks at some from the start,
        // and at some more from where it got to the last time.
        let (mut far, mut looked) = (self.far(of).take(), 0);
        let mut next = None;
        let swarm = self.swarm.as_ref();
        let choice = swarm.map_or(Choice::All, |s| s.choice(of, alone, now));
        let (mut n, mut from) = (0, 0);
        'files: while let Some(&f) = order.get(n) {
            if wanted.len() >= budget || over(bytes) {
                next = far.filter(|_| looked < LOOK).or(Some((f, 0)));
                break;
            }
            let first = std::mem::take(&mut from);
            n += 1;
            // Nobody here was asked yet for the chunks of those to `seek`.
            if self.seek.contains(&f) {
                continue;
            }
            let fi = f as usize;
            let Some(Some(rf)) = self.files.get(fi) else {
                continue;
            };
            let Some(chunks) = &self.chunks[fi] else {
                if !choice.lists(f) {
                    continue;
                }
                let Entry::Vacant(asked) = self.hash_inflight.entry(f) else {
                    continue;
                };
                // The hashes that are on their way will do for now.
                if room.lists == 0 {
                    next = far.filter(|_| looked < LOOK).or(Some((f, 0)));
                    break;
                }
                let late = |l: &Lane| self.late_lists.iter().filter(|s| **s == l.sess).count();
                let on = lanes.iter().enumerate();
                let on = on.min_by_key(|(_, l)| (l.benched, late(l)));
                let si = on.map_or(0, |(i, _)| i);
                let start = rf.partial.len() as u64;
                let left = self.manifest.most_chunks(fi).saturating_sub(start).max(1);
                let count = left.min(MAX_HASHES_PER_MSG as u64) as u32;
                let size = 1024.max(count as usize * size_of::<(u32, Hash)>());
                room.lists = room.lists.saturating_sub(size);
                asked.insert((now, lanes[si].sess, size));
                let m = match equal {
                    false => Msg::GetChunkMap {
                        id,
                        file: f,
                        start,
                        count,
                    },
                    true => Msg::GetHashes {
                        id,
                        file: f,
                        start,
                        count,
                    },
                };
                out.push((si, m));
                continue;
            };
            let mut i = rf.bitmap.next_missing(first);
            while let Some(idx) = i {
                #[cfg(test)]
                {
                    self.looked += 1;
                }
                let at = (f, idx);
                let full = wanted.len() >= budget || over(bytes);
                if full || looked == 2 * LOOK {
                    next = far.filter(|_| looked < LOOK).or(Some(at));
                    break 'files;
                }
                if let Some((f, on)) = far.take_if(|_| looked == LOOK) {
                    let place = order.iter().position(|o| *o == f).map(|n| (n, on));
                    if let Some(on) = place.filter(|on| *on > (n - 1, idx)) {
                        (n, from) = on;
                        continue 'files;
                    }
                }
                looked += 1;
                if !self.comes(&at) && !self.kept.contains(&at) && choice.is(f, idx) {
                    let (_, len, h) = chunks.get(idx).unwrap_or_default();
                    let len = len as u64;
                    let mut fetch = false;
                    if cfg.dedup {
                        match self.have_at.get(&h) {
                            Some(&(sf, si)) if (sf, si) != (f, idx) => {
                                if !self.copying && self.copies.len() < budget.max(8) {
                                    self.copies.push((f, idx, sf, si));
                                }
                            }
                            _ if !over(bytes) && busy.insert(h) => fetch = true,
                            _ => {}
                        }
                    } else {
                        fetch = !over(bytes);
                    }
                    if fetch {
                        wanted.push((f, idx, len));
                        bytes += len;
                        looked -= 1;
                    }
                }
                i = rf.bitmap.next_missing(idx + 1);
            }
        }
        *self.far(of) = next;
        // Hand them to the paths that have them here soonest.
        let left = match lanes.len() {
            1 => u64::MAX,
            // Of so many files that no path runs out of work with them.
            _ => {
                let some = order.iter().take(1000).map(|&f| f as usize);
                some.map(|f| self.manifest.files[f].size - self.file_bytes_done(f))
                    .sum()
            }
        };
        self.open = Some(order);
        let all_asked = wanted.is_empty() && next.is_none();
        let listed = self.hash_inflight.is_empty() && self.seek.is_empty();
        if let Some(s) = self.swarm.as_mut().filter(|_| all_asked && listed) {
            if s.found_nothing(of, now) {
                let budget = byte_budget;
                return self.pump(cfg, lanes, budget, room, requested, (of, alone));
            }
        }
        for (f, idx, len) in wanted {
            let Some(si) = paths::pick(lanes, len, left, self.inflight.is_empty()) else {
                break;
            };
            *requested += len;
            self.ask(cfg, now, (whose, &mut lanes[si]), (f, idx), len);
            asks[si].push((f, idx));
        }
        // Nothing left to ask for.
        if all_asked {
            self.rescue(cfg, now, (whose, lanes), &mut asks);
        }
        if all_asked && shared.is_some() {
            for (key, len) in self.late(lanes, of, now) {
                let Some(si) = paths::pick(lanes, len, u64::MAX, false) else {
                    break;
                };
                *requested += len;
                self.ask(cfg, now, (whose, &mut lanes[si]), key, len);
                asks[si].push(key);
            }
        }
        out.extend(requests(id, &asks));
        out
    }

    /// Paths with nothing to do take over what a slower one would be last with.
    fn rescue(
        &mut self,
        cfg: &NodeConfig,
        now: Instant,
        (whose, lanes): (PeerId, &mut [Lane]),
        asks: &mut [Vec<(u32, u64)>],
    ) {
        if lanes.len() < 2 {
            return;
        }
        // It was moved to where it is: that path gets as long as it had before,
        // or it would go back and forth while its sender takes their time.
        let long = |c: &InFlight| now.duration_since(c.at) >= c.waited;
        let late = self.inflight.iter().filter(|(_, c)| long(c));
        let mut late: Vec<_> = late
            .map(|(&key, c)| (key, c.sess, c.len, (now.duration_since(c.at), c.due < now)))
            .collect();
        // What was asked for last comes last. The first may be on its way.
        late.sort_unstable_by_key(|&(key, .., (ago, _))| (ago, std::cmp::Reverse(key)));
        for (key, sess, len, asked) in late {
            let Some(on) = lanes.iter().position(|l| l.sess == sess) else {
                continue;
            };
            if let Some(si) = paths::rescuer(lanes, on, len, asked) {
                lanes[on].remove(len);
                self.ask(cfg, now, (whose, &mut lanes[si]), key, len);
                asks[si].push(key);
            }
        }
    }

    /// How far looking for what to ask the sender for got, or one of the others.
    fn far(&mut self, of: Option<&PeerId>) -> &mut Option<(u32, u64)> {
        let theirs = of.and_then(|who| self.swarm.as_mut()?.far(who));
        theirs.unwrap_or(&mut self.far)
    }

    /// Note that a chunk is asked of a path, and when to ask again: a slow
    /// path gets the time it needs.
    fn ask(
        &mut self,
        cfg: &NodeConfig,
        now: Instant,
        (who, lane): (PeerId, &mut Lane),
        key: (u32, u64),
        len: u64,
    ) {
        lane.add(len);
        let expected = Duration::from_secs_f64(lane.finish(0).unwrap_or(0.0).min(600.0));
        let before = self.inflight.get(&key);
        let waited = before.map_or(Duration::ZERO, |c| now.duration_since(c.at) + c.waited);
        self.inflight.insert(
            key,
            InFlight {
                at: now,
                until: now + cfg.request_timeout.max(expected * 3),
                due: now + expected,
                waited,
                who,
                sess: lane.sess,
                len,
            },
        );
    }

    /// Where to write a chunk, if it's wanted.
    fn expects(&mut self, file: u32, index: u64) -> Result<Option<Write>> {
        if self.rec.role != Role::Receiver || self.rec.status != Status::Active {
            return Ok(None);
        }
        let fi = file as usize;
        if !self.rec.wants(file) || self.given_up(file) || fi >= self.manifest.files.len() {
            return Ok(None);
        }
        let part = self
            .part_path(file)
            .ok_or_else(|| Error::protocol("no destination"))?;
        let Some(what) = self.span(fi, index) else {
            return Ok(None);
        };
        let Some(Some(rf)) = self.files.get_mut(fi) else {
            return Ok(None);
        };
        if rf.bitmap.get(index) {
            self.inflight.remove(&(file, index));
            return Ok(None); // duplicate
        }
        // Somewhere else on its way to the disk, or not to be written now.
        if self.folder != Folder::There || !self.writing.insert((file, index)) {
            return Ok(None);
        }
        let old = rf.bitmap.count() > 0;
        let new = || Arc::new(Staged::new(part, old, self.staging.clone()));
        let to = rf.handle.get_or_insert_with(new).clone();
        // It's here, however long the disk takes.
        self.inflight.remove(&(file, index));
        Ok(Some(Write {
            file,
            what,
            to,
            copied: false,
        }))
    }

    /// A chunk that was wanted has been written, or couldn't be.
    fn wrote(&mut self, w: Write, done: Result<()>, cfg: &NodeConfig) -> Result<ChunkOutcome> {
        let mut out = ChunkOutcome::default();
        let (file, index) = (w.file, w.what.index);
        self.writing.remove(&(file, index));
        if let Err(Error::Integrity(_)) = done {
            self.bad += 1;
            return done.map(|()| out);
        }
        let given_up = self.given_up(file);
        let Some(Some(rf)) = self.files.get_mut(file as usize) else {
            return Ok(out);
        };
        // Somewhere else by now: it was started over. Or it came twice.
        let there = rf.handle.as_ref().is_some_and(|h| Arc::ptr_eq(h, &w.to));
        if self.rec.status != Status::Active || given_up || !there || rf.bitmap.get(index) {
            return Ok(out);
        }
        if done.is_err() {
            // It may never work again, though a new one would.
            rf.close();
        }
        done?;
        rf.bitmap.set(index);
        rf.fresh.push(index);
        rf.came += w.what.len as u64;
        if self.unsaved.insert(file) {
            rf.since = Instant::now();
        }
        let full = rf.bitmap.is_full();
        out.keep = !full && rf.is_much(cfg.flush_every) && !self.keeping;
        self.unreported.push((file, index));
        let hash = w.what.hash;
        self.have_at.entry(hash).or_insert((file, index));
        self.ready += usize::from(full);
        if full && self.ready > OPEN_TOGETHER {
            rf.rest();
        }
        if w.copied {
            self.copied(file, index, w.what.len);
        }
        out.finish = self.finishes();
        out.progress = self.more();
        Ok(out)
    }

    /// Small files finish together. What's left does with the next tick. As
    /// all of them are noted each time, more of many do.
    fn finishes(&self) -> bool {
        let together = FINISH_TOGETHER.max(self.manifest.files.len() / 8);
        let now = self.coming().next().is_none() || self.ready >= together;
        self.ready > 0 && now && !self.finishing
    }

    /// Files of which more is here than was saved, and that's for a while, or
    /// a lot. Or `all`. Those that wait to be finished are saved then.
    fn is_due(&self, all: bool, every: u64) -> impl Iterator<Item = u32> + '_ {
        let finishes = !all && self.rec.status == Status::Active;
        self.unsaved.iter().copied().filter(move |&f| {
            let Some(Some(rf)) = self.files.get(f as usize) else {
                return false;
            };
            let waits = finishes && rf.bitmap.is_full();
            let long = rf.since.elapsed() > Duration::from_secs(2);
            all || !waits && (long || rf.is_much(every))
        })
    }

    /// Nothing if some of it is being saved already.
    fn take_unsaved(&mut self, all: bool, every: u64) -> Option<Vec<Unsafe>> {
        let due: Vec<u32> = self.is_due(all, every).collect();
        if due.is_empty() || std::mem::replace(&mut self.keeping, true) {
            return None;
        }
        for &f in &due {
            if let Some(rf) = &mut self.files[f as usize] {
                rf.came = 0;
            }
        }
        Some(due.into_iter().map(|f| self.unsure(f)).collect())
    }

    /// What's here of a file, but may not stay.
    fn unsure(&self, f: u32) -> Unsafe {
        let rf = self.files[f as usize].as_ref().unwrap();
        let new = || {
            let (at, old) = (self.part_path(f), rf.bitmap.count() > 0);
            let to = Staged::new(at.unwrap_or_default(), old, self.staging.clone());
            Arc::new(to)
        };
        let fresh = rf.fresh.iter();
        Unsafe {
            file: f,
            to: rf.handle.clone().unwrap_or_else(new),
            chunks: fresh.filter_map(|i| self.span(f as usize, *i)).collect(),
            again: rf.again.into(),
            volume: rf.volume(),
            whole: None,
            note: Some(Note::new(
                rf.bitmap.clone(),
                rf.noted.get_or_init(Arc::default),
            )),
            lost: rf.lost,
        }
    }

    /// What became of making these safe.
    fn kept(&mut self, all: Vec<Kept>) -> Secured {
        let mut out = Secured::default();
        let mut failed = None;
        for k in all {
            let (f, fi) = (k.file, k.file as usize);
            let Some(Some(rf)) = self.files.get_mut(fi) else {
                continue;
            };
            // Some of it was lost since, and it may be another file by now. But
            // if it's the same, the disk won't say again that it failed.
            let new = rf.lost != k.lost;
            let same = rf.handle.as_ref().is_some_and(|h| Arc::ptr_eq(h, &k.to));
            let placed = self.rec.finished.get(fi).is_some_and(|at| at.is_some());
            if placed || new && !(same && k.how.is_err()) {
                continue;
            }
            let lost = match k.how {
                Ok(bad) => {
                    rf.fresh.drain(..k.count.min(rf.fresh.len()));
                    rf.settled();
                    rf.since = Instant::now();
                    if k.noted && rf.fresh.is_empty() {
                        self.unsaved.remove(&f);
                    }
                    bad
                }
                Err(e) => {
                    rf.close();
                    // If it isn't there, that has to be looked at. Or else it
                    // doesn't say which of them it was.
                    let there = e.kind() != std::io::ErrorKind::NotFound;
                    failed = Some((f, Error::Io(e)));
                    if there {
                        rf.fresh.clone()
                    } else {
                        Vec::new()
                    }
                }
            };
            if !lost.is_empty() {
                self.lose(f, &lost);
                out.lost = true;
            }
            let is_safe = |rf: &RecvFile| rf.fresh.is_empty() && rf.bitmap.is_full();
            if matches!(&self.files[fi], Some(rf) if is_safe(rf)) {
                out.whole.push(f);
            }
        }
        out.stop = failed.and_then(|(f, e)| self.stop(f, &e, "save into"));
        out
    }

    /// Nothing can be saved for now, because of this. A folder may be gone, or
    /// back, and what was open no longer works: that's looked at first. If it
    /// doesn't help it's up to the user, unless it goes yet.
    fn stop(&mut self, f: u32, e: &Error, doing: &str) -> Option<Stop> {
        let path = &self.manifest.files[f as usize].path;
        tracing::warn!("{path}: {e}");
        let dest = self.rec.dest_dir.as_deref().unwrap_or(Path::new(""));
        let why = describe_write_error(e, path, dest, doing);
        let full = matches!(e, Error::Io(io) if fsio::is_storage_full(io));
        let gone = matches!(e, Error::Io(io) if io.kind() == std::io::ErrorKind::NotFound);
        if !full && (self.folder == Folder::There || !self.rec.paused_local) {
            self.folder = Folder::Unknown(why.clone());
        }
        // More of it may have been on its way.
        if self.rec.paused_local {
            return None;
        }
        if full || self.tried && !gone {
            self.tried = true;
            return Some(Stop::Pause(why));
        }
        Some(Stop::Look)
    }

    /// What's here of a file can't be read, which doesn't mean that it isn't.
    fn unread_here(&mut self, f: u32, e: &Error) -> Option<Stop> {
        let stop = self.stop(f, e, "read");
        let Some(Stop::Pause(_)) = stop else {
            return stop;
        };
        self.told_unread = true;
        let path = &self.manifest.files[f as usize].path;
        let why = format!("What had arrived of \"{path}\" can't be read: {e}. Paused: resume to get once more what can't be read by then.");
        self.folder = Folder::Unknown(why.clone());
        Some(Stop::Pause(why))
    }

    /// These chunks of a file aren't there after all.
    fn lose(&mut self, f: u32, which: &[u64]) {
        let which = HashSet::<u64>::from_iter(which.iter().copied());
        let Some(Some(rf)) = self.files.get_mut(f as usize) else {
            return;
        };
        which.iter().for_each(|&i| rf.bitmap.clear(i));
        rf.fresh.retain(|i| !which.contains(i));
        rf.settled();
        rf.lost += 1;
        if self.unsaved.insert(f) {
            rf.since = Instant::now();
        }
        let gone = |at: &(u32, u64)| at.0 == f && which.contains(&at.1);
        self.have_at.retain(|_, at| !gone(at));
        self.unreported.retain(|at| !gone(at));
        let of = self.deduped.get_mut(f as usize).and_then(|d| d.take());
        if let Some(mut copied) = of {
            for &i in which.iter().filter(|&&i| copied.get(i)) {
                let len = self.chunk(f as usize, i).map_or(0, |c| c.1);
                self.dedup_bytes = self.dedup_bytes.saturating_sub(len as u64);
            }
            which.iter().for_each(|&i| copied.clear(i));
            self.deduped[f as usize] = Some(copied);
        }
    }

    /// How much of what was here before a restart has been checked.
    fn hashing(&self) -> Option<Hashing> {
        let at = self.checking.iter().min()?;
        let (progress, bytes, files) = self.check_progress.as_ref()?;
        let mut hashing = progress.of(*bytes, *files);
        let at = self.manifest.files.get(*at as usize);
        hashing.current = at.map(|e| e.path.clone());
        Some(hashing)
    }

    /// Save which chunks are here, right now. Whether that worked for all.
    fn save(&mut self, store: &dyn StateStore) -> bool {
        self.keeping = false;
        let noted = !self.stale || self.save_record(store).is_ok();
        let Some(all) = self.take_unsaved(true, 0) else {
            return noted;
        };
        let keep = || staged::keep(all, &self.rec.id, store);
        // Nobody needs anything else any more.
        #[cfg(all(test, target_os = "linux"))]
        let kept = disk::may_wait(keep);
        #[cfg(not(all(test, target_os = "linux")))]
        let kept = keep();
        self.keeping = false;
        let all = kept.iter().all(|k| k.noted) && !self.kept(kept).lost;
        noted && all && self.unsaved.is_empty()
    }

    /// Whether files that are ready should be finished now, rather than wait for
    /// more: of many, each time all have to be noted.
    fn finishes_now(&self) -> bool {
        let few = self.manifest.files.len() <= 4096;
        few || self
            .finished_at
            .is_none_or(|t| t.elapsed() > Duration::from_secs(10))
    }

    /// Files that are all here, to make sure that they stay: some of those after
    /// `from`, or the first.
    fn take_ready(&mut self, from: Option<u32>) -> Vec<Unsafe> {
        let mut ready = Vec::new();
        if from.is_none() {
            self.ready = 0;
        }
        if self.rec.role != Role::Receiver || self.rec.status != Status::Active {
            return ready;
        }
        if from.is_none() {
            self.finished_at = Some(Instant::now());
            self.open = None;
        }
        let first = from.map_or(0, |from| self.rec.accepted.partition_point(|&f| f <= from));
        for at in first..self.rec.accepted.len() {
            let f = self.rec.accepted[at];
            if !self.is_ready(f) {
                continue;
            }
            let mut of = self.unsure(f);
            of.whole = Some(self.manifest.files[f as usize].size);
            // Of one that took a while the full bitmap is stored before it
            // moves, so the staging file is never mistaken for a partial one.
            let count = of.note.as_ref().map_or(0, |n| n.here.len());
            let began = (of.chunks.len() as u64) < count;
            if !began || !self.unsaved.contains(&f) {
                of.note = None;
            }
            if let Some(Some(rf)) = self.files.get_mut(f as usize) {
                rf.close();
            }
            ready.push(of);
            if ready.len() == SAFE_TOGETHER {
                break;
            }
        }
        ready
    }

    /// Whether all of a file is here, and it isn't in its place yet.
    fn is_ready(&self, f: u32) -> bool {
        let rf = self.files.get(f as usize);
        self.folder == Folder::There
            && self.rec.finished[f as usize].is_none()
            && !self.given_up(f)
            && !self.checking.contains(&f)
            && matches!(rf, Some(Some(rf)) if rf.bitmap.is_full())
            && self.chunks[f as usize].is_some()
    }

    /// Where these are, and where they belong.
    fn places(&self, which: &[u32]) -> Vec<(u32, PathBuf, Result<PathBuf>)> {
        let (Some(dest), true) = (&self.rec.dest_dir, self.rec.status == Status::Active) else {
            return Vec::new();
        };
        let which = which.iter().filter(|f| self.is_ready(**f));
        let place = |&f: &u32| {
            let to = manifest::safe_join(dest, &self.manifest.files[f as usize].path);
            Some((f, self.part_path(f)?, to))
        };
        which.filter_map(place).collect()
    }

    /// Note where these files go before they're moved: a crash in between then
    /// finishes the move on restart (see `restore`) instead of fetching them
    /// again. Those that may move now, and why others can't.
    fn note(
        &mut self,
        found: Vec<(u32, PathBuf, Result<Option<Spot>>)>,
        store: &dyn StateStore,
    ) -> (Vec<Move>, Option<Stop>) {
        let mut moves: Vec<Move> = Vec::new();
        let mut stop = None;
        for (file, from, spot) in found {
            // Someone may have given up on it meanwhile, or on all of it.
            if self.rec.status != Status::Active || !self.is_ready(file) {
                continue;
            }
            let entry = &self.manifest.files[file as usize];
            match spot {
                Ok(Some(to)) => moves.push(Move {
                    file,
                    from,
                    to,
                    mode: entry.mode,
                    mtime: entry.mtime,
                }),
                Ok(None) => self.ready += 1,
                Err(e) => stop = self.not_saved(file, &e, true).or(stop),
            }
        }
        if let Some(first) = moves.first().map(|m| m.file) {
            for m in &moves {
                self.rec.finished[m.file as usize] = Some(m.to.path().into());
            }
            self.rec.updated_at = crate::store::now_secs();
            if let Err(e) = self.save_record(store) {
                for m in moves.drain(..) {
                    self.rec.finished[m.file as usize] = None;
                }
                stop = (!self.rec.paused_local).then_some(Stop::State(first, e));
            }
        }
        self.open = None;
        self.moving = moves.iter().map(|m| m.file).collect();
        (moves, stop)
    }

    /// These are where they belong, or couldn't be moved. Complete the transfer
    /// if that was all.
    fn moved(
        &mut self,
        moved: Vec<Moved>,
        stop: Option<Stop>,
        changers: &Changers,
        store: &dyn StateStore,
    ) -> ChunkOutcome {
        let mut out = ChunkOutcome {
            stop,
            ..Default::default()
        };
        self.finishing = false;
        self.moving.clear();
        self.open = None;
        let mut failed = false;
        for (f, to, there) in moved {
            if let Ok(true) = there {
                // `finished` says it all: which chunks are here no longer counts.
                self.unsaved.remove(&f);
                self.tried = false;
                out.files_completed.push((f, to.path().into()));
                continue;
            }
            failed = true;
            self.rec.finished[f as usize] = None;
            match there {
                Err(e) => out.stop = self.not_saved(f, &e.into(), true).or(out.stop),
                // Another of these has this name by now, where capitals make
                // no difference. It gets one of its own next time.
                _ => self.ready += 1,
            }
        }
        out.stop = self.leave_aside().or(out.stop);
        let settled = self.settle(changers);
        out.transfer_completed = settled == Some(true);
        out.failed = settled == Some(false);
        if settled.is_some() || failed {
            self.touch(store);
        }
        if out.transfer_completed {
            self.last_progress = None;
            out.progress = self.more();
        }
        // More came meanwhile. If it's only waiting for a name, that's for later.
        let some = !out.files_completed.is_empty();
        out.finish = some && out.stop.is_none() && self.finishes();
        out
    }

    /// Once every accepted file is finished or given up on, end the
    /// transfer: Completed if anything arrived, Failed if nothing could.
    /// Returns Some(completed) when the status changed. A sender only
    /// learns that files arrived from the receiver's Done, so on its own it
    /// can only end the transfer as Failed.
    fn settle(&mut self, changers: &Changers) -> Option<bool> {
        if self.rec.status != Status::Active
            || self.rec.accepted.is_empty()
            || !self.moving.is_empty()
        {
            return None;
        }
        let here = |f: u32| {
            self.rec
                .finished
                .get(f as usize)
                .is_some_and(|at| at.is_some())
        };
        let skips = |f: u32| self.priority(f) == FilePriority::Skip;
        let mut left = self.live_files();
        // One part without any file that could be sent doesn't stop the others.
        let alone = self.manifest.part.is_none();
        let (open, failed) = match self.rec.role {
            Role::Sender => (!alone || left.next().is_some(), true),
            // Skipped files don't hold it open.
            Role::Receiver => match left.any(|f| !here(f) && !skips(f)) {
                true => (true, false),
                false => {
                    let nothing = !self.live_files().any(here);
                    // But if that's all there is, it waits for the user to want
                    // one.
                    let waits = nothing && self.rec.failed.is_empty();
                    (waits, nothing && alone)
                }
            },
        };
        drop(left);
        if open {
            return None;
        }
        self.inflight.clear();
        self.hash_inflight.clear();
        if failed {
            // Partial data stays so that a retry can pick up where it left off.
            let reason = match self.rec.failed.values().next() {
                Some(r) if self.rec.failed.len() == 1 => r.clone(),
                _ => "none of the files could be sent".to_string(),
            };
            self.rec.status = Status::Failed { reason };
            return Some(false);
        }
        let skipped: Vec<_> = self.live_files().filter(|f| !here(*f)).collect();
        for f in skipped {
            let why = "Skipped: you chose not to download this file";
            self.rec.failed.insert(f, why.into());
        }
        let part = self.manifest.part.as_ref();
        self.rec.status = match part.is_some_and(|p| p.last.is_none()) {
            true => Status::PartDone,
            false => Status::Completed,
        };
        self.rec.notify_pending = true;
        // Noted with that: from here on they get them, whatever happens.
        self.rec.owed = changers.getters();
        Some(true)
    }

    /// The user wants these files, in this folder.
    /// Whether that's there.
    fn take(&mut self, files: Vec<u32>, (dest, there): (PathBuf, bool)) {
        self.rec.dest_dir = Some(dest);
        self.rec.accepted = files;
        self.rec.status = Status::Active;
        self.rec.there |= there;
        // A folder for it may be made from now on, and a crash follow.
        self.rec.staged = self.rec.staged.filter(|staged| *staged);
        // Nothing of it is saved yet.
        self.init_receiver(None, None);
    }

    fn retry(&mut self) {
        self.rec.status = if self.rec.accepted.is_empty() {
            Status::Offered
        } else {
            Status::Active
        };
        // What was never read can't be sent this time either.
        let files = &self.manifest.files;
        let unread = |f: &u32| files.get(*f as usize).is_some_and(|f| f.is_unread());
        let ours = self.rec.role == Role::Sender;
        self.rec.failed.retain(|f, _| ours && unread(f));
        self.rec.unplaced.clear();
        self.unsettled.clear();
        self.aside = Default::default();
        self.away.clear();
        self.open = None;
        self.bad = 0;
    }

    /// The peer goes on: what it couldn't read before, it may read now. Says
    /// whether there's more to do here because of that. A transfer failed only
    /// for that reason goes on too.
    fn goes_on(&mut self) -> bool {
        let failed = matches!(self.rec.status, Status::Failed { .. });
        if self.rec.role == Role::Sender {
            // They try once more to save what they couldn't.
            let again = failed && !self.rec.unplaced.is_empty();
            if again {
                self.retry();
            }
            return again;
        }
        if !failed && self.rec.status != Status::Active {
            return false;
        }
        // Those they couldn't read are asked for again, once all others are here.
        let last = std::mem::take(&mut self.aside.said);
        if last {
            self.aside.theirs.clear();
        }
        // What can't be saved here is not for them to say.
        let ours = &self.rec.unplaced;
        let theirs = |f: &u32| !ours.contains(f);
        let mut lost = self.rec.failed.keys().peekable();
        let some = lost.peek().is_none() || lost.any(theirs);
        let given_up = |f: u32| self.unsettled.contains_key(&f) && theirs(&f);
        if some && self.live_files().all(given_up) {
            self.retry();
            return true;
        }
        let n = self.unsettled.len();
        self.unsettled.retain(|f, _| ours.contains(f));
        self.open = None;
        last || self.unsettled.len() < n
    }

    /// The user has had enough, and the peer has to know.
    fn cancel(&mut self, reason: String, store: &dyn StateStore) {
        self.rec.status = Status::Cancelled {
            by_local: true,
            reason,
        };
        self.rec.notify_pending = true;
        self.touch(store);
    }

    /// Nothing is written for now.
    fn close(&mut self) -> Vec<Arc<Staged>> {
        let files = self.files.iter_mut().flatten();
        files.filter_map(|rf| rf.close()).collect()
    }

    /// Nothing more is received of it.
    fn over(&mut self) {
        let next = Staging::on(&self.staging.drives);
        let staging = std::mem::replace(&mut self.staging, next);
        staging.over.store(true, Ordering::SeqCst);
        self.stops();
        self.hash_inflight.clear();
        self.unsaved.clear();
        self.checking.clear();
        self.uncheck();
        for rf in self.files.iter_mut().flatten() {
            rf.close();
            rf.fresh.clear();
        }
    }

    fn file_complete(&self, i: usize) -> bool {
        match self.rec.role {
            // Not as long as it's only on its way there.
            Role::Receiver => {
                let placed = self.rec.finished.get(i).is_some_and(|f| f.is_some());
                placed && !self.moving.contains(&(i as u32))
            }
            Role::Sender => {
                matches!(self.rec.status, Status::Completed | Status::PartDone)
                    && self.rec.wants(i as u32)
                    && !self.rec.failed.contains_key(&(i as u32))
            }
        }
    }

    /// This chunk didn't have to be sent.
    fn copied(&mut self, f: u32, idx: u64, len: u32) {
        let count = self.file_chunk_count(f as usize).unwrap_or(0);
        if let Some(of) = self.deduped.get_mut(f as usize) {
            of.get_or_insert_with(|| Bitmap::new(count)).set(idx);
            self.dedup_bytes += len as u64;
        }
    }

    /// Where a verified chunk may be that we stored earlier: in its final
    /// place, if that file is finished, or its staging file. It may be on its
    /// way from one to the other.
    fn stored(&self, f: u32, i: u64) -> Vec<(PathBuf, u64)> {
        let place = self.rec.finished.get(f as usize).cloned().flatten();
        let paths = place.into_iter().chain(self.part_path(f));
        let chunk = self.chunk(f as usize, i);
        paths.filter_map(|path| Some((path, chunk?.0))).collect()
    }

    fn map(&self) -> TransferMap {
        let files: Vec<u32> = if self.rec.accepted.is_empty() {
            (0..self.manifest.files.len() as u32).collect()
        } else {
            self.rec.accepted.clone()
        };
        let total: u64 = files
            .iter()
            .map(|&f| self.manifest.files[f as usize].size)
            .sum();
        let chunks: u64 = files
            .iter()
            .map(|&f| self.file_chunk_count(f as usize).unwrap_or(1))
            .sum();
        let swarm = self.swarm.as_ref();
        let mut m = TransferMap {
            from_others: swarm.map_or(0, |s| s.got),
            to_others: swarm.map_or(0, |s| s.given),
            total_bytes: total,
            chunks,
            wire_bytes: self.wire_bytes,
            raw_bytes: self.raw_bytes,
            dedup_bytes: self.dedup_bytes,
            ..Default::default()
        };
        // As many from the start, when nobody knows the chunks yet.
        let n = total.div_ceil(64 << 10).min(512) as usize;
        let mut have = vec![0u64; n];
        let mut weight = vec![0u64; n];
        m.flags = vec![0; n];
        // The cell that a byte is in.
        let cell = |at: u64| ((at as u128 * n as u128 / total as u128) as usize).min(n - 1);
        let mut off = 0u64;
        for &f in &files {
            let fi = f as usize;
            let size = self.manifest.files[fi].size;
            m.files.push(FileSpan {
                index: f,
                offset: off,
                size,
            });
            if n == 0 || total == 0 {
                continue;
            }
            let complete = self.file_complete(fi);
            let failed = self.rec.failed.contains_key(&f);
            let bm = self.readingbitmap(fi).filter(|_| !complete);
            let sent = self.sent.get(fi).and_then(|b| b.as_ref());
            let sent = sent.filter(|_| self.rec.role == Role::Sender && self.peer_acks);
            let dedup = self.deduped.get(fi).and_then(|b| b.as_ref());
            // Nobody may know its chunks: not yet, or not any more.
            let known = self.file_chunk_count(fi);
            // From which cell to which one of them goes.
            let at = |i| {
                let (from, len) = match known {
                    Some(_) => self.chunk(fi, i).map_or((0, 0), |s| (s.0, s.1 as u64)),
                    None => (0, size),
                };
                let from = off + from;
                (cell(from), cell(from + len.max(1) - 1))
            };
            let count = known.unwrap_or(1);
            if count == 0 {
                continue;
            }
            // Cell by cell, not chunk by chunk: there are millions of those.
            for c in at(0).0..=at(count - 1).1 {
                let from = first(count, |i| at(i).1 >= c);
                let to = first(count, |i| at(i).0 > c);
                let done = match complete {
                    true => to - from,
                    false => bm.map_or(0, |b| b.count_in(from, to)),
                };
                weight[c] += to - from;
                have[c] += done;
                if failed && from < to {
                    m.flags[c] |= MAP_FAILED;
                }
                if !complete && sent.is_some_and(|b| b.has_more_in(bm, from, to)) {
                    m.flags[c] |= MAP_SENT;
                }
                if dedup.is_some_and(|b| b.count_in(from, to) > 0) {
                    m.flags[c] |= MAP_DEDUP;
                }
            }
            off += size;
        }
        for &(f, i) in self.coming() {
            let Ok(nth) = m.files.binary_search_by_key(&f, |file| file.index) else {
                continue;
            };
            if let Some((at, len, _)) = self.chunk(f as usize, i).filter(|_| n > 0) {
                let from = m.files[nth].offset + at;
                let to = from + (len as u64).max(1) - 1;
                m.flags[cell(from)..=cell(to)]
                    .iter_mut()
                    .for_each(|f| *f |= MAP_IN_FLIGHT);
            }
        }
        m.done = have
            .iter()
            .zip(&weight)
            .map(|(&h, &w)| (h * 255).checked_div(w).unwrap_or(0) as u8)
            .collect();
        m
    }

    /// Some chunks of a file went out.
    fn sent_some(&mut self, chunks: &[OneOf], compressed: Option<bool>) {
        let file = chunks[0].file;
        self.others_wait |= self.aside.unread.remove(&file).is_some();
        // Or it was read before.
        if !self.rec.paused_local {
            self.aside.told.remove(&file);
            let path = &self.rec.sources[file as usize];
            let there = |at: &Path| !at.as_os_str().is_empty() && path.starts_with(at);
            self.away.retain(|at, _| !there(at));
        }
        if let Some(z) = self.zstats.get_mut(file as usize) {
            z.note(compressed);
        }
        let count = self.file_chunk_count(file as usize);
        if let Some((count, sent)) = count.zip(self.sent.get_mut(file as usize)) {
            let sent = sent.get_or_insert_with(|| Bitmap::new(count));
            let there = chunks.iter().filter(|c| c.index < count);
            for c in there {
                sent.set(c.index);
            }
        }
    }

    /// Of what's known to be compressed already, it isn't.
    fn worth_compressing(&self, f: usize) -> bool {
        let file = self.manifest.files.get(f);
        if file.is_none_or(|file| change::precompressed(&file.path)) {
            return false;
        }
        match self.zstats.get(f) {
            Some(z) if z.misses >= 4 => z.tries % 32 == 0,
            Some(_) => true,
            None => false,
        }
    }

    /// Chunks we hold (receiver) or have sent (sender) for file `i`.
    fn readingbitmap(&self, i: usize) -> Option<&Bitmap> {
        // What there was of those that aren't all there is deleted.
        if self.rec.status.is_final() {
            return None;
        }
        match self.rec.role {
            Role::Receiver => self
                .files
                .get(i)
                .and_then(|f| f.as_ref())
                .map(|rf| &rf.bitmap),
            Role::Sender if self.peer_acks => self.acked.get(i).and_then(|b| b.as_ref()),
            Role::Sender => self.sent.get(i).and_then(|b| b.as_ref()),
        }
    }

    fn file_bytes_done(&self, i: usize) -> u64 {
        if self.file_complete(i) {
            return self.manifest.files[i].size;
        }
        let Some(bm) = self.readingbitmap(i) else {
            return 0;
        };
        if bm.is_empty() {
            return 0;
        }
        self.chunks[i].as_ref().map_or(0, |c| c.bytes_of(bm))
    }

    /// There's more: how much, if it's time to say so again. Otherwise one of
    /// the next ticks does.
    fn more(&mut self) -> Option<(u64, u64)> {
        let now = Instant::now();
        let last = self.last_progress;
        self.untold = last.is_some_and(|t| now.duration_since(t) < TELL_EVERY);
        if self.untold {
            return None;
        }
        self.last_progress = Some(now);
        Some((self.bytes_done(), self.bytes_total()))
    }

    /// Of all parts, as far as that's known.
    fn bytes_total(&self) -> u64 {
        self.totals().1
    }

    fn own_bytes_total(&self) -> u64 {
        if self.rec.accepted.is_empty() {
            return self.manifest.total_size();
        }
        self.counted_files()
            .map(|f| self.manifest.files[f as usize].size)
            .sum()
    }

    /// Files that count towards progress: live ones the receiver hasn't
    /// chosen to skip.
    fn counted_files(&self) -> impl Iterator<Item = u32> + '_ {
        self.live_files().filter(|&f| {
            self.rec.role == Role::Sender
                || self.priority(f) != FilePriority::Skip
                || self
                    .rec
                    .finished
                    .get(f as usize)
                    .is_some_and(|p| p.is_some())
        })
    }

    /// Accepted files that have not been given up on.
    fn live_files(&self) -> impl Iterator<Item = u32> + '_ {
        self.rec
            .accepted
            .iter()
            .copied()
            .filter(|f| !self.rec.failed.contains_key(f))
    }

    /// How much of what the user wants is still to come.
    fn bytes_left(&self) -> u64 {
        let left = |f: usize| self.manifest.files[f].size - self.file_bytes_done(f);
        self.counted_files().map(|f| left(f as usize)).sum()
    }

    fn bytes_done(&self) -> u64 {
        let own: u64 = match self.rec.status {
            Status::Completed | Status::PartDone => self.own_bytes_total(),
            _ => {
                let files = self.counted_files();
                files.map(|f| self.file_bytes_done(f as usize)).sum()
            }
        };
        let before = self.rec.before.as_ref().map_or(0, |b| b.bytes);
        before.saturating_add(own)
    }
}

pub fn default_dirs(app: &str) -> (PathBuf, PathBuf) {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let state = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            if cfg!(target_os = "macos") {
                home.join("Library/Application Support")
            } else if cfg!(windows) {
                std::env::var_os("APPDATA")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| home.clone())
            } else {
                home.join(".local/state")
            }
        });
    (state.join(app), home.join("Downloads"))
}
