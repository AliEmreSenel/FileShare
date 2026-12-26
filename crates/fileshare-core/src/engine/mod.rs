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
#[cfg(test)]
mod cost;
#[cfg(all(test, target_os = "linux"))]
mod disk;
#[cfg(all(test, target_os = "linux"))]
use disk::Locked;
/// Everything waits for who has this: they never wait for a disk with received
/// files, or files to send, meanwhile.
#[cfg(not(all(test, target_os = "linux")))]
type Locked<T> = Mutex<T>;
pub mod events;
pub(crate) mod fsio;
// It syncs to disk many thousands of times: only where that can be in memory.
#[cfg(all(test, target_os = "linux"))]
mod ideal;
mod limits;
mod parts;
mod paths;
mod staged;
pub use fsio::place;
pub use limits::SharedPolicy;

pub use events::{
    Event, FileSpan, FileSummary, Hashing, PartsSummary, TransferMap, TransferSummary, MAP_DEDUP,
    MAP_FAILED, MAP_IN_FLIGHT, MAP_SENT,
};

use self::activity::{meter, Io};
use self::all::Transfers;
use self::asked::Asked;
use self::change::{About, Changer, Changers, Piece, Zstd, MAX_PACKED, ZSTD};

use self::fsio::Spot;
use self::limits::{tightest, Bucket};
use self::parts::{Ahead, Follows, Prepared, Ready, Shown};
use self::paths::{Kind, Lane, Speed};
use self::staged::{Found, Kept, Known, Note, Noted, Span, Staged, Staging, Unsafe};
use crate::{
    cdc,
    crypto::{self, HandshakeParams, PakeCode, SecureChannel, SecureSuite},
    discovery::{Discovery, DiscoverySet, PeerRecord, SignedPeerRecord},
    id::PeerId,
    interface::Interface,
    manifest::{self, FileEntry, Hash, Manifest, SignedManifest, TransferId, Unread},
    retry::Backoff,
    sealed,
    store::{
        Bitmap, FilePriority, FsStore, Partial, PeerEntry, PendingSend, RateLimits, Stamp,
        StateStore, Status, TransferRecord,
    },
    transport::{Address, Link, LinkInfo, Signals, Transport, TransportSet},
    wire::{
        ChunkRange, Control, ErrorCode, Msg, OfferReply, PauseWhy, Role, MAX_HASHES_PER_MSG,
        MAX_RANGES,
    },
    Error, Identity, Result, FEATURE_CDC, PROTOCOL_VERSION, PROTOCOL_VERSION_CDC,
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
        atomic::{AtomicU64, AtomicU8, Ordering},
        Arc, Mutex, OnceLock, RwLock, Weak,
    },
    time::Duration,
};
use tokio::{
    sync::{broadcast, mpsc, watch, Semaphore},
    time::Instant,
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChunkingMode {
    #[default]
    Fixed,
    Cdc,
}

/// Chunk requests one session may have queued, whatever `max_inflight` is.
const MIN_SERVE_QUEUE: usize = 1024;

#[derive(Clone, Debug)]
pub struct NodeConfig {
    pub agent: String,
    /// Shown to peers in our record.
    pub display_name: Option<String>,
    pub state_dir: PathBuf,
    pub download_dir: PathBuf,
    pub chunk_size: u32,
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
    /// Flush bitmap after this many chunks (also on a timer).
    pub flush_every: u32,
    pub keep_partial_on_cancel: bool,
    /// What comes in goes into a folder of its own, named by its id, unless
    /// it's told where.
    pub folder_each: bool,
    pub max_sessions_per_peer: usize,
    /// Of a device that the user doesn't know.
    pub max_pending_offers_per_peer: usize,
    /// Deduplicate identical chunks locally on receive.
    pub dedup: bool,
    /// Chunking strategy (`fixed` v2 or `cdc` v3 when peer supports it).
    pub chunking: ChunkingMode,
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
            chunk_size: manifest::DEFAULT_CHUNK_SIZE,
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
            flush_every: 64,
            keep_partial_on_cancel: false,
            folder_each: false,
            max_sessions_per_peer: 4,
            max_pending_offers_per_peer: 16,
            dedup: true,
            chunking: ChunkingMode::Fixed,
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
    pub chunk_size: Option<u32>,
    /// The modules that may change what's sent; `None` for those that always
    /// do.
    pub modules: Option<Vec<String>>,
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
    pub fn dedup(mut self, on: bool) -> Self {
        self.cfg.dedup = on;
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
        Ok(node)
    }

    /// The node with what was saved, before it does anything by itself.
    fn build(mut self) -> Result<Node> {
        // What it shows counts from here.
        activity::meter();
        #[cfg(feature = "noise")]
        if self.suites.is_empty() {
            self.suites.push(Arc::new(crypto::noise::NoiseXx));
            self.suites.push(Arc::new(crypto::noise::NoiseXxAesGcm));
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
                state.peers.insert(id, p);
            }
        }
        let closed = store.reopen().into_iter();
        let closed = Mutex::new(
            closed
                .map(|(id, f, as_it_was)| ((id, f), as_it_was))
                .collect(),
        );
        for (mut rec, signed) in store.load_all()? {
            // Saved paths may name the app's container before an update (iOS).
            rec.sources = rec.sources.into_iter().map(fsio::relocated).collect();
            rec.dest_dir = rec.dest_dir.map(fsio::relocated);
            rec.finished = rec
                .finished
                .into_iter()
                .map(|f| f.map(fsio::relocated))
                .collect();
            match Transfer::restore(rec, signed, store.as_ref(), &self.identity.peer_id()) {
                Ok(t) => state.transfers.insert(t.rec.id, t),
                Err(e) => tracing::warn!("cannot restore transfer: {e}"),
            }
        }
        for before in parts::latest(&mut state.transfers) {
            if let Err(e) = store.delete_transfer(&before) {
                tracing::warn!("forgetting the part {before}: {e}");
            }
        }
        let mut shown = Shown::default();
        state.transfers.values().for_each(|t| shown.add(t));
        state.transfers.sort();
        let inner = Arc::new_cyclic(|inner: &Weak<Inner>| Inner {
            signals: Arc::new(Signals::new({
                let inner = inner.clone();
                move |to, what| {
                    let inner = inner.upgrade().ok_or(Error::Closed)?;
                    Node { inner }.signal(to, &what)
                }
            })),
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
            closed,
            events,
            st: Locked::new(state),
            shown: RwLock::new(shown),
            listen_addrs: Mutex::new(self.extra_addresses),
            listeners: Mutex::new(Vec::new()),
            net: Mutex::new(NetWatch::default()),
            networks: watch::Sender::new(0),
            epoch: Instant::now(),
            codes: Mutex::new(HashMap::new()),
            shutdown,
            writing: RwLock::new(()),
            making: Mutex::default(),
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
    epoch: Instant,
    codes: Mutex<HashMap<String, CodeSlot>>,
    shutdown: watch::Sender<bool>,
    /// Held by whoever writes files without holding `st`. Nobody does any
    /// more once this node is shut down.
    writing: RwLock<()>,
    /// Held while the lists of a send are saved: see [`Node::prepared`].
    making: Mutex<()>,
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

/// What's left on the disk of a transfer that's over.
struct Left {
    id: TransferId,
    /// And whether it's known that they were there: if one isn't, its drive is
    /// away.
    dirs: Vec<(PathBuf, bool)>,
    /// There may be a lot in them.
    cancelled: bool,
    /// Its drive may be back soon.
    recent: bool,
    /// It's off the list, and only noted until they're gone.
    forget: bool,
}

impl std::fmt::Debug for Left {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let again = self.cancelled || self.recent;
        write!(f, "{} {again} {}", self.dirs.len(), self.forget)
    }
}

impl Left {
    fn made(id: TransferId, dir: PathBuf) -> Self {
        Self {
            id,
            dirs: vec![(dir, false)],
            cancelled: false,
            recent: false,
            forget: false,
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
    /// They couldn't be saved the last time.
    unsaved_peers: bool,
    dialing: HashSet<PeerId>,
    backoff: HashMap<PeerId, (Backoff, Instant)>,
    /// Why someone doesn't let us through to a device, as the user was told.
    refused: HashMap<PeerId, String>,
    /// When to look whether files to send can be read again.
    look_at: Option<Instant>,
    /// When to try again for more paths to a connected device.
    widen: HashMap<PeerId, (Backoff, Instant)>,
    next_sess: u64,
    /// Per-peer speed limit buckets.
    peer_up: HashMap<PeerId, Bucket>,
    peer_down: HashMap<PeerId, Bucket>,
    /// Sends whose files are still being hashed (or that failed or were
    /// cancelled while that ran).
    preparing: HashMap<TransferId, Prep>,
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
    /// Why nothing comes of it for now, and what can't be read, if one can tell
    /// by that when it's over.
    waits: Option<(Option<PathBuf>, String)>,
}

impl Prep {
    fn new(pending: PendingSend) -> Self {
        Self {
            pending,
            files: Vec::new(),
            sources: Vec::new(),
            progress: Arc::default(),
            status: Status::Offered,
            ahead: Ahead::default(),
            ready: None,
            waits: None,
        }
    }

    /// Nothing comes of it, unless the user tries again.
    fn fail(&mut self, reason: String) {
        self.pending.failed = Some(reason.clone());
        self.status = Status::Failed { reason };
        self.name();
    }

    /// Show what was picked, if nothing is known of the files.
    fn name(&mut self) {
        if self.files.is_empty() {
            let name = |p: &PathBuf| {
                let name = p.file_name()?.to_string_lossy().into_owned();
                Some((name, p.clone(), 0))
            };
            self.files = self.pending.paths.iter().filter_map(name).collect();
        }
    }

    fn hashing(&self) -> Option<Hashing> {
        if self.status != Status::Offered {
            return None;
        }
        let bytes = self.files.iter().map(|f| f.2).sum();
        let mut hashing = self.progress.of(bytes, self.files.len() as u32);
        let at = self.files.get(hashing.files_done as usize);
        hashing.current = at.map(|f| f.0.clone());
        Some(hashing)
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
    used: Instant,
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
    /// Devices to look for more paths to: those with files on the move.
    /// Also lets go of Bluetooth links no transfer needs any more, which
    /// would only drain batteries.
    fn more_paths(&mut self, me: PeerId, now: Instant, cfg: &NodeConfig) -> Vec<PeerId> {
        let mut busy: HashMap<PeerId, bool> = HashMap::new();
        for t in self.transfers.going() {
            if !t.rec.status.is_terminal() {
                let moving = t.rec.status == Status::Active && !t.local_paused();
                *busy.entry(t.rec.peer).or_default() |= moving && !t.rec.paused_remote;
            }
        }
        self.widen.retain(|p, _| busy.contains_key(p));
        for (p, list) in &mut self.sessions {
            for s in list {
                if busy.contains_key(p) || Kind::of(&s.info) != Kind::Nearby {
                    s.used = now;
                } else if now.duration_since(s.used) > NEARBY_IDLE {
                    let _ = s.close.send(true);
                }
            }
        }
        let mut out = Vec::new();
        for (p, _) in busy.into_iter().filter(|(_, moving)| *moving) {
            let has = self.sessions(&p).len();
            if !(1..cfg.max_sessions_per_peer).contains(&has) || self.dialing.contains(&p) {
                continue;
            }
            // Both sides want this. One goes first, or there would be two of
            // each path.
            let first = if me < p { now } else { now + WIDEN_SECOND };
            let (backoff, at) = self.widen.entry(p).or_insert_with(|| {
                (
                    Backoff::new(cfg.reconnect_base.max(WIDEN), cfg.reconnect_max),
                    first,
                )
            });
            if *at <= now {
                *at = now + backoff.next_delay();
                self.dialing.insert(p);
                out.push(p);
            }
        }
        out
    }
    /// How busy each session to `p` is. Chunks asked of one that went
    /// silent, while another delivers, are up for asking again.
    fn lanes(&mut self, p: &PeerId, sessions: &[Sess], now: Instant) -> Vec<Lane> {
        let mut load: HashMap<u64, (usize, u64)> = HashMap::new();
        let ours = || self.transfers.going().filter(|t| t.rec.peer == *p);
        for c in ours().flat_map(|t| t.inflight.values()) {
            let l = load.entry(c.sess).or_default();
            l.0 += 1;
            l.1 += c.len;
        }
        let mut lanes: Vec<Lane> = sessions
            .iter()
            .map(|s| {
                let (chunks, queued) = load.get(&s.id).copied().unwrap_or_default();
                Lane::new(s.id, &s.speed.lock().unwrap(), now, chunks, queued)
            })
            .collect();
        if lanes.iter().all(|l| l.silent || l.benched) {
            return lanes;
        }
        for (l, s) in lanes.iter_mut().zip(sessions).filter(|(l, _)| l.silent) {
            let mut speed = s.speed.lock().unwrap();
            speed.bench(now);
            *l = Lane::new(s.id, &speed, now, 0, 0);
            for t in self.transfers.going_mut().filter(|t| t.rec.peer == *p) {
                t.inflight.retain(|_, c| c.sess != s.id);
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

    /// What's known of a device, or a new entry for it, in place of the
    /// stranger that was gone for the longest time if there are too many.
    fn remember(&mut self, peer: PeerId) -> &mut PeerEntry {
        if !self.peers.contains_key(&peer) && self.peers.len() >= MAX_STRANGERS_KNOWN {
            let familiar = self.familiar();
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
            ..Default::default()
        })
    }

    /// Whether this device may connect. One stranger too many takes the place
    /// of the first that wants nothing.
    fn let_in(&mut self, peer: &PeerId) -> bool {
        if self.sessions.contains_key(peer) || self.sessions.len() < MAX_STRANGERS {
            return true;
        }
        let familiar = self.familiar();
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
        if !feats.has(FEAT_KNOWN) {
            return;
        }
        for t in self.transfers.going().filter(|t| t.rec.peer == *p) {
            let mut said = match t.rec.notify_pending {
                true => t.last_word(feats),
                false => Vec::new(),
            };
            // Also of one that failed: it may be tried again.
            let tried = matches!(t.rec.status, Status::Active | Status::Failed { .. });
            if tried && feats.has(FEAT_HAVE) {
                said.extend(t.have());
            }
            if !t.rec.status.is_final() {
                said.extend(t.unplaced());
                if feats.has(FEAT_LATER) {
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
        for s in sessions.filter(|s| s.feats.has(FEAT_KNOWN)) {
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
        let old = session.is_some_and(|s| !s.feats.has(FEAT_LATER));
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
        let there = there.find(|s| waits && s.feats.has(FEAT_LATER));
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
            Some(why) => pause_control(why, s.feats.all()),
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
        let me = self.clone();
        tokio::spawn(async move { me.announce().await });
    }

    /// Default directory for accepted transfers (per-peer and per-offer
    /// choices still take precedence).
    pub fn download_dir(&self) -> PathBuf {
        self.inner.download_dir.read().unwrap().clone()
    }

    pub fn set_download_dir(&self, dir: PathBuf) {
        *self.inner.download_dir.write().unwrap() = dir;
    }

    /// Peers currently seen nearby (LAN discovery and similar).
    pub async fn nearby(&self) -> Vec<PeerRecord> {
        let set = self.inner.discovery.read().unwrap().clone();
        set.nearby().await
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
        let dialing = {
            let mut st = self.inner.st.lock().unwrap();
            st.backoff.remove(&peer);
            st.dialing.contains(&peer)
        };
        // That one may have looked for it before it was there. The rest is
        // for the next tick.
        if dialing {
            let node = self.clone();
            tokio::spawn(async move { node.connect(peer).await });
        }
    }
    pub fn remove_discovery(&self, name: &str) {
        self.inner.discovery.write().unwrap().remove(name);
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
        PeerRecord {
            peer: self.peer_id(),
            seq: crate::store::now_millis(),
            expires_at: now + 3600,
            name,
            handle: None,
            addresses: self.listen_addresses(),
        }
        .sign_fitting(&self.inner.identity, |signed| Ok(signed.clone()))
    }

    /// Publish our record on every enabled discovery backend.
    pub async fn announce(&self) -> Vec<(&'static str, Result<()>)> {
        let set = self.inner.discovery.read().unwrap().clone();
        set.publish(|local| match local {
            true => self.signed_local_record(),
            false => self.signed_record(),
        })
        .await
    }

    /// Learn addresses for a peer (from a QR code, LAN, a contact card ...).
    pub fn add_peer_record(&self, rec: &PeerRecord) {
        let mut st = self.inner.st.lock().unwrap();
        let e = st.remember(rec.peer);
        let known = |e: &PeerEntry| {
            // In another order they aren't news.
            let addresses: HashSet<_> = e.addresses.iter().cloned().collect();
            (e.name.clone(), addresses)
        };
        let before = known(e);
        if e.name.is_none() {
            // Not every record comes signed and checked: a QR code, say.
            e.name = rec.name.as_deref().and_then(manifest::shown_name);
        }
        // The latest first: those it no longer has are the ones to forget.
        e.addresses.retain(|a| !rec.addresses.contains(a));
        e.addresses.splice(0..0, rec.addresses.iter().cloned());
        e.addresses.truncate(32);
        if before != known(e) {
            let _ = self.save_peers(&mut st);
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
        let mut st = self.inner.st.lock().unwrap();
        let new = !st.peers.contains_key(&peer);
        let e = st.peers.entry(peer).or_insert_with(|| PeerEntry {
            peer: Some(peer),
            ..Default::default()
        });
        let before = e.clone();
        f(e);
        e.peer = Some(peer);
        if *e == before && !new && !st.unsaved_peers {
            return Ok(());
        }
        let saved = self.save_peers(&mut st);
        drop(st);
        self.emit(Event::PeerUpdated { peer });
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
        drop(st);
        self.emit(Event::PeerUpdated { peer: *peer });
        saved.map(|()| true)
    }

    /// Block (or unblock) a device: no sessions with it, so no offers, and
    /// no mailbox deliveries. Blocking drops its trust and auto-accept,
    /// closes its sessions, and ends what was still going with it.
    pub fn block_peer(&self, peer: PeerId, blocked: bool) -> Result<()> {
        let saved = self.set_peer(peer, |e| {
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

    fn is_blocked(&self, peer: &PeerId) -> bool {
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
        let v: Vec<_> = st.peers.values().cloned().collect();
        let saved = self.inner.store.save_peers(&v);
        let first = !st.unsaved_peers;
        st.unsaved_peers = saved.is_err();
        saved.map_err(|e| {
            if first {
                tracing::warn!("saving peers: {e}");
            }
            Error::Other(format!(
                "That's so for now, but couldn't be saved yet, and would be undone by a restart: {e}"
            ))
        })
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
            loop {
                let link = tokio::select! {
                    r = l.accept() => r,
                    _ = shut.changed() => return,
                };
                match link {
                    Ok(link) => {
                        let n = node.clone();
                        tokio::spawn(async move {
                            if let Err(e) = n.accept_link(link).await {
                                tracing::debug!("inbound handshake failed: {e}");
                            }
                        });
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

    /// Dial all addresses at once, those found later as they come; first
    /// authenticated session wins (happy-eyeballs across IPs, transports and
    /// relays).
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
        let mut last = Error::NotFound("no dialable address".into());
        loop {
            tokio::select! {
                Some(mut found) = addrs.next() => {
                    found.retain(|a| tried.insert(a.clone()));
                    for (a, delay_ms) in self.dial_plan(&found) {
                        dials.push(async move {
                            // Stagger slightly so preferred (direct / highest-priority relay) addresses win ties.
                            if delay_ms > 0 {
                                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                            }
                            self.dial_one(&a, from, p).await
                        });
                    }
                }
                Some(dialed) = dials.next() => match dialed {
                    Ok(ch) => return Ok(ch),
                    Err(e) if telling(&e) >= telling(&last) => last = e,
                    Err(_) => {}
                },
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
        let session = st.sessions(&to).iter().find(|s| s.feats.has(FEAT_SIGNALS));
        let session = session.ok_or(Error::Closed)?;
        session.ctl.send(Msg::Signal { data });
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
        self.look_up(peer).await;
        let known = {
            let st = self.inner.st.lock().unwrap();
            st.peers.get(&peer).map(|e| e.addresses.clone())
        };
        let mut addrs = known.unwrap_or_default();
        // What we can agree on here needs no server for it.
        let agreeing = {
            let st = self.inner.st.lock().unwrap();
            let mut sessions = st.sessions(&peer).iter();
            sessions.any(|s| s.feats.has(FEAT_SIGNALS))
        };
        for t in self.inner.transports.all().iter().filter(|_| agreeing) {
            if let Some(address) = t.address_over_signals(&peer) {
                addrs.retain(|a| a.scheme() != address.scheme());
                addrs.push(address);
            }
        }
        // The best relays first: there may not be room for all.
        addrs.sort_by_key(|a| std::cmp::Reverse(self.inner.transports.address_priority(a)));
        let wants = wanted(Some(&addrs));
        let dials = wants.iter().map(|w| async {
            let mut some = addrs.clone();
            some.retain(|a| w.suits(a));
            let some = stream::iter([some]);
            if let Ok(ch) = self.dial_peer(peer, some, w.from()).await {
                let max = self.inner.cfg.max_sessions_per_peer;
                if self.inner.st.lock().unwrap().sessions(&peer).len() < max {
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
            let list = st.sessions.entry(remote).or_default();
            if list.len() >= self.inner.cfg.max_sessions_per_peer {
                if let Some(i) = (0..list.len()).min_by_key(|&i| list[i].id) {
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
                used: Instant::now(),
            });
            // Best kind first: control messages take the first. Of two alike
            // the older one may be dead, and the other side have moved on.
            list.sort_by_key(|s| (Kind::of(&s.info), std::cmp::Reverse(s.id)));
            st.backoff.remove(&remote);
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
            loop {
                let req = match asked2.next(|id| node.upload_wait(remote, id, 0)) {
                    Ok(req) => req,
                    Err(None) => {
                        asked2.more().await;
                        continue;
                    }
                    Err(Some(wait)) => {
                        // The limit may be raised or lifted before that.
                        let wait = wait.min(Duration::from_millis(500));
                        let _ = tokio::time::timeout(wait, asked2.more()).await;
                        continue;
                    }
                };
                match node.serve(remote, &req, &f2, &asked2).await {
                    Ok(Some((msg, wire))) => {
                        // What comes next waits for it.
                        node.upload_wait(remote, &req.id, wire);
                        if data_tx.send(msg).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => {}
                    Err(msg) => {
                        ctl2.send(msg);
                    }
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
                writes: Arc::new(Semaphore::new(WRITES)),
                packed: Arc::new(Semaphore::new(WAITING as usize)),
            };
            node.on_session_up(&ctx);
            let reason = loop {
                let next = async {
                    // Who sends has to wait for the disk.
                    drop(ctx.writes.acquire().await);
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
                    None => break "idle timeout".to_string(),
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
                    // A slow module slows down who sends, but not before a lot
                    // waits for it: it's not to blame for other transfers.
                    let size = (data.len() as u32).div_ceil(1024).min(WAITING);
                    let room = ctx.packed.clone().acquire_many_owned(size).await;
                    let (node, ctx) = (node.clone(), ctx.clone());
                    tokio::spawn(async move {
                        node.on_packed(&ctx, id, file, index, by, data).await;
                        drop(room);
                    });
                } else if let Err(e) = node.on_msg(&ctx, msg) {
                    break format!("protocol error: {e}");
                }
            };
            writer.abort();
            server.abort();
            node.on_session_down(remote, sid, reason);
        });
    }

    fn on_session_up(&self, ctx: &SessCtx) {
        let st = self.inner.st.lock().unwrap();
        let peer = ctx.peer;
        st.greet(&peer, &ctx.ctl);
        drop(st);
        self.pump_peer(&peer);
    }

    fn on_session_down(&self, peer: PeerId, sid: u64, reason: String) {
        let mut st = self.inner.st.lock().unwrap();
        if let Some(v) = st.sessions.get_mut(&peer) {
            v.retain(|s| s.id != sid);
            if v.is_empty() {
                st.sessions.remove(&peer);
                st.over.remove(&peer);
            }
        }
        // Requests outstanding on the dead session are re-issued at once.
        for t in st.transfers.going_mut().filter(|t| t.rec.peer == peer) {
            t.inflight.retain(|_, c| c.sess != sid);
            t.hash_inflight.retain(|_, (_, s, _)| *s != sid);
        }
        // What was said on it may be lost: say where we are on another.
        if let Some(s) = st.sessions(&peer).first().cloned() {
            st.greet(&peer, &s.ctl);
            st.explain(&peer, &s.feats, |m| s.ctl.send(m));
        }
        // Look for a replacement soon.
        st.widen.remove(&peer);
        drop(st);
        tracing::debug!("session {sid} to {peer:?} down: {reason}");
        self.emit(Event::SessionDown { peer, reason });
        self.pump_peer(&peer);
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
                let mut bits = FEAT_KNOWN;
                if features.iter().any(|f| f == "have") {
                    bits |= FEAT_HAVE;
                }
                if features.iter().any(|f| f == FEATURE_CDC) {
                    bits |= FEAT_CDC;
                }
                if features.iter().any(|f| f == "pause-why") {
                    bits |= FEAT_PAUSE_WHY;
                }
                if features.iter().any(|f| f == "pause-failed") {
                    bits |= FEAT_PAUSE_FAILED;
                }
                if features.iter().any(|f| f == "signals") {
                    bits |= FEAT_SIGNALS;
                }
                if features.iter().any(|f| f == "later") {
                    bits |= FEAT_LATER;
                }
                let there: HashMap<_, _> =
                    features.iter().filter_map(|f| change::feature(f)).collect();
                let mut changers = ctx.feats.changers.lock().unwrap();
                let same = *changers == there;
                *changers = there;
                drop(changers);
                let known = ctx.feats.bits.swap(bits, Ordering::Relaxed) & FEAT_KNOWN != 0;
                if !known || !same {
                    self.agree_anew(ctx.peer);
                }
                let st = self.inner.st.lock().unwrap();
                st.explain(&ctx.peer, &ctx.feats, |m| match known {
                    false => ctx.ctl.send(m),
                    // It can say hello as often as it likes.
                    true => ctx.ctl.reply(m),
                });
            }
            Msg::Signal { data } => {
                // One nobody here knows of isn't worth the session.
                if let Ok(what) = serde_json::from_slice(&data) {
                    self.inner.signals.heard(ctx.peer, what);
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
            } => self.on_hashes(ctx, id, file, start, hashes),
            Msg::Request { id, file, ranges } => self.on_request(ctx, id, file, ranges),
            Msg::Chunk {
                id,
                file,
                index,
                data,
            } => {
                let wire = data.len();
                self.on_chunk(ctx, id, file, index, data, wire)
            }
            Msg::ChunkZ {
                id,
                file,
                index,
                data,
            } => {
                // One that can't be undone is as wrong as one with other bytes.
                let raw = match self.misses(ctx, id, file, index) {
                    true => Zstd::unpack_now(&data).unwrap_or_default(),
                    false => Vec::new(),
                };
                self.on_chunk(ctx, id, file, index, raw, data.len())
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
            } => self.on_chunk_map(ctx, id, file, start, chunks),
            Msg::Profile { name } => self.on_profile(ctx, name),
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
        let theirs = theirs.filter(waits);
        let familiar = st.familiar();
        if familiar.contains(peer) {
            let lists = theirs.map(|t| t.signed.bytes.len()).chain([bytes]);
            let all: usize = lists.map(|bytes| bytes + KEPT_OF_OFFER).sum();
            return all <= MAX_WAITING_OFFERS;
        }
        if theirs.count() >= self.inner.cfg.max_pending_offers_per_peer {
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
            self.emit(Event::removed(id));
            if let Err(e) = self.forget(st, &id, true) {
                tracing::warn!("forgetting transfer {id}: {e}");
            }
        }
        true
    }

    /// Whether a chunk belongs to files that are being received from the
    /// session's peer, and isn't there yet.
    fn misses(&self, ctx: &SessCtx, id: TransferId, file: u32, index: u64) -> bool {
        let st = self.inner.st.lock().unwrap();
        let t = st.transfers.get(&id).filter(|t| t.rec.peer == ctx.peer);
        t.is_some_and(|t| t.misses(file, index))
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
        let mut t = Transfer::new(TransferRecord::incoming(&m), m, signed);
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
        let peer_entry = st.peers.get(&ctx.peer).cloned();
        let auto = peer_entry
            .as_ref()
            .is_some_and(|p| p.auto_accept && p.verified);
        if !auto {
            self.emit_offer(&st, &id);
        }
        drop(st);
        if auto {
            let dest = peer_entry.and_then(|p| p.dest_dir);
            // Fails only if the user was faster.
            let _ = self.accept_inner(
                id,
                AcceptOptions {
                    files: None,
                    dest_dir: dest,
                },
            );
        } else {
            ctx.ctl.reply(Msg::OfferReply {
                id,
                reply: OfferReply::Pending,
            });
        }
        Ok(())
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
                    t.asked = open;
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
        let reply = self.with_transfer(&ctx.peer, &id, |st, id| {
            let (t, store) = (st.transfers.get_mut(&id)?, self.inner.store.as_ref());
            let going = matches!(t.rec.status, Status::Active | Status::Offered);
            if t.rec.role != Role::Sender || !going || (lengths && !t.is_cdc()) {
                return None;
            }
            // One that can't be read has none, and one without content too.
            let gone = t.given_up(file);
            let reply = if lengths {
                let map = t.sender_chunk_map(file, store);
                map.filter(|map| !map.is_empty() || !gone).map(|map| {
                    let some = map[some(map.len())].iter();
                    Msg::ChunkMap {
                        id,
                        file,
                        start,
                        chunks: some.map(|&(_, len, h)| (len, h)).collect(),
                    }
                })
            } else {
                let hashes = t.sender_hashes(file, store);
                hashes
                    .filter(|h| !h.is_empty() || !gone)
                    .map(|h| Msg::Hashes {
                        id,
                        file,
                        start,
                        hashes: h[some(h.len())].to_vec(),
                    })
            };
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

    fn on_hashes(&self, ctx: &SessCtx, id: TransferId, file: u32, start: u64, hashes: Vec<Hash>) {
        let r = self.with_transfer(&ctx.peer, &id, |st, id| {
            let t = st.transfers.get_mut(&id).unwrap();
            t.on_hashes(file, start, hashes, self.inner.store.as_ref())
        });
        match r {
            Some(Err(e)) => self.on_metadata_error(&id, file, e),
            Some(Ok(())) => {
                self.seek(&id);
                self.pump_peer(&ctx.peer)
            }
            None => {}
        }
    }

    fn on_chunk_map(
        &self,
        ctx: &SessCtx,
        id: TransferId,
        file: u32,
        start: u64,
        chunks: Vec<(u32, Hash)>,
    ) {
        let r = self.with_transfer(&ctx.peer, &id, |st, id| {
            let t = st.transfers.get_mut(&id).unwrap();
            t.on_chunk_map(file, start, chunks, self.inner.store.as_ref())
        });
        match r {
            Some(Err(e)) => self.on_metadata_error(&id, file, e),
            Some(Ok(())) => {
                self.seek(&id);
                self.pump_peer(&ctx.peer)
            }
            None => {}
        }
    }

    fn on_request(&self, ctx: &SessCtx, id: TransferId, file: u32, ranges: Vec<ChunkRange>) {
        let mut elsewhere = Vec::new();
        let ok = self.with_transfer(&ctx.peer, &id, |st, id| {
            let others = st.sessions(&ctx.peer).iter().filter(|s| s.id != ctx.sid);
            elsewhere = others.map(|s| s.asked.clone()).collect();
            let t = &st.transfers[&id];
            t.rec.role == Role::Sender
                && t.rec.status == Status::Active
                && !t.local_paused()
                && !t.rec.paused_remote
                && t.rec.wants(file)
        });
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

    /// A chunk that was asked for, as it goes out, and its size on the wire.
    async fn serve(
        &self,
        peer: PeerId,
        req: &ServeReq,
        feats: &Feats,
        asked: &Asked,
    ) -> std::result::Result<Option<(Msg, u64)>, Msg> {
        let ServeReq { id, file, index } = *req;
        let read = self.read_chunk(peer, req, feats).inspect_err(|_| {
            // Said once, not for each chunk that was asked for.
            asked.withdraw(|other| (other.id, other.file) == (id, file));
        });
        let Some((mut data, name, worth)) = read? else {
            return Ok(None);
        };
        let raw = data.len();
        let changed = async {
            let (piece, mut by, mut helped) = (
                Piece {
                    id,
                    file,
                    index,
                    name,
                },
                Vec::new(),
                None,
            );
            for c in self.chain(&id).await? {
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
            Ok::<_, Error>((by, helped))
        };
        let (by, helped) = match changed.await {
            Ok(done) => done,
            Err(e) => {
                self.fail(&id, e.to_string());
                return Ok(None);
            }
        };
        let wire = data.len();
        self.note_sent(&id, file, index, raw, wire, helped);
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
                self.fail(&id, format!("{} made a chunk too large.", by.join(", ")));
                return Ok(None);
            }
            _ => Msg::Packed {
                id,
                file,
                index,
                by,
                data,
            },
        };
        Ok(Some((msg, wire as u64)))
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
            let Some((off, len, expect)) =
                t.sender_chunk_spec(req.file, req.index, self.inner.store.as_ref())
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
            t.peer_acks |= feats.has(FEAT_HAVE);
            (t.rec.sources[f].clone(), off, len, expect, offered, worth)
        };
        let mut buf = vec![0u8; len as usize];
        let reason = match read_source(&path, &mut buf, off) {
            Ok(()) if manifest::chunk_hash(&buf) == expect => {
                return Ok(Some((buf, offered, worth)))
            }
            Ok(()) => changed(&path),
            Err(e) => match self.waits_for(req, &path, &e, feats.has(FEAT_LATER)) {
                Some(said) => return said.map_or(Ok(None), Err),
                None if e.kind() == std::io::ErrorKind::UnexpectedEof => changed(&path),
                None => manifest::not_sent(&manifest::unreadable(&path, &e)),
            },
        };
        self.fail_file(&req.id, req.file, reason);
        Ok(None)
    }

    /// Sender: whether to wait for a file that can't be read, and what to say of
    /// that. If all of them may be away, a network drive say, all of it waits.
    /// If it's only this one it comes last, if the receiver can do that. Nobody
    /// gives up on it before the user, who gets to know of it.
    fn waits_for(
        &self,
        req: &ServeReq,
        path: &Path,
        e: &std::io::Error,
        later: bool,
    ) -> Option<Option<Msg>> {
        let Some(place) = self.with(&req.id, |t| t.place().to_owned()) else {
            return Some(None);
        };
        let unread = Unread::of(&place, path, e);
        let away = unread == Unread::Away;
        let why = match unread {
            Unread::Itself if later => {
                let why = manifest::unreadable(path, e);
                let said = self.with(&req.id, |t| t.not_read(req.file, req.index, why));
                return said.map_or(Some(None), |said| said.map(Some));
            }
            Unread::Other | Unread::Itself => return None,
            Unread::Away => {
                format!(
                    "{} isn't there right now (a removed drive?)",
                    place.display()
                )
            }
            Unread::Else => {
                let name = path.file_name().unwrap_or(path.as_os_str());
                format!("{} can't be read right now: {e}", name.to_string_lossy())
            }
        };
        let reason = {
            let mut st = self.inner.st.lock().unwrap();
            let Some(t) = st.transfers.get_mut(&req.id) else {
                return Some(None);
            };
            // Others may have found the same.
            if t.rec.paused_local {
                return Some(None);
            }
            if t.unread.iter().any(|(f, _)| *f == req.file) {
                return None;
            }
            if away && t.away == Away::Without {
                return None;
            }
            if away {
                t.away = Away::Told;
            }
            t.unread.push((req.file, req.index));
            format!("{why}. Paused: it goes on by itself once that's over. Resume to go on without what can't be read.")
        };
        self.pause_with_reason(req.id, reason);
        Some(None)
    }

    /// What's paused because something isn't there, unless someone has looked
    /// lately.
    fn missing(&self) -> Vec<(TransferId, Missing)> {
        let mut st = self.inner.st.lock().unwrap();
        let now = Instant::now();
        if st.look_at.is_some_and(|at| at > now) {
            return Vec::new();
        }
        let left = std::mem::take(&mut st.left);
        if !left.is_empty() {
            st.look_at = Some(now + Duration::from_secs(10));
            self.delete(left);
        }
        let store = self.inner.store.as_ref();
        let waits = st.transfers.going_mut().filter(|t| {
            let waits = t.rec.paused_local && t.rec.paused_reason.is_some();
            let looks = !t.rec.paused_local && t.folder != Folder::There;
            t.rec.status == Status::Active && (waits || looks)
        });
        let mut all: Vec<_> = waits
            .filter_map(|t| {
                let id = t.rec.id;
                if t.rec.role == Role::Receiver {
                    return (t.folder != Folder::There).then_some((id, Missing::Folder));
                }
                let told = t.aside.told_unread().map(|(f, (index, _))| (*f, *index));
                let told: Vec<_> = told.take(1000).collect();
                // After a restart nobody knows any more: any file will do.
                let one = t.unread.last().copied().unwrap_or_default();
                let mut at = |(file, index)| {
                    let path = t.rec.sources.get(file as usize)?.clone();
                    let (off, len, _) = t.sender_chunk_spec(file, index, store).unwrap_or_default();
                    Some((path, off, len))
                };
                let what = match told.is_empty() {
                    true => Missing::All(at(one)?),
                    false => Missing::Some(told.into_iter().filter_map(at).collect()),
                };
                Some((id, what))
            })
            .collect();
        let waits = |(id, p): (&TransferId, &Prep)| {
            let (path, _) = p.waits.as_ref()?;
            let is = p.status == Status::Offered;
            Some((
                *id,
                Missing::Some(vec![(path.clone().filter(|_| is)?, 0, 0)]),
            ))
        };
        all.extend(st.preparing.iter().filter_map(waits));
        // A disk may take its time: not twice at once.
        if !all.is_empty() {
            st.look_at = Some(now + Duration::from_secs(3600));
        }
        all
    }

    /// Whether that's there now, and then on with it.
    fn look_again(&self, missing: Vec<(TransferId, Missing)>) {
        for (id, what) in missing {
            let place = self.with(&id, |t| t.place().to_owned());
            let place = place.unwrap_or_default();
            let read = |(path, off, len): &(PathBuf, u64, u32)| {
                let read = match len {
                    0 => reads(path),
                    _ => read_source(path, &mut vec![0; *len as usize], *off),
                };
                read.map_err(|e| Unread::of(&place, path, &e))
            };
            let back = match &what {
                Missing::Folder => {
                    self.look_for(id);
                    continue;
                }
                Missing::Some(files) => files
                    .iter()
                    .any(|f| matches!(read(f), Ok(()) | Err(Unread::Other))),
                Missing::All(file) => !matches!(read(file), Err(Unread::Away | Unread::Else)),
            };
            if back {
                let _ = self.set_paused(id, false, true);
            }
        }
        self.inner.st.lock().unwrap().look_at = Some(Instant::now() + Duration::from_secs(10));
    }

    /// Receiver: go on if the folder it's for is there again, or if the user
    /// doesn't want to wait for it.
    fn look_for(&self, id: TransferId) {
        self.apart("look", move |node, _| {
            let of = node.with(&id, |t| Some((t.staging_dir()?, t.nth(), t.placed())));
            let Some((dir, nth, placed)) = of.flatten() else {
                return;
            };
            let found = Found::at((&dir, nth), placed);
            node.then(("found", found), move |node, (_, found)| {
                let store = node.inner.store.as_ref();
                let how = node.with(&id, |t| (t.rec.peer, t.back(found, store)));
                match how {
                    Some((peer, Some(Ok(())))) => {
                        node.recheck(Some(id));
                        // Some of it is being read again.
                        node.emit_update(&id);
                        let _ = node.set_paused(id, false, true);
                        node.go_on(&id, &peer);
                    }
                    Some((_, Some(Err(why)))) => {
                        node.recheck(Some(id));
                        node.pause_with_reason(id, why);
                    }
                    // As soon as it's done with what it's doing.
                    Some(_) if node.with(&id, |t| t.is_busy()) == Some(true) => {
                        node.inner.st.lock().unwrap().look_at = None;
                    }
                    _ => {}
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

    /// Sender: remember a chunk went out, and report progress now and then
    /// (the receiver reports its own as chunks arrive).
    fn note_sent(
        &self,
        id: &TransferId,
        file: u32,
        index: u64,
        raw: usize,
        wire: usize,
        compressed: Option<bool>,
    ) {
        let progress = {
            let mut st = self.inner.st.lock().unwrap();
            let Some(t) = st.transfers.get_mut(id) else {
                return;
            };
            t.raw_bytes += raw as u64;
            t.wire_bytes += wire as u64;
            t.unread.retain(|(f, _)| *f != file);
            t.aside.unread.remove(&file);
            if let Some(z) = t.zstats.get_mut(file as usize) {
                z.tries += 1;
                match compressed {
                    Some(true) => z.misses = 0,
                    Some(false) => z.misses = z.misses.saturating_add(1),
                    None => {}
                }
            }
            let Some(count) = t.file_chunk_count(file as usize) else {
                return;
            };
            let Some(slot) = t.sent.get_mut(file as usize) else {
                return;
            };
            let bm = slot.get_or_insert_with(|| Bitmap::new(count));
            if index >= count || bm.get(index) {
                return;
            }
            bm.set(index);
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
            t.inflight.retain(|(f, _), _| *f != file);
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
                let t = st.transfers.get_mut(id).unwrap();
                self.hand_over(t);
                self.clear(t);
                st.tell_end(id);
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
        let Some(name) = name.and_then(|n| manifest::shown_name(&n)) else {
            return;
        };
        let changed = {
            let mut st = self.inner.st.lock().unwrap();
            match st.peers.get_mut(&ctx.peer) {
                Some(e) if !e.nickname && e.name.as_deref() != Some(name.as_str()) => {
                    e.name = Some(name);
                    let _ = self.save_peers(&mut st);
                    true
                }
                _ => false,
            }
        };
        if changed {
            self.emit(Event::PeerUpdated { peer: ctx.peer });
            let ids: Vec<TransferId> = self
                .inner
                .st
                .lock()
                .unwrap()
                .transfers
                .values()
                .filter(|t| t.rec.peer == ctx.peer)
                .map(|t| t.rec.id)
                .collect();
            for id in ids {
                self.emit_update(&id);
            }
        }
    }

    fn on_file_failed(&self, ctx: &SessCtx, id: TransferId, file: u32, reason: String) {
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
            let all = rf.is_some_and(|rf| rf.hashes.is_some() && rf.bitmap.is_full());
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
                return t.waits_without(file).then_some(None);
            }
            let why = t.only_unread();
            if why.is_none() {
                let control = Control::Resume;
                ctx.ctl.reply(Msg::Control { id, control });
            }
            why.map(Some)
        });
        match paused.flatten() {
            Some(Some(why)) => self.pause_with_reason(id, why),
            Some(None) => _ = self.set_paused(id, false, true),
            None => {}
        }
        self.pump_peer(&ctx.peer);
    }

    fn on_chunk(
        &self,
        ctx: &SessCtx,
        id: TransferId,
        file: u32,
        index: u64,
        data: Vec<u8>,
        wire: usize,
    ) {
        let r = self.with_transfer(&ctx.peer, &id, |st, id| {
            if let Some(s) = st.sessions(&ctx.peer).iter().find(|s| s.id == ctx.sid) {
                let mut speed = s.speed.lock().unwrap();
                let asked = st
                    .transfers
                    .get(&id)
                    .and_then(|t| t.inflight.get(&(file, index)));
                let asked = asked.filter(|c| c.sess == ctx.sid).map(|c| c.at);
                speed.arrived(Instant::now(), data.len() as u64, asked);
            }
            let t = st.transfers.get_mut(&id).unwrap();
            t.wire_bytes += wire as u64;
            t.raw_bytes += data.len() as u64;
            t.expects(file, index)
        });
        let Some(expected) = r else {
            return;
        };
        let peer = ctx.peer;
        let done = move |node: &Node, wrote| {
            if node.wrote(id, file, wrote) {
                node.pump_peer(&peer);
            }
        };
        if !matches!(expected, Ok(Some(_))) {
            return done(self, expected.map(|_| None));
        }
        // There is one: nothing more is read while there isn't.
        let slot = ctx.writes.clone().try_acquire_owned();
        self.apart(("write", expected), move |node, (_, expected)| {
            let wrote = node.write(expected, &data);
            node.then(("wrote", wrote), move |node, (_, wrote)| {
                done(node, wrote);
                drop(slot);
            });
        });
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

    /// A chunk has been written, or couldn't be. Says whether it goes on.
    fn wrote(&self, id: TransferId, file: u32, wrote: Wrote) -> bool {
        let r = {
            let mut st = self.inner.st.lock().unwrap();
            let Some(t) = st.transfers.get_mut(&id) else {
                return false;
            };
            match wrote {
                Ok(Some((w, done))) => t.wrote(w, done, &self.inner.cfg),
                Ok(None) => Ok(ChunkOutcome::default()),
                Err(e) => Err(e),
            }
        };
        self.took(id, file, r)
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
        self.apart(("save", all), move |node, (_, all)| {
            let every = node.inner.cfg.flush_every;
            let unsaved = node.with(&id, |t| t.take_unsaved(all, every)).flatten();
            let kept = unsaved.and_then(|all| node.make_safe(&id, all));
            node.then(("saved", kept), move |node, (_, kept)| {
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
        let made = t.rec.made.clone().map(|dir| (dir, false));
        Left {
            id: t.rec.id,
            dirs: (made.into_iter())
                .chain(staging.map(|dir| (dir, t.rec.there)))
                .collect(),
            cancelled,
            recent: t.rec.updated_at + crate::store::ENDED_FOR > crate::store::now_secs(),
            forget: false,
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
                // It may have been offered or tried once more meanwhile.
                let again = {
                    let st = node.inner.st.lock().unwrap();
                    let t = st.transfers.get(&id);
                    let p = st.preparing.get(&id);
                    t.is_some_and(|t| !t.rec.status.is_final())
                        || p.is_some_and(|p| p.status == Status::Offered)
                };
                if again {
                    continue;
                }
                // Not if its drive is away.
                let gone = |(dir, was): &(PathBuf, bool)| match std::fs::remove_dir_all(dir) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        !was || dir.parent().is_some_and(|within| within.exists())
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
    fn took(&self, id: TransferId, file: u32, r: Result<ChunkOutcome>) -> bool {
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
                return false;
            }
            Err(e @ Error::Io(_)) => {
                // Disk full, folder gone, no permission: nothing received so
                // far is lost, so pause with the reason instead of failing.
                if let Some(stop) = self.with(&id, |t| t.not_saved(file, &e, false)).flatten() {
                    self.stop(id, stop, true);
                }
                return false;
            }
            Err(e) => {
                self.fail(&id, e.to_string());
                return false;
            }
            Ok(out) => self.apply_outcome(id, out),
        }
        true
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
            let mut st = self.inner.st.lock().unwrap();
            if let Some(t) = st.transfers.get_mut(&id) {
                self.hand_over(t);
                self.clear(t);
            }
            st.tell_end(&id);
            drop(st);
            self.emit_update(&id);
        }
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
            t.ensure_sender_meta(file, self.inner.store.as_ref());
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
            if c == (Control::PauseFor { why }) && ctx.feats.has(FEAT_LATER) {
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
            // Its folder may be on a drive that's away.
            left.forget = left.cancelled && !left.dirs.is_empty();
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

    fn pump_peer(&self, peer: &PeerId) {
        let copies = {
            let mut st = self.inner.st.lock().unwrap();
            let sessions: Vec<Sess> = st.sessions(peer).to_vec();
            if sessions.is_empty() {
                return;
            }
            let going = st.transfers.going().filter(|t| {
                t.rec.peer == *peer
                    && t.rec.role == Role::Receiver
                    && t.rec.status == Status::Active
            });
            // They share the connections, and the speed they may have: the one
            // with the least on the way asks first, and of those the one that
            // has waited longest, or one could take all there is.
            let coming = |t: &Transfer| t.inflight.values().map(|c| c.len).sum::<u64>();
            let mut ids: Vec<_> = going.map(|t| (coming(t), t.turn, t.rec.id)).collect();
            ids.sort();
            let mut copies = Vec::new();
            let keeps = self.inner.changers.all().iter().any(|c| c.does().keep);
            let limit = self.inner.policy.limits().download;
            let mut app = self.inner.policy.buckets.lock().unwrap();
            let peer_limit = st.peers.get(peer).and_then(|p| p.limits.download);
            let now = Instant::now();
            let st = &mut *st;
            let mut lanes = st.lanes(peer, &sessions, now);
            let asked = st.transfers.going().filter(|t| t.rec.peer == *peer);
            let asked = asked.flat_map(|t| t.hash_inflight.values());
            let mut room = MAX_ASKED.saturating_sub(asked.map(|(.., size)| size).sum());
            for (.., id) in ids {
                let t = st.transfers.get_mut(&id).unwrap();
                // Download limits pace what we ask for: the sender only
                // sends what was requested.
                let peer_bucket = st.peer_down.entry(*peer).or_default();
                let allowance = tightest([
                    app.1.available(limit, now),
                    peer_bucket.available(peer_limit, now),
                    t.bucket.available(t.rec.rate_limit, now),
                ]);
                let budget = allowance.map(|a| if a > 0.0 { a.ceil() as u64 } else { 0 });
                let mut requested = 0u64;
                for (si, m) in t.pump(
                    &self.inner.cfg,
                    keeps,
                    &mut lanes,
                    budget,
                    &mut room,
                    &mut requested,
                ) {
                    sessions[si].ctl.send(m);
                }
                if requested > 0 {
                    t.turn = Some(now);
                    app.1.charge(limit, requested, now);
                    peer_bucket.charge(peer_limit, requested, now);
                    t.bucket.charge(t.rec.rate_limit, requested, now);
                }
                // Chunks identical to ones we already hold are copied
                // locally instead of fetched.
                if !t.copies.is_empty() {
                    t.copying = true;
                    copies.push((id, std::mem::take(&mut t.copies)));
                }
            }
            for (l, s) in lanes.iter().zip(&sessions) {
                if l.was_idle && l.chunks > 0 {
                    s.speed.lock().unwrap().asked(now);
                }
            }
            copies
        };
        let peer = *peer;
        for (id, copies) in copies {
            self.apart(("copy", copies), move |node, (_, copies)| {
                for copy in copies {
                    node.copy(&id, copy);
                }
                if let Some(t) = node.inner.st.lock().unwrap().transfers.get_mut(&id) {
                    t.copying = false;
                }
                node.pump_peer(&peer);
            });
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
        let hash = w.what.known.hash;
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
            true => _ = self.wrote(*id, at.0, done),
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
            let mut last_announce: Option<Instant> = None;
            let mut awake = crate::store::now_secs();
            loop {
                tokio::select! {
                    _ = iv.tick() => {},
                    _ = shut.changed() => return,
                }
                // The device slept, or a phone froze the app: what was
                // connected may be gone without a word.
                let now = crate::store::now_secs();
                if now > std::mem::replace(&mut awake, now) + 15 {
                    node.network_changed();
                }
                node.tick();
                let missing = node.missing();
                if !missing.is_empty() {
                    let node = node.clone();
                    tokio::task::spawn_blocking(move || node.look_again(missing));
                }
                node.prepare_parts();
                node.watch_network();
                if last_announce.is_none_or(|t| t.elapsed() > Duration::from_secs(600)) {
                    last_announce = Some(Instant::now());
                    let n = node.clone();
                    tokio::spawn(async move { n.announce().await });
                }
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
        self.inner.net.lock().unwrap().probe = Some(Probe {
            began: Instant::now(),
            since_ms,
            halfway: None,
        });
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
            for s in st.sessions.values().flatten() {
                let n = PROBE_PING | since_ms;
                s.ctl.send(Msg::Ping { n });
            }
        }
        for transport in self.inner.transports.all() {
            transport.network_changed();
        }
        self.inner.networks.send_modify(|n| *n += 1);
        let node = self.clone();
        tokio::spawn(async move { node.announce().await });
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
            let sends = st.preparing.iter().filter(|(_, p)| !p.pending.later());
            let sends = sends.filter_map(|(id, p)| Some((*id, p.hashing()?)));
            let checks = st.transfers.going();
            let checks = checks.filter_map(|t| Some((t.rec.id, t.hashing()?)));
            sends.chain(checks).collect()
        };
        for (id, hashing) in hashing {
            self.emit(Event::Hashing { id, hashing });
        }
        let now = Instant::now();
        let mut to_dial = Vec::new();
        let to_widen;
        let mut peers_to_pump = HashSet::new();
        let mut ready = Vec::new();
        let mut more = Vec::new();
        let mut failed = Vec::new();
        let mut only = Vec::new();
        let mut keep = Vec::new();
        {
            let mut st = self.inner.st.lock().unwrap();
            if st.unsaved_peers {
                let _ = self.save_peers(&mut st);
            }
            let timeout = self.inner.cfg.request_timeout;
            let st = &mut *st;
            let node_limit = self.inner.policy.limits().download.is_some();
            for s in st.sessions.values().flatten() {
                s.speed.lock().unwrap().look(now);
            }
            for t in st.transfers.going_mut() {
                if t.stale && t.save_at.is_none_or(|at| at <= now) {
                    let _ = t.save_record(self.inner.store.as_ref());
                }
                // A download held back by a speed limit asks for more as its
                // allowance comes back.
                let limited = node_limit
                    || t.rec.rate_limit.is_some()
                    || st
                        .peers
                        .get(&t.rec.peer)
                        .is_some_and(|p| p.limits.download.is_some());
                if limited && t.rec.role == Role::Receiver && t.rec.status == Status::Active {
                    peers_to_pump.insert(t.rec.peer);
                }
                let before = t.inflight.len() + t.hash_inflight.len();
                let paths = st.sessions.get(&t.rec.peer).map_or(&[][..], |s| s);
                let is_coming = |sess: u64, at: Instant| {
                    paths.iter().any(|s| {
                        let speed = s.speed.lock().unwrap();
                        s.id == sess && speed.is_coming(now, at, timeout)
                    })
                };
                t.inflight
                    .retain(|_, c| now < c.until || is_coming(c.sess, c.at));
                t.hash_inflight.retain(|_, (at, sess, _)| {
                    now.duration_since(*at) < timeout || is_coming(*sess, *at)
                });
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
                    && st.sessions.get(&t.rec.peer).is_some_and(|s| s.len() > 1);
                let fewer = before != t.inflight.len() + t.hash_inflight.len();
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
                let Some(s) = sessions.iter().find(|s| s.feats.has(FEAT_HAVE)) else {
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
            let wanted: HashSet<PeerId> = st
                .transfers
                .going()
                .filter(|t| t.wants_connection())
                .map(|t| t.rec.peer)
                .collect();
            for p in wanted {
                let blocked = st.peers.get(&p).is_some_and(|e| e.blocked);
                if blocked || !st.sessions(&p).is_empty() || st.dialing.contains(&p) {
                    continue;
                }
                let due = st.backoff.get(&p).is_none_or(|(_, at)| *at <= now);
                if due {
                    st.dialing.insert(p);
                    to_dial.push(p);
                }
            }
            to_widen = st.more_paths(self.peer_id(), now, &self.inner.cfg);
            st.transfers.sort();
        }
        for (id, more) in more {
            self.emit_progress(id, more);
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
        for p in to_dial {
            let n = self.clone();
            tokio::spawn(async move {
                let r = n.connect(p).await;
                let mut st = n.inner.st.lock().unwrap();
                st.dialing.remove(&p);
                if let Err(e) = r {
                    let (cfg_base, cfg_max) =
                        (n.inner.cfg.reconnect_base, n.inner.cfg.reconnect_max);
                    let entry = st
                        .backoff
                        .entry(p)
                        .or_insert_with(|| (Backoff::new(cfg_base, cfg_max), Instant::now()));
                    let d = entry.0.next_delay();
                    entry.1 = Instant::now() + d;
                    tracing::debug!("reconnect to {p:?} failed ({e}); retry in {d:?}");
                    if let Error::Refused(why) = e {
                        let told = st.refused.insert(p, why.clone());
                        drop(st);
                        if told.as_ref() != Some(&why) {
                            n.emit(Event::Warning {
                                id: None,
                                peer: Some(p),
                                message: format!("Not connected yet: {why}"),
                            });
                        }
                    }
                }
            });
        }
        for p in to_widen {
            let n = self.clone();
            tokio::spawn(async move {
                n.add_paths(p).await;
                n.inner.st.lock().unwrap().dialing.remove(&p);
            });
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
        let id = self
            .register_send(self.pending_send(peer, paths, opts))
            .await?;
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
            chunk_size: opts.chunk_size,
            created_at: crate::store::now_secs(),
            modules: Some(opts.modules.unwrap_or_else(|| self.inner.changers.usual())),
            part: None,
            failed: None,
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
        let paths = pending.paths.clone();
        let (node, chunk) = (self.clone(), pending.chunk_size);
        let anyway = listed.is_some_and(|progress| {
            let mut st = self.inner.st.lock().unwrap();
            st.prep(&pending.id, progress)
                .is_some_and(|p| p.ahead.anyway)
        });
        let (paths, files, ahead) = tokio::task::spawn_blocking(move || -> Result<_> {
            let mut out = Vec::with_capacity(paths.len());
            for p in paths {
                match std::fs::canonicalize(&p) {
                    Ok(real) => out.push(real),
                    // Listed, for both users to know of it.
                    Err(_) if anyway => out.push(p),
                    Err(e) => return Err(Error::Unreadable(p, e)),
                }
            }
            let (files, ahead) = node.first_files(&out, chunk, anyway)?;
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
        let id = pending.id;
        {
            let mut st = self.inner.st.lock().unwrap();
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
            let mut prep = Prep::new(pending);
            prep.list(files);
            prep.ahead = ahead;
            st.preparing.insert(id, prep);
        }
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

    async fn hash_and_offer(
        &self,
        tid: TransferId,
        progress: &Arc<manifest::HashProgress>,
    ) -> Result<()> {
        let modules = self.change_first(tid, progress).await?;
        let (pending, sources, total, use_cdc) = {
            let mut st = self.inner.st.lock().unwrap();
            let peer = st.prep(&tid, progress).ok_or_else(stopped)?.pending.peer;
            let use_cdc = self.inner.cfg.chunking == ChunkingMode::Cdc && {
                let ss = st.sessions(&peer);
                ss.is_empty() || ss.iter().any(|s| s.feats.has(FEAT_CDC))
            };
            let p = &st.preparing[&tid];
            (
                p.pending.clone(),
                p.sources.clone(),
                p.files.iter().map(|f| f.2).sum(),
                use_cdc,
            )
        };
        let peer = pending.peer;
        let id = self.inner.identity.clone();
        let fitting = || manifest::chunk_size_for(total, self.inner.cfg.chunk_size);
        let chunk = pending.chunk_size.unwrap_or_else(fitting);
        // Of so many files, one that can't be read doesn't stop the others. Nor
        // of a few, if the user knows. Then also what may be back later.
        let leaves = {
            let mut st = self.inner.st.lock().unwrap();
            let p = st.prep(&tid, progress);
            let some = |p: &&mut Prep| p.ahead.anyway || p.ahead.parts(&p.pending).0.is_some();
            p.filter(some).map(|p| p.ahead.anyway)
        };
        let (msg, paths) = (pending.message.clone(), pending.paths.clone());
        let (policy, reads) = (self.inner.policy.clone(), progress.clone());
        let hashing = tokio::task::spawn_blocking(move || -> Result<_> {
            let mut unread = BTreeMap::new();
            let failed = leaves.map(|anyway| (&mut unread, &*paths, anyway));
            let (version, chunk) = match use_cdc {
                true => (PROTOCOL_VERSION_CDC, cdc::CDC_MAX_SIZE),
                false => (PROTOCOL_VERSION, chunk),
            };
            let mut m = Manifest::new(&id, version, Some(peer), chunk, msg);
            let hashes = if use_cdc {
                let shared = policy.cutting.reader(reads.clone());
                Prepared::Cdc(m.add(&sources, &reads, failed, |path, meta| {
                    shared.read((path, meta, chunk), |p| manifest::cut_file(path, p))
                })?)
            } else {
                let shared = policy.hashing.reader(reads.clone());
                Prepared::Fixed(m.add(&sources, &reads, failed, |path, meta| {
                    shared.read((path, meta, chunk), |p| manifest::hash_file(path, chunk, p))
                })?)
            };
            // But it does if all that was picked is out of reach.
            if !unread.is_empty() && !paths.iter().any(|p| p.exists()) {
                let gone = std::io::ErrorKind::NotFound.into();
                return Err(Error::Unreadable(paths[0].clone(), gone));
            }
            Ok((m, hashes, unread))
        });
        let hashing = async { joined(hashing.await) };
        let ((mut m, hashes, failed), ()) =
            tokio::try_join!(hashing, self.count_all(&tid, progress))?;
        m.transfer_id = tid;
        let (part, next, walk, sources, passed) = {
            let mut st = self.inner.st.lock().unwrap();
            let p = st.prep(&tid, progress).ok_or_else(stopped)?;
            let (part, next) = p.ahead.parts(&p.pending);
            let sources = p.sources.iter().map(|s| s.path.clone()).collect();
            (part, next, p.ahead.walk.take(), sources, p.ahead.passed)
        };
        m.part = part;
        m.validate()?;
        // Better now than once it was accepted there.
        if self.knows(&peer) {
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
            next,
            ..TransferRecord::incoming(&m)
        };
        let ready = Ready {
            rec,
            manifest: m,
            signed,
            hashes,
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
        let saved = ready.save(store);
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
        // Last: from then on it doesn't start over after a crash.
        store.save_transfer(&t.rec)?;
        st.preparing.remove(&tid);
        // Held from the start on a metered network (see accept).
        t.held = self.inner.policy.holding() && !t.rec.allow_metered;
        let held = t.held.then(|| t.pause_why());
        let manifest = t.signed.clone();
        self.keep(st, t);
        st.send_peer(&peer, Msg::Offer { manifest });
        if let Some(why) = held {
            st.send_pause(&peer, tid, why);
        }
        st.backoff.remove(&peer);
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
            Error::Unreadable(path, _) => Some(reads(path).is_err().then(|| path.clone())),
            _ => None,
        };
        let reason = {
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
                    let what = match (&path, more) {
                        (Some(_), true) => "it goes on by itself once that's over. Resume to go on without what can't be read",
                        (Some(_), false) => "it goes on by itself once that's over",
                        (None, true) => "resume to try again, and to go on without what can't be read by then",
                        (None, false) => "resume to try again",
                    };
                    let reason = format!("{e}. Nothing was sent yet. Paused: {what}.");
                    p.name();
                    p.waits = Some((path, reason.clone()));
                    reason
                }
            };
            if p.waits.is_none() {
                // Under the lock: whoever sees it failed finds nothing to resume.
                p.fail(reason.clone());
                let _ = self.inner.store.save_pending_send(&p.pending);
            }
            reason
        };
        self.emit(Event::Warning {
            id: Some(*id),
            peer: None,
            message: reason,
        });
        self.emit_update(id);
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
        let is = match waits {
            Some(_) => !over && p.waits.is_some(),
            None => over,
        };
        if !is {
            return None;
        }
        *p = Prep::new(PendingSend {
            failed: None,
            ..p.pending.clone()
        });
        p.ahead.anyway = waits == Some(true);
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
                let failed = p.failed.is_some();
                if let Some(reason) = p.failed.clone() {
                    prep.fail(reason);
                }
                st.preparing.insert(p.id, prep);
                if failed {
                    continue;
                }
            }
            let node = self.clone();
            tokio::spawn(async move { node.run_send(p).await });
        }
    }

    /// Accept an offer (optionally a subset, optionally into a chosen dir).
    pub fn accept(&self, id: TransferId, opts: AcceptOptions) -> Result<()> {
        self.accept_inner(id, opts)
    }

    fn accept_inner(&self, id: TransferId, opts: AcceptOptions) -> Result<()> {
        let dest = opts.dest_dir.or_else(|| {
            let st = self.inner.st.lock().unwrap();
            let t = st.transfers.get(&self.now(id));
            t.map(|t| self.dest_of(&st, &t.rec))
        });
        let dest = dest.ok_or_else(no_transfer)?;
        let there = dest.exists();
        let dest = (dest, there);
        let (id, peer) = {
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
            t.take(files.clone(), dest, self.inner.store.as_ref());
            t.touch(self.inner.store.as_ref());
            // Held from the start on a metered network, before anything is
            // asked for; the tick would only catch it up to 500 ms later.
            t.held = self.inner.policy.holding() && !t.rec.allow_metered;
            let held = t.held.then(|| t.pause_why());
            let peer = t.rec.peer;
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
            (id, peer)
        };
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
        let (peer, signed, sources, m) = {
            let st = self.inner.st.lock().unwrap();
            let t = st.transfers.get(&self.now(id)).ok_or_else(no_transfer)?;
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
            (
                t.rec.peer,
                t.signed.clone(),
                t.rec.sources.clone(),
                t.manifest.clone(),
            )
        };
        let total: u64 = m.files.iter().map(|f| f.size).sum::<u64>()
            + signed.bytes.len() as u64
            + 256 * m.files.len() as u64;
        if total + sealed::SEAL_OVERHEAD as u64 > max_bytes as u64 {
            return Err(Error::Unsupported(format!(
                "transfer too large for the mailbox ({total} > {max_bytes} bytes)"
            )));
        }
        let payload = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
            let mut data = Vec::with_capacity(m.files.len());
            for (f, path) in m.files.iter().zip(&sources) {
                let bytes = std::fs::read(path)?;
                if bytes.len() as u64 != f.size || !verify_sealed_file(&m, f, &bytes) {
                    return Err(Error::Integrity(format!(
                        "source file {} changed after it was offered",
                        path.display()
                    )));
                }
                data.push(serde_bytes::ByteBuf::from(bytes));
            }
            Ok(postcard::to_stdvec(&SealedPayload {
                manifest: signed,
                files: data,
            })?)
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
        let p: SealedPayload = postcard::from_bytes(&plain)?;
        let m = p.manifest.verify()?;
        let me = self.peer_id();
        if m.recipient != Some(me) {
            return Err(Error::Auth(
                "sealed transfer is addressed to another device".into(),
            ));
        }
        if p.files.len() != m.files.len() || m.part.is_some() {
            return Err(Error::malformed("sealed transfer file count mismatch"));
        }
        for (i, (f, data)) in m.files.iter().zip(&p.files).enumerate() {
            if data.len() as u64 != f.size || !verify_sealed_file(&m, f, data) {
                return Err(Error::Integrity(format!(
                    "sealed file {i} does not match its manifest"
                )));
            }
        }
        let id = m.transfer_id;
        let sender = m.sender;
        let age = crate::store::now_secs().saturating_sub(m.created_at);
        let mut st = self.inner.st.lock().unwrap();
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
        let known = known.map(|t| t.signed.bytes == p.manifest.bytes && !t.rec.status.is_final());
        if known == Some(false) {
            return Ok(None);
        }
        if st.peers.get(&sender).is_some_and(|p| p.blocked) {
            return Err(Error::Auth("sealed transfer from a blocked device".into()));
        }
        if known.is_none() && !self.make_room(&mut st, &sender, p.manifest.bytes.len()) {
            let why = "too many offers from this device wait for an answer";
            return Err(Error::Refused(why.into()));
        }
        let path = self.sealed_path(&id);
        std::fs::create_dir_all(path.parent().unwrap())?;
        crate::store::write_atomic(&path, boxed)?;
        if known.is_some() {
            drop(st);
            self.fill_from_sealed(&id);
            self.emit_update(&id);
            return Ok(None);
        }
        let store = self.inner.store.as_ref();
        let rec = TransferRecord::incoming(&m);
        store.save_manifest(&id, &p.manifest)?;
        store.save_transfer(&rec)?;
        st.transfers.insert(id, Transfer::new(rec, m, p.manifest));
        st.remember(sender).last_seen = crate::store::now_secs();
        let peer_entry = st.peers.get(&sender).cloned();
        let auto = peer_entry
            .as_ref()
            .is_some_and(|p| p.auto_accept && p.verified);
        if !auto {
            self.emit_offer(&st, &id);
        }
        drop(st);
        if auto {
            let dest = peer_entry.and_then(|p| p.dest_dir);
            self.accept_inner(
                id,
                AcceptOptions {
                    files: None,
                    dest_dir: dest,
                },
            )?;
        }
        Ok(Some(id))
    }

    /// Write the accepted files of a transfer from the box a mailbox had, if
    /// there is one.
    fn fill_from_sealed(&self, id: &TransferId) {
        let path = self.sealed_path(id);
        let Ok(boxed) = std::fs::read(&path) else {
            return;
        };
        let payload = sealed::open(&self.inner.identity, &boxed).and_then(|plain| {
            let p: SealedPayload = postcard::from_bytes(&plain)?;
            Ok((p.manifest.verify()?, p.files))
        });
        let (m, files) = match payload {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!("what the mailbox had of {id} is damaged, the sender has to: {e}");
                let _ = std::fs::remove_file(&path);
                return;
            }
        };
        let store = self.inner.store.as_ref();
        for (f, data) in (0..).zip(&files) {
            let pieces = pieces(&m, data);
            match self.going(id, |t| t.on_pieces(f, &pieces, store)) {
                Some(Ok(())) => {}
                Some(Err(e)) => return self.on_metadata_error(id, f, e),
                None => return,
            }
            let mut rest = &data[..];
            for (index, (len, _)) in (0..).zip(pieces) {
                let (piece, after) = rest.split_at(len as usize);
                rest = after;
                let Some(expected) = self.going(id, |t| t.expects(f, index)) else {
                    return;
                };
                let wrote = self.write(expected, piece);
                if !self.wrote(*id, f, wrote) {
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
    /// and then give those their place. Not all are open at once: some systems
    /// allow only 256.
    fn secure(&self, id: TransferId, from: Option<u32>, mut whole: Vec<u32>) {
        self.apart(("finish", from), move |node, (_, from)| {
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
            let more = ready.len() == FINISH_TOGETHER;
            let Some(kept) = node.make_safe(&id, ready) else {
                return;
            };
            node.then(("kept", kept), move |node, (_, kept)| {
                whole.extend(node.kept(&id, kept, false));
                match more {
                    true => node.secure(id, last, whole),
                    false => node.give_places(id, whole),
                }
            });
        });
    }

    /// Move these to where they belong. The disk may take its time for that:
    /// others go on meanwhile, and may end the transfer.
    fn give_places(&self, id: TransferId, whole: Vec<u32>) {
        let wanted = self.with(&id, |t| t.places(&whole)).unwrap_or_default();
        let found = wanted.into_iter().map(|(f, from, to)| {
            let spot = to.and_then(|to| {
                // Or a folder would be made where its drive belongs.
                if !from.exists() {
                    return Err(std::io::Error::from(std::io::ErrorKind::NotFound).into());
                }
                if let Some(dir) = to.parent() {
                    std::fs::create_dir_all(dir)?;
                }
                #[cfg(all(test, target_os = "linux"))]
                disk::takes(&to)?;
                Ok(Spot::at(&to))
            });
            (f, from, spot)
        });
        let found = found.collect();
        let noted = self.with(&id, |t| {
            let noted = t.note(found, self.inner.store.as_ref());
            (noted, t.staging.clone())
        });
        let Some(((moves, stop), staging)) = noted else {
            return;
        };
        self.then(("move", moves, stop), move |node, (_, moves, stop)| {
            let writing = node.inner.writing.read().unwrap();
            if node.is_shut_down() {
                return;
            }
            let over = || staging.over.load(Ordering::SeqCst) || node.is_shut_down();
            let moved = moves.into_iter().map(|m| {
                let mut there = match over() {
                    true => Ok(false),
                    false => match m.to.fill(&m.from, &over) {
                        Err(_) if over() => Ok(false),
                        there => there.map(|there| there.is_some()),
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
                (m.file, m.to, there)
            });
            let moved: Vec<Moved> = moved.collect();
            // Before it's said that they're there.
            let dirs = moved.iter().filter_map(|(_, to, _)| to.path().parent());
            let dirs = Vec::from_iter(HashSet::<_>::from_iter(dirs));
            fsio::at_once(&dirs, |dir| fsio::sync_dir(dir));
            drop(writing);
            node.then(("moved", moved, stop), move |node, (_, moved, stop)| {
                node.moved(id, moved, stop);
            });
        });
    }

    fn moved(&self, id: TransferId, moved: Vec<Moved>, stop: Option<Stop>) {
        let done = self.with(&id, |t| {
            let inner = &self.inner;
            let out = t.moved(moved, stop, &inner.changers, inner.store.as_ref());
            (t.rec.peer, out)
        });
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
        self.set_paused(id, true, false)
    }

    pub fn resume(&self, id: TransferId) -> Result<()> {
        self.set_paused(id, false, false)
    }

    /// `over`: only if it's still for the reason given, which is over.
    fn set_paused(&self, id: TransferId, paused: bool, over: bool) -> Result<()> {
        if !paused && self.prepare_again(&id, Some(!over)) {
            return Ok(());
        }
        let peer = {
            let mut st = self.inner.st.lock().unwrap();
            let id = self.now(id);
            let t = st.transfers.get_mut(&id).ok_or_else(no_transfer)?;
            if t.rec.status.is_terminal() {
                return Err(Error::Other("This transfer has already finished.".into()));
            }
            if over {
                if t.rec.paused_reason.is_none() {
                    return Ok(());
                }
                t.unread.clear();
                t.away = Away::No;
                t.aside.unread.clear();
                if t.rec.role == Role::Sender {
                    t.aside.told.clear();
                }
            }
            t.later = None;
            if !paused && !over {
                // The user knows what isn't there, and wants the rest.
                if t.away == Away::Told {
                    t.away = Away::Without;
                }
                t.anyway |= t.rec.role == Role::Sender && t.waits_for_next();
            }
            if !paused && !t.aside.told.is_empty() {
                t.try_aside();
            }
            match (&t.folder, paused) {
                (Folder::There, _) => t.tried = false,
                // It isn't known yet whether that's possible.
                (folder, false) => {
                    let away = Some(t.is_away());
                    let knows = t.rec.paused_reason == away;
                    let knows = knows && *folder == Folder::Unknown(t.is_away());
                    t.folder = if knows || *folder == Folder::Without {
                        Folder::Without
                    } else {
                        Folder::Unknown(t.is_away())
                    };
                    t.anyway |= std::mem::take(&mut t.told_unread);
                    t.rec.paused_reason = away;
                    drop(st);
                    self.emit_update(&id);
                    self.look_for(id);
                    return Ok(());
                }
                (Folder::Without, true) => t.folder = Folder::Unknown(t.is_away()),
                (Folder::Unknown(_) | Folder::New, true) => {}
            }
            let was = t.local_paused();
            t.rec.paused_local = paused;
            t.rec.paused_reason = None;
            t.pause_reassert = Some(Instant::now() + self.inner.cfg.keepalive);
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
        let paused = {
            let mut st = self.inner.st.lock().unwrap();
            let Some(t) = st.transfers.get_mut(&id) else {
                return;
            };
            let same = t.rec.paused_local && t.rec.paused_reason.as_ref() == Some(&reason);
            if same || t.rec.status.is_terminal() {
                return;
            }
            let was = t.local_paused();
            t.rec.paused_local = true;
            t.rec.paused_reason = Some(reason.clone());
            t.pause_reassert = Some(Instant::now() + self.inner.cfg.keepalive);
            t.inflight.clear();
            t.touch(self.inner.store.as_ref());
            let peer = t.rec.peer;
            let why = t.pause_why();
            st.send_pause(&peer, id, why);
            !was
        };
        if paused {
            self.emit(Event::Warning {
                id: Some(id),
                peer: None,
                message: reason,
            });
        }
        self.emit_update(&id);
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
        let peer = {
            let mut st = self.inner.st.lock().unwrap();
            let id = self.now(id);
            let t = st.transfers.get_mut(&id).ok_or_else(no_transfer)?;
            t.rec.rate_limit = limit.filter(|&l| l > 0);
            t.touch(self.inner.store.as_ref());
            t.rec.peer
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

    /// How long to wait before sending `n` more bytes of `id` to `peer`.
    fn upload_wait(&self, peer: PeerId, id: &TransferId, n: u64) -> Duration {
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
        let mut open = Vec::new();
        let mut cut = Vec::new();
        let jobs: Vec<Check> = {
            let mut st = self.inner.st.lock().unwrap();
            let mut jobs = Vec::new();
            for t in st.transfers.going_mut() {
                if only.is_some_and(|id| t.rec.id != id) {
                    continue;
                }
                cut.append(&mut t.cut);
                if t.folder != Folder::There {
                    continue;
                }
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
            jobs.sort_by_key(|(first, _)| *first);
            jobs.into_iter().map(|(_, job)| job).collect()
        };
        for &id in &open {
            self.finish_ready(id);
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
        self.check(jobs.into(), open);
    }

    /// Read these, one after the other, and then look for what else is here of
    /// the transfers in `open`.
    fn check(&self, jobs: VecDeque<Check>, open: Vec<TransferId>) {
        self.apart(("check", jobs), move |node, (_, mut jobs)| {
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
            node.then(("checked", job, bad), move |node, (_, job, bad)| {
                node.checked(&job, bad);
                node.check(jobs, open);
            });
        });
    }

    /// Those that aren't there after all.
    fn read_again(&self, job: &Check) -> std::io::Result<Vec<u64>> {
        #[cfg(all(test, target_os = "linux"))]
        disk::waits();
        let read = |n: u64| _ = job.with.bytes.fetch_add(n, Ordering::Relaxed);
        let open = || {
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
        if closed.is_some() && closed == Stamp::of(&file.metadata()?) {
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

    // ----- queries ---------------------------------------------------------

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
            .filter_map(|id| self.summary_locked(&st, id))
            .collect();
        v.sort_by_key(|s| std::cmp::Reverse(s.created_at));
        v
    }

    pub fn transfer(&self, id: &TransferId) -> Option<TransferSummary> {
        let st = self.inner.st.lock().unwrap();
        self.summary_locked(&st, &self.now(*id))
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
        if let Some(transfer) = self.summary_locked(st, id) {
            self.emit(Event::OfferReceived { transfer });
        }
    }

    /// While it can't change, so that what's told is in the order it was: a
    /// transfer that's gone doesn't come back.
    fn emit_update(&self, id: &TransferId) {
        let st = self.inner.st.lock().unwrap();
        if let Some(transfer) = self.summary_locked(&st, &self.now(*id)) {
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

    fn summary_locked(&self, st: &State, id: &TransferId) -> Option<TransferSummary> {
        let Some(t) = st.transfers.get(id) else {
            return st.preparing.get(id).map(|p| self.prep_summary(st, id, p));
        };
        if t.rec.removed {
            return None;
        }
        let peer = st.peers.get(&t.rec.peer);
        let dest = self.dest_of(st, &t.rec);
        let files = t
            .manifest
            .files
            .iter()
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
                    accepted,
                    bytes_done: t.file_bytes_done(i),
                    destination: if t.rec.role == Role::Receiver {
                        t.rec
                            .finished
                            .get(i)
                            .cloned()
                            .flatten()
                            .or_else(|| manifest::safe_join(&dest, &f.path).ok())
                    } else {
                        t.rec.sources.get(i).cloned()
                    },
                    complete: t.file_complete(i),
                    failed: t.rec.failed.get(&(i as u32)).cloned(),
                    priority: t.priority(i as u32),
                }
            })
            .collect();
        Some(TransferSummary {
            id: t.shown(),
            as_of: events::now(),
            role: t.rec.role,
            peer: t.rec.peer,
            peer_name: peer.and_then(|p| p.name.clone()),
            peer_fingerprint: t.rec.peer.fingerprint(),
            peer_verified: peer.is_some_and(|p| p.verified),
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
        })
    }

    /// A send still being prepared (or that stopped while it was).
    fn prep_summary(&self, st: &State, id: &TransferId, p: &Prep) -> TransferSummary {
        let peer_id = p.pending.peer;
        let peer = st.peers.get(&peer_id);
        let bytes_total = p.files.iter().map(|f| f.2).sum();
        TransferSummary {
            id: *id,
            as_of: events::now(),
            role: Role::Sender,
            peer: peer_id,
            peer_name: peer.and_then(|p| p.name.clone()),
            peer_fingerprint: peer_id.fingerprint(),
            peer_verified: peer.is_some_and(|p| p.verified),
            sas: PeerId::sas(&self.peer_id(), &peer_id),
            status: p.status.clone(),
            paused_local: p.waits.is_some(),
            paused_remote: false,
            remote_pause: None,
            message: p.pending.message.clone(),
            files: p
                .files
                .iter()
                .enumerate()
                .map(|(i, (name, path, size))| FileSummary {
                    index: i as u32,
                    path: name.clone(),
                    size: *size,
                    root: String::new(),
                    mime: None,
                    accepted: true,
                    bytes_done: 0,
                    destination: Some(path.clone()),
                    complete: false,
                    failed: None,
                    priority: FilePriority::Normal,
                })
                .collect(),
            parts: None,
            bytes_total,
            bytes_done: 0,
            dest_dir: None,
            paths: Vec::new(),
            created_at: p.pending.created_at,
            paused_reason: p.waits.as_ref().map(|(_, why)| why.clone()),
            waiting_for_unmetered: false,
            allow_metered: false,
            rate_limit: None,
            checking: false,
            checking_progress: None,
            preparing: p.hashing(),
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

/// A chunk asked for: of which session, and when to ask again.
struct InFlight {
    at: Instant,
    until: Instant,
    sess: u64,
    len: u64,
}

/// How much of what a peer asked for may wait to be sent before we stop
/// listening to it. More than a device asks for at once (see [`MAX_ASKED`]),
/// or two that ask each other for a lot would both stop.
const MAX_DUE: usize = 4 << 20;
/// How many chunks are on their way for one transfer at most, however small.
const MAX_INFLIGHT: usize = 512;
/// How many chunks that can't be asked for are looked at each time, from the start
/// and from where that got to.
const LOOK: usize = 1 << 14;
/// Chunks of one connection that are checked and written side by side.
const WRITES: usize = 4;
/// Kilobytes of chunks of one connection that may wait for modules.
const WAITING: u32 = 32 << 10;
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
    /// What the peer said it supports in its Hello (FEAT_* bits).
    feats: Arc<Feats>,
    probe_ack: Arc<AtomicU64>,
    /// Chunks on their way to the disk.
    writes: Arc<Semaphore>,
    /// Kilobytes of chunks that wait for a module.
    packed: Arc<Semaphore>,
}

#[derive(Default)]
struct Feats {
    bits: AtomicU8,
    /// Its modules that change chunks, and what each says.
    changers: Mutex<HashMap<String, String>>,
}

impl Feats {
    fn all(&self) -> u8 {
        self.bits.load(Ordering::Relaxed)
    }
    fn has(&self, bit: u8) -> bool {
        self.bits.load(Ordering::Relaxed) & bit != 0
    }
}

/// First try for more paths to a connected device, then less often.
const WIDEN: Duration = Duration::from_secs(5);
/// How much later the second of the two devices first tries.
const WIDEN_SECOND: Duration = Duration::from_secs(4);
/// How long a Bluetooth link stays after its last transfer.
const NEARBY_IDLE: Duration = Duration::from_secs(30);

/// Its Hello came.
const FEAT_KNOWN: u8 = 1;
const FEAT_HAVE: u8 = 2;
const FEAT_CDC: u8 = 4;
const FEAT_PAUSE_WHY: u8 = 8;
const FEAT_PAUSE_FAILED: u8 = 16;
const FEAT_SIGNALS: u8 = 32;
const FEAT_LATER: u8 = 64;

/// A pause, with as much of the reason as a peer with `feats` can read.
fn pause_control(why: PauseWhy, feats: u8) -> Control {
    match why {
        PauseWhy::Failed if feats & FEAT_PAUSE_FAILED == 0 => Control::Pause,
        _ if feats & FEAT_PAUSE_WHY == 0 => Control::Pause,
        why => Control::PauseFor { why },
    }
}

/// How a file is cut up.
fn pieces(m: &Manifest, data: &[u8]) -> Vec<(u32, Hash)> {
    if m.version == PROTOCOL_VERSION_CDC {
        let [min, avg, max] = [cdc::CDC_MIN_SIZE, cdc::CDC_AVG_SIZE, cdc::CDC_MAX_SIZE];
        let cut = cdc::chunk_bytes(data, min as usize, avg as usize, max as usize);
        return cut.into_iter().map(|c| (c.len, c.hash)).collect();
    }
    let cut = data.chunks(m.chunk_size as usize);
    cut.map(|c| (c.len() as u32, manifest::chunk_hash(c)))
        .collect()
}

fn verify_sealed_file(m: &Manifest, entry: &FileEntry, data: &[u8]) -> bool {
    let pieces = pieces(m, data);
    entry.root
        == match m.version {
            PROTOCOL_VERSION_CDC => cdc::cdc_file_root_from_pairs(&pieces),
            _ => {
                let hashes: Vec<Hash> = pieces.into_iter().map(|p| p.1).collect();
                manifest::file_root(m.chunk_size, entry.size, &hashes)
            }
        }
}

fn pairs_to_layout(pairs: &[(u32, Hash)]) -> Option<Vec<(u64, u32, Hash)>> {
    let mut out = Vec::with_capacity(pairs.len());
    let mut off = 0u64;
    for &(len, hash) in pairs {
        if len == 0 || len > manifest::MAX_CHUNK_SIZE {
            return None;
        }
        out.push((off, len, hash));
        off = off.checked_add(len as u64)?;
    }
    Some(out)
}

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
            if *f == file {
                if let Some(r) = ranges.last_mut() {
                    if r.start + r.count as u64 == index && r.count < u32::MAX {
                        r.count += 1;
                        continue;
                    }
                }
                if ranges.len() < MAX_RANGES {
                    ranges.push(ChunkRange {
                        start: index,
                        count: 1,
                    });
                    continue;
                }
            }
        }
        out.push(Msg::Have {
            id,
            file,
            ranges: vec![ChunkRange {
                start: index,
                count: 1,
            }],
        });
    }
    out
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

/// How many files at most wait to be finished together: each is open until then,
/// and some systems allow no more than 256.
const FINISH_TOGETHER: usize = 64;

/// What the peer is told of a file whose hashes aren't there any more.
const LOST: &str = "What's in it was lost. Send it again.";

/// How many chunks may be wrong before it's no use asking again: they're
/// checked before they're sent, so none should be.
const MAX_BAD: u32 = if cfg!(test) { 2 } else { 8 };

#[cfg(test)]
type Apart = Box<dyn FnOnce(&Node) + Send>;

struct RecvFile {
    hashes: Option<Vec<Hash>>,
    /// It's only one chunk, and that's the file's own hash, not the chunk's:
    /// nobody has to be asked for it.
    alone: bool,
    partial: Vec<Hash>,
    chunk_map: Option<Vec<(u64, u32, Hash)>>,
    partial_chunks: Vec<(u32, Hash)>,
    partial_chunk_bytes: u64,
    bitmap: Bitmap,
    noted: OnceLock<Arc<Noted>>,
    handle: Option<Arc<Staged>>,
    /// Chunks that are here, but may not stay (see [`staged`]).
    fresh: Vec<u64>,
    /// Some of them were written before it was closed.
    again: bool,
    /// How often chunks that were here were lost.
    lost: u32,
    /// Since when some of it may have to be saved.
    since: Instant,
}

impl RecvFile {
    fn close(&mut self) -> Option<Arc<Staged>> {
        self.again |= !self.fresh.is_empty();
        self.handle.take()
    }
}

struct Transfer {
    rec: TransferRecord,
    manifest: Manifest,
    signed: SignedManifest,
    digest: Hash,
    /// Sender: chunk hashes (v2 fixed, lazily loaded from the store).
    hashes: Vec<Option<Arc<Vec<Hash>>>>,
    /// Sender: `(offset, len, hash)` chunk layout (v3 CDC, lazily loaded from the store).
    chunk_maps: Vec<Option<Arc<Vec<(u64, u32, Hash)>>>>,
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
    seek: Vec<u32>,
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
    /// Receiver: when it last asked for chunks.
    turn: Option<Instant>,
    /// Receiver: chunks filled by copying, per file, and their bytes.
    deduped: Vec<Option<Bitmap>>,
    dedup_bytes: u64,
    inflight: HashMap<(u32, u64), InFlight>,
    /// Receiver: chunks that are being written.
    writing: HashSet<(u32, u64)>,
    /// When hashes were asked for, on which session, and how much that is.
    hash_inflight: HashMap<u32, (Instant, u64, usize)>,
    last_progress: Option<Instant>,
    /// More is there by now than was said then.
    untold: bool,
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
    /// Sender: whether the place that all of its files are in is there.
    away: Away,
    /// Receiver: what a move to another disk may have left when it was cut
    /// short.
    cut: Vec<PathBuf>,
    /// How far that check has got: (progress, bytes to check, files to check).
    check_progress: Option<(Arc<manifest::HashProgress>, u64, u32)>,
    /// Sender: the user there is being asked.
    asked: bool,
    /// Sender: finds the files of the next part.
    walk: Option<manifest::Sources>,
    /// Sender: when to prepare the next part again.
    later: Option<parts::Later>,
    /// Sender: files, and which chunk, that it's paused for because they can't
    /// be read for the moment. If the user goes on with it anyway, those are
    /// given up on.
    unread: Vec<(u32, u64)>,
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
    /// Receiver: for those who write what came of it.
    staging: Arc<Staging>,
    /// Receiver: chunks are being copied from identical ones.
    copying: bool,
    /// What's saved of it isn't what's so.
    stale: bool,
    /// When to try that again.
    save_at: Option<Instant>,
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
    /// A file to read, and where in it: they're all away.
    All((PathBuf, u64, u32)),
    /// One of these.
    Some(Vec<(PathBuf, u64, u32)>),
}

/// Sender: whether the place that all files are in is there.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Away {
    No,
    /// It isn't, and its user has been told.
    Told,
    /// They want to go on without what can't be read.
    Without,
}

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
        write!(f, "{n} of {} {} for {with:?}", self.file, self.anyway)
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
        if data.len() != len as usize || !self.what.known.is(data) {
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
        write!(f, "chunk {} of {}", self.what.index, self.file)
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
            format!("FileShare isn't allowed to write to {dir} (to save \"{file}\"). Paused: allow access or pick another folder, then resume.")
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

/// Whether that can be read: a folder too, as far as that is known without
/// reading all of it.
fn reads(path: &Path) -> std::io::Result<()> {
    match path.is_dir() {
        true => std::fs::read_dir(path).map(drop),
        false => manifest::open(path).map(drop),
    }
}

fn read_source(path: &Path, buf: &mut [u8], off: u64) -> std::io::Result<()> {
    fsio::read_at(&manifest::open(path)?, buf, off)?;
    meter().add(Io::DiskRead, buf.len());
    Ok(())
}

impl Transfer {
    fn new(rec: TransferRecord, manifest: Manifest, signed: SignedManifest) -> Self {
        let n = manifest.files.len();
        Self {
            digest: signed.digest(),
            rec,
            manifest,
            signed,
            hashes: vec![None; n],
            chunk_maps: vec![None; n],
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
            seek: Vec::new(),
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
            inflight: HashMap::new(),
            writing: HashSet::new(),
            hash_inflight: HashMap::new(),
            pause_reassert: None,
            open: None,
            last_progress: None,
            untold: false,
            bucket: Bucket::default(),
            held: false,
            checking: HashSet::new(),
            check_progress: None,
            asked: false,
            walk: None,
            later: None,
            unread: Vec::new(),
            place: None,
            handing: false,
            handed: 0,
            unsaved: BTreeSet::new(),
            turn: None,
            keeping: false,
            finishing: false,
            moving: Vec::new(),
            folder: Folder::default(),
            anyway: false,
            away: Away::No,
            told_unread: false,
            cut: Vec::new(),
            save_at: None,
            tried: false,
            staging: Arc::default(),
            copying: false,
            stale: false,
        }
    }

    fn restore(
        rec: TransferRecord,
        signed: SignedManifest,
        store: &dyn StateStore,
        me: &PeerId,
    ) -> Result<Self> {
        let m = signed.verify()?;
        if rec.owner(&m).is_some_and(|owner| owner != *me) {
            return Err(Error::Auth("it's another identity's".into()));
        }
        if m.transfer_id != rec.id {
            return Err(Error::Integrity("record/manifest id mismatch".into()));
        }
        let mut t = Self::new(rec, m, signed);
        // Older versions took one part for all of it.
        let more = t.manifest.part.as_ref().is_some_and(|p| p.last.is_none());
        if more && t.rec.role == Role::Receiver && t.rec.status == Status::Completed {
            t.rec.status = Status::PartDone;
        }
        if t.rec.role == Role::Receiver && !t.rec.accepted.is_empty() {
            let going = t.staging_dir().filter(|_| t.rec.status == Status::Active);
            if let Some(staging) = going {
                t.find(&Found::at((&staging, t.nth()), Vec::new()), store);
                if let (Some(_), Folder::There) = (&t.rec.paused_reason, &t.folder) {
                    t.folder = Folder::New;
                    t.checking.clear();
                } else if t.folder != Folder::There && !t.rec.paused_local {
                    t.rec.paused_local = true;
                    t.rec.paused_reason = Some(t.is_away());
                }
            } else if !t.rec.status.is_final() {
                t.init_receiver(store, None);
                t.checking.clear();
                if matches!(t.rec.status, Status::Failed { .. }) {
                    t.folder = Folder::New;
                }
            }
        }
        Ok(t)
    }

    fn staging_dir(&self) -> Option<PathBuf> {
        self.rec
            .dest_dir
            .as_ref()
            .map(|d| d.join(format!(".fileshare-{}", self.shown())))
    }

    /// What a chunk of a file is known by, if that is known.
    fn known(&self, fi: usize, index: u64) -> Option<Known> {
        let rf = self.files.get(fi)?.as_ref()?;
        let size = self.manifest.files[fi].size;
        Some(Known {
            hash: *rf.hashes.as_ref()?.get(index as usize)?,
            alone: rf.alone.then_some((self.manifest.chunk_size, size)),
        })
    }

    /// The chunk there, once it's known what it is.
    fn span(&self, fi: usize, index: u64) -> Option<Span> {
        let (at, len) = self.chunk_span(fi, index)?;
        let known = self.known(fi, index)?;
        Some(Span {
            index,
            at,
            len,
            known,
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

    fn is_cdc(&self) -> bool {
        self.manifest.version == PROTOCOL_VERSION_CDC
    }

    /// Nothing is to be done about it any more.
    fn is_over(&self) -> bool {
        let owes = self.rec.notify_pending || !self.rec.owed.is_empty() || self.stale;
        self.rec.status.is_final() && !owes
    }

    /// Only what's shown of it is needed from here on.
    fn let_go(&mut self) {
        self.hashes = Vec::new();
        self.chunk_maps = Vec::new();
        self.files = Vec::new();
        self.sent = Vec::new();
        self.acked = Vec::new();
        self.zstats = Vec::new();
        self.unreported = Vec::new();
        self.have_at = HashMap::new();
        self.inflight = HashMap::new();
        self.hash_inflight = HashMap::new();
        self.kept = HashSet::new();
        self.open = None;
        self.walk = None;
        if self.dedup_bytes == 0 {
            self.deduped = Vec::new();
        }
    }

    fn file_chunk_count(&self, fi: usize) -> Option<u64> {
        if fi >= self.manifest.files.len() {
            return None;
        }
        if !self.is_cdc() {
            return Some(self.manifest.chunk_count(fi));
        }
        match self.rec.role {
            Role::Sender => self.chunk_maps.get(fi)?.as_ref().map(|m| m.len() as u64),
            Role::Receiver => self
                .files
                .get(fi)?
                .as_ref()?
                .chunk_map
                .as_ref()
                .map(|m| m.len() as u64),
        }
    }

    /// The hashes of a file's chunks as they were saved, if they're right.
    fn saved_hashes(&self, file: u32, store: &dyn StateStore) -> Option<Vec<Hash>> {
        let entry = self.manifest.files.get(file as usize)?;
        let saved = store.load_hashes(&self.rec.id, file).ok()?;
        let saved = saved.unwrap_or_default();
        let root = manifest::file_root(self.manifest.chunk_size, entry.size, &saved);
        (root == entry.root).then_some(saved)
    }

    /// Where the chunks of a file begin, how long each is, and its hash: as
    /// they were saved, if they're right.
    fn saved_map(&self, file: u32, store: &dyn StateStore) -> Option<Vec<(u64, u32, Hash)>> {
        let entry = self.manifest.files.get(file as usize)?;
        let saved = store.load_chunk_map(&self.rec.id, file).ok()?;
        let saved = saved.unwrap_or_default();
        let size: u64 = saved.iter().map(|&(len, _)| len as u64).sum();
        let right = size == entry.size && cdc::cdc_file_root_from_pairs(&saved) == entry.root;
        pairs_to_layout(&saved).filter(|_| right)
    }

    /// The same of a file that was received. Not if it's only a chunk, and
    /// nobody has asked for its hash.
    fn made_of(&self, file: u32, store: &dyn StateStore) -> Vec<(u64, u32, Hash)> {
        let known = self.files.get(file as usize).and_then(|f| f.as_ref());
        if self.is_cdc() {
            let known = known.and_then(|f| f.chunk_map.clone());
            return known
                .or_else(|| self.saved_map(file, store))
                .unwrap_or_default();
        }
        let known = known.filter(|f| !f.alone).and_then(|f| f.hashes.clone());
        let hashes = known.or_else(|| self.saved_hashes(file, store));
        let place = |(i, h)| Some((self.chunk_span(file as usize, i)?, h));
        let all = (0..).zip(hashes.unwrap_or_default()).filter_map(place);
        all.map(|((at, len), h)| (at, len, h)).collect()
    }

    fn chunk_span(&self, fi: usize, index: u64) -> Option<(u64, u32)> {
        if fi >= self.manifest.files.len() {
            return None;
        }
        if !self.is_cdc() {
            if index >= self.manifest.chunk_count(fi) {
                return None;
            }
            return Some((
                index * self.manifest.chunk_size as u64,
                self.manifest.chunk_len(fi, index),
            ));
        }
        let &(off, len, _) = match self.rec.role {
            Role::Sender => self.chunk_maps.get(fi)?.as_ref()?.get(index as usize)?,
            Role::Receiver => self
                .files
                .get(fi)?
                .as_ref()?
                .chunk_map
                .as_ref()?
                .get(index as usize)?,
        };
        Some((off, len))
    }

    fn ensure_sender_meta(&mut self, file: u32, store: &dyn StateStore) {
        if self.is_cdc() {
            let _ = self.sender_chunk_map(file, store);
        } else {
            let _ = self.sender_hashes(file, store);
        }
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

    fn sender_chunk_spec(
        &mut self,
        file: u32,
        index: u64,
        store: &dyn StateStore,
    ) -> Option<(u64, u32, Hash)> {
        let fi = file as usize;
        if fi >= self.manifest.files.len() {
            return None;
        }
        if self.is_cdc() {
            let map = self.sender_chunk_map(file, store)?;
            return map.get(index as usize).copied();
        }
        if index >= self.manifest.chunk_count(fi) {
            return None;
        }
        let hs = self.sender_hashes(file, store)?;
        Some((
            index * self.manifest.chunk_size as u64,
            self.manifest.chunk_len(fi, index),
            *hs.get(index as usize)?,
        ))
    }

    fn sender_chunk_map(
        &mut self,
        file: u32,
        store: &dyn StateStore,
    ) -> Option<Arc<Vec<(u64, u32, Hash)>>> {
        let fi = file as usize;
        if fi >= self.chunk_maps.len() {
            return None;
        }
        if self.chunk_maps[fi].is_none() {
            self.chunk_maps[fi] = Some(Arc::new(self.saved_map(file, store)?));
        }
        self.chunk_maps[fi].clone()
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
        self.inflight.clear();
        self.writing.clear();
        self.init_receiver(store, Some(found));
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
    fn placed(&self) -> Vec<(u32, PathBuf)> {
        if self.folder != Folder::Without {
            return Vec::new();
        }
        let placed = (0..).zip(&self.rec.finished);
        placed
            .filter_map(|(f, at)| Some((f, at.clone()?)))
            .collect()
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
        if self.rec.status != Status::Active || waits && self.rec.paused_reason.is_none() {
            return None;
        }
        if self.is_busy() || self.folder == Folder::There {
            return None;
        }
        let (gone, away) = (self.is_gone(&found), self.is_away());
        let waits_for_it = self.rec.paused_reason.as_ref() == Some(&away);
        let without = self.folder == Folder::Without;
        if gone && !without {
            self.folder = Folder::Unknown(away.clone());
            return (!waits || !waits_for_it).then_some(Err(away));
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

    fn init_receiver(&mut self, store: &dyn StateStore, found: Option<&Found>) {
        self.open = None;
        self.have_at.clear();
        self.unreported.clear();
        self.unsaved.clear();
        self.deduped.fill(None);
        self.dedup_bytes = 0;
        let is_cdc = self.is_cdc();
        let there = &self.staging.there;
        there.store(self.rec.there, Ordering::SeqCst);
        let made = &self.staging.made;
        made.store(self.rec.staged == Some(true), Ordering::SeqCst);
        for &f in &self.rec.accepted.clone() {
            let fi = f as usize;
            if self.rec.finished.get(fi).cloned().flatten().is_some() {
                continue;
            }
            let (hashes, chunk_map, count) = if is_cdc {
                let map = self.saved_map(f, store);
                let hashes: Option<Vec<_>> = map.as_ref().map(|m| m.iter().map(|c| c.2).collect());
                let count = map.as_ref().map_or(0, |m| m.len() as u64);
                (hashes, map, count)
            } else {
                let count = self.manifest.chunk_count(fi);
                let none = (count == 0).then(Vec::new);
                let hashes = none.or_else(|| self.saved_hashes(f, store));
                (hashes, None, count)
            };
            let bitmap = store.load_bitmap(&self.rec.id, f, count).ok().flatten();
            // Of one that was only a chunk they aren't saved.
            let alone = hashes.is_none() && !is_cdc && count == 1;
            let own = || vec![self.manifest.files[fi].root];
            let hashes = hashes.or_else(|| (alone && bitmap.is_some()).then(own));
            let alone = alone && hashes.is_some();
            // Without them nobody could check it now.
            let bitmap = bitmap.filter(|_| hashes.is_some());
            // The staging file vanished (user deleted it?): start over.
            let there = |found: &Found| !found.folder || found.parts.contains(&f);
            let was = bitmap.is_some();
            let bitmap = bitmap.filter(|_| found.is_none_or(there));
            if was && bitmap.is_none() {
                self.unsaved.insert(f);
            }
            let bitmap = bitmap.unwrap_or_else(|| Bitmap::new(count));
            for i in bitmap.ones() {
                if let Some(hashes) = &hashes {
                    self.have_at.entry(hashes[i as usize]).or_insert((f, i));
                }
            }
            let was = self.files[fi].take();
            self.files[fi] = Some(RecvFile {
                hashes,
                alone,
                partial: Vec::new(),
                chunk_map,
                partial_chunks: Vec::new(),
                partial_chunk_bytes: 0,
                bitmap,
                lost: was.as_ref().map_or(0, |rf| rf.lost + 1),
                noted: was.map(|rf| rf.noted).unwrap_or_default(),
                handle: None,
                fresh: Vec::new(),
                again: false,
                since: Instant::now(),
            });
        }
        if self.rec.finished.len() != self.manifest.files.len() {
            self.rec.finished.resize(self.manifest.files.len(), None);
        }
        // What was stored is checked again before its file is finalised (see
        // `Node::recheck`).
        let files = (0..).zip(&self.files);
        let some = |rf: &Option<RecvFile>| rf.as_ref().is_some_and(|rf| rf.bitmap.count() > 0);
        self.checking = files.filter(|(_, rf)| some(rf)).map(|(f, _)| f).collect();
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

    /// Paused on this side: by the user, or held by the node.
    fn local_paused(&self) -> bool {
        self.rec.paused_local || self.held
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
        let control = why.map_or(Control::Resume, |why| pause_control(why, feats.all()));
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
            if feats.has(FEAT_HAVE) {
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

    fn sender_hashes(&mut self, file: u32, store: &dyn StateStore) -> Option<Arc<Vec<Hash>>> {
        let fi = file as usize;
        if fi >= self.hashes.len() {
            return None;
        }
        if self.hashes[fi].is_none() {
            self.hashes[fi] = Some(Arc::new(self.saved_hashes(file, store)?));
        }
        self.hashes[fi].clone()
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
                let rf = rf.as_ref().filter(|rf| rf.hashes.is_some());
                rf.is_some_and(|rf| index < rf.bitmap.len() && !rf.bitmap.get(index))
            })
    }

    fn on_hashes(
        &mut self,
        file: u32,
        start: u64,
        hashes: Vec<Hash>,
        store: &dyn StateStore,
    ) -> Result<()> {
        if self.rec.role != Role::Receiver || self.rec.status != Status::Active || self.is_cdc() {
            return Ok(());
        }
        let fi = file as usize;
        let count = match self.manifest.files.get(fi) {
            Some(_) => self.manifest.chunk_count(fi),
            None => return Ok(()),
        };
        let entry = self.manifest.files[fi].clone();
        let cs = self.manifest.chunk_size;
        let id = self.rec.id;
        let Some(Some(rf)) = self.files.get_mut(fi) else {
            return Ok(());
        };
        if rf.hashes.is_some() || start != rf.partial.len() as u64 {
            return Ok(()); // not the page that's asked for now
        }
        self.hash_inflight.remove(&file);
        let some = hashes.len() as u64;
        if some == 0 && start < count || start + some > count {
            rf.partial.clear();
            return Err(Error::Integrity(
                "sender sent too many chunk hashes, or none".into(),
            ));
        }
        rf.partial.extend(hashes);
        if rf.partial.len() as u64 == count {
            let list = std::mem::take(&mut rf.partial);
            if manifest::file_root(cs, entry.size, &list) != entry.root {
                return Err(Error::Integrity(format!(
                    "chunk hash list for {} does not match the signed manifest",
                    entry.path
                )));
            }
            // The only one of a small file is asked for again just as fast.
            if count > 1 {
                store.save_hashes(&id, file, &list)?;
            }
            rf.hashes = Some(list);
            self.seek.push(file);
        }
        Ok(())
    }

    /// All pieces of a file at once, whatever was known of them so far.
    fn on_pieces(&mut self, file: u32, all: &[(u32, Hash)], store: &dyn StateStore) -> Result<()> {
        if let Some(Some(rf)) = self.files.get_mut(file as usize) {
            rf.partial.clear();
            rf.partial_chunks.clear();
            rf.partial_chunk_bytes = 0;
        }
        match self.is_cdc() {
            true => self.on_chunk_map(file, 0, all.to_vec(), store),
            false => self.on_hashes(file, 0, all.iter().map(|p| p.1).collect(), store),
        }
    }

    fn on_chunk_map(
        &mut self,
        file: u32,
        start: u64,
        chunks: Vec<(u32, Hash)>,
        store: &dyn StateStore,
    ) -> Result<()> {
        if self.rec.role != Role::Receiver || self.rec.status != Status::Active || !self.is_cdc() {
            return Ok(());
        }
        let fi = file as usize;
        let Some(entry) = self.manifest.files.get(fi).cloned() else {
            return Ok(());
        };
        let id = self.rec.id;
        let Some(Some(rf)) = self.files.get_mut(fi) else {
            return Ok(());
        };
        if rf.chunk_map.is_some() || start != rf.partial_chunks.len() as u64 {
            return Ok(());
        }
        self.hash_inflight.remove(&file);
        if chunks.is_empty() && rf.partial_chunk_bytes < entry.size {
            rf.partial_chunks.clear();
            rf.partial_chunk_bytes = 0;
            return Err(Error::Integrity(
                "sender sent an incomplete CDC chunk map".into(),
            ));
        }
        // Each but the last has the least length there is, so the list can't
        // take more memory than the file is worth.
        let mut bytes = rf.partial_chunk_bytes;
        let fits = chunks.iter().all(|&(len, _)| {
            bytes = bytes.saturating_add(len as u64);
            let least = if bytes == entry.size {
                1
            } else {
                cdc::CDC_MIN_SIZE
            };
            bytes <= entry.size && (least..=cdc::CDC_MAX_SIZE).contains(&len)
        });
        if !fits {
            rf.partial_chunks.clear();
            rf.partial_chunk_bytes = 0;
            return Err(Error::Integrity("impossible CDC chunk map".into()));
        }
        rf.partial_chunk_bytes = bytes;
        rf.partial_chunks.extend(chunks);

        if rf.partial_chunk_bytes == entry.size {
            let pairs = std::mem::take(&mut rf.partial_chunks);
            rf.partial_chunk_bytes = 0;
            if cdc::cdc_file_root_from_pairs(&pairs) != entry.root {
                return Err(Error::Integrity(format!(
                    "CDC chunk map for {} does not match the signed manifest",
                    entry.path
                )));
            }
            let layout = pairs_to_layout(&pairs)
                .ok_or_else(|| Error::Integrity("invalid CDC chunk layout".into()))?;
            if pairs.len() > 1 {
                store.save_chunk_map(&id, file, &pairs)?;
            }
            let hashes: Vec<Hash> = layout.iter().map(|&(_, _, h)| h).collect();
            rf.bitmap = Bitmap::new(hashes.len() as u64);
            rf.hashes = Some(hashes);
            rf.chunk_map = Some(layout);
            self.seek.push(file);
        }
        Ok(())
    }

    /// Decide what to request next, highest priority files first, and from
    /// which path. Returns (session index, message) pairs. `byte_budget`
    /// caps the bytes requested (speed limits), and `room` the hashes; what was
    /// asked for is added to `requested`. `known`: whether the hashes of small
    /// files are needed too, for a module that may have them.
    fn pump(
        &mut self,
        cfg: &NodeConfig,
        known: bool,
        lanes: &mut [Lane],
        byte_budget: Option<u64>,
        room: &mut usize,
        requested: &mut u64,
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
        let id = self.rec.id;
        let is_cdc = self.is_cdc();
        let now = Instant::now();
        let mut wanted: Vec<(u32, u64, u64)> = Vec::new();
        // Of small chunks more can be on their way, or each waits for the ones
        // before it to come and go.
        let most = cfg.max_inflight as u64 * self.manifest.chunk_size as u64;
        let ahead = self.inflight.values().map(|c| c.len).sum();
        let (count, ahead) = (self.inflight.len(), most.saturating_sub(ahead));
        let budget = MAX_INFLIGHT.max(cfg.max_inflight).saturating_sub(count);
        // Not for every one that arrives: the next few make room too.
        if count > 0 && (ahead < most / 8 || budget < MAX_INFLIGHT / 8) {
            return out;
        }
        // Hashes already on their way: an identical chunk waits for that one
        // and is then copied locally (dedup) instead of fetched twice.
        let mut busy: HashSet<Hash> = if cfg.dedup {
            self.inflight
                .keys()
                .filter_map(|&(f, i)| {
                    self.files
                        .get(f as usize)?
                        .as_ref()?
                        .hashes
                        .as_ref()
                        .map(|h| h[i as usize])
                })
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
        let (mut far, mut looked) = (self.far.take(), 0);
        #[cfg(test)]
        {
            self.looked = 0;
        }
        let (mut n, mut from) = (0, 0);
        'files: while let Some(&f) = order.get(n) {
            if wanted.len() >= budget || over(bytes) {
                self.far = far.filter(|_| looked < LOOK).or(Some((f, 0)));
                break;
            }
            let first = std::mem::take(&mut from);
            n += 1;
            // Nobody here was asked yet for the chunks of those to `seek`.
            if self.seek.contains(&f) {
                continue;
            }
            let fi = f as usize;
            let Some(Some(rf)) = self.files.get_mut(fi) else {
                continue;
            };
            // The offer says what's in it, if it's a single chunk.
            let single = !is_cdc && !known && self.manifest.chunk_count(fi) == 1;
            if single && rf.hashes.is_none() && !self.hash_inflight.contains_key(&f) {
                rf.hashes = Some(vec![self.manifest.files[fi].root]);
                rf.alone = true;
            }
            if rf.hashes.is_none() {
                let Entry::Vacant(asked) = self.hash_inflight.entry(f) else {
                    continue;
                };
                // The hashes that are on their way will do for now.
                if *room == 0 {
                    self.far = far.filter(|_| looked < LOOK).or(Some((f, 0)));
                    break;
                }
                let si = lanes.iter().position(|l| !l.benched).unwrap_or(0);
                let (start, left) = if is_cdc {
                    let bytes = self.manifest.files[fi].size - rf.partial_chunk_bytes;
                    let most = bytes / cdc::CDC_MIN_SIZE as u64 + 1;
                    (rf.partial_chunks.len() as u64, most)
                } else {
                    let start = rf.partial.len() as u64;
                    (start, self.manifest.chunk_count(fi) - start)
                };
                let count = left.min(MAX_HASHES_PER_MSG as u64) as u32;
                let size = 1024.max(count as usize * size_of::<(u32, Hash)>());
                *room = room.saturating_sub(size);
                asked.insert((now, lanes[si].sess, size));
                let m = match is_cdc {
                    true => Msg::GetChunkMap {
                        id,
                        file: f,
                        start,
                        count,
                    },
                    false => Msg::GetHashes {
                        id,
                        file: f,
                        start,
                        count,
                    },
                };
                out.push((si, m));
                continue;
            }
            let Some(Some(rf)) = self.files.get(fi) else {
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
                    self.far = far.filter(|_| looked < LOOK).or(Some(at));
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
                let comes = self.inflight.contains_key(&at) || self.writing.contains(&at);
                if !comes && !self.kept.contains(&at) {
                    let h = rf
                        .hashes
                        .as_ref()
                        .map(|h| h[idx as usize])
                        .unwrap_or_default();
                    let len = self.chunk_span(fi, idx).map_or(0, |(_, l)| l as u64);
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
        let mut asks: Vec<Vec<(u32, u64)>> = vec![Vec::new(); lanes.len()];
        let all_asked = wanted.is_empty() && self.far.is_none();
        for (f, idx, len) in wanted {
            let Some(si) = paths::pick(lanes, len, left, self.inflight.is_empty()) else {
                break;
            };
            *requested += len;
            self.ask(cfg, now, &mut lanes[si], (f, idx), len);
            asks[si].push((f, idx));
        }
        // Nothing left to ask for: idle paths take over what a slower one
        // would be last with.
        if all_asked && lanes.len() > 1 {
            let mut late: Vec<_> = self
                .inflight
                .iter()
                .map(|(&key, c)| (key, c.sess, c.len, now.duration_since(c.at)))
                .collect();
            late.sort_unstable_by_key(|&(key, ..)| key);
            for (key, sess, len, asked) in late {
                let Some(on) = lanes.iter().position(|l| l.sess == sess) else {
                    continue;
                };
                if let Some(si) = paths::rescuer(lanes, on, len, asked) {
                    lanes[on].remove(len);
                    self.ask(cfg, now, &mut lanes[si], key, len);
                    asks[si].push(key);
                }
            }
        }
        for (si, chunks) in asks.iter().enumerate() {
            for batch in chunks.chunks(8) {
                let mut by_file: HashMap<u32, Vec<ChunkRange>> = HashMap::new();
                for &(f, idx) in batch {
                    let ranges = by_file.entry(f).or_default();
                    match ranges.last_mut() {
                        Some(r) if r.start + r.count as u64 == idx => r.count += 1,
                        _ => ranges.push(ChunkRange {
                            start: idx,
                            count: 1,
                        }),
                    }
                }
                for (file, ranges) in by_file {
                    out.push((si, Msg::Request { id, file, ranges }));
                }
            }
        }
        out
    }

    /// Note that a chunk is asked of a path, and when to ask again: a slow
    /// path gets the time it needs.
    fn ask(&mut self, cfg: &NodeConfig, now: Instant, lane: &mut Lane, key: (u32, u64), len: u64) {
        lane.add(len);
        let expected = Duration::from_secs_f64(lane.finish(0).unwrap_or(0.0).min(600.0));
        self.inflight.insert(
            key,
            InFlight {
                at: now,
                until: now + cfg.request_timeout.max(expected * 3),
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
        if let Some(c) = self.inflight.get_mut(&(file, index)) {
            c.until = Instant::now() + Duration::from_secs(3600);
        }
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
        self.inflight.remove(&(file, index));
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
        if self.unsaved.insert(file) {
            rf.since = Instant::now();
        }
        let full = rf.bitmap.is_full();
        out.keep = !full && rf.fresh.len() >= cfg.flush_every as usize && !self.keeping;
        self.unreported.push((file, index));
        let hash = w.what.known.hash;
        self.have_at.entry(hash).or_insert((file, index));
        self.ready += usize::from(full);
        if full && self.ready > FINISH_TOGETHER {
            // There's a limit to how many can be open.
            rf.close();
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
        let together = FINISH_TOGETHER.max(self.manifest.files.len() / 64);
        let now = self.inflight.is_empty() || self.ready >= together;
        self.ready > 0 && now && !self.finishing
    }

    /// Files of which more is here than was saved, and that's for a while, or
    /// a lot. Or `all`. Those that wait to be finished are saved then.
    fn is_due(&self, all: bool, every: u32) -> impl Iterator<Item = u32> + '_ {
        let finishes = !all && self.rec.status == Status::Active;
        self.unsaved.iter().copied().filter(move |&f| {
            let Some(Some(rf)) = self.files.get(f as usize) else {
                return false;
            };
            let waits = finishes && rf.bitmap.is_full();
            let long = rf.since.elapsed() > Duration::from_secs(2);
            all || !waits && (long || rf.fresh.len() >= every as usize)
        })
    }

    /// Nothing if some of it is being saved already.
    fn take_unsaved(&mut self, all: bool, every: u32) -> Option<Vec<Unsafe>> {
        let due: Vec<u32> = self.is_due(all, every).collect();
        if due.is_empty() || std::mem::replace(&mut self.keeping, true) {
            return None;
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
            again: rf.again,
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
                    rf.again &= !rf.fresh.is_empty();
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
        rf.again &= !rf.fresh.is_empty();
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
                let len = self.chunk_span(f as usize, i).map_or(0, |(_, len)| len);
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
        let few = self.manifest.files.len() <= 64 * FINISH_TOGETHER;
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
            if ready.len() == FINISH_TOGETHER {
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
            && matches!(rf, Some(Some(rf)) if rf.hashes.is_some() && rf.bitmap.is_full())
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
    fn take(&mut self, files: Vec<u32>, (dest, there): (PathBuf, bool), store: &dyn StateStore) {
        self.rec.dest_dir = Some(dest);
        self.rec.accepted = files;
        self.rec.status = Status::Active;
        self.rec.there |= there;
        // A folder for it may be made from now on, and a crash follow.
        self.rec.staged = self.rec.staged.filter(|staged| *staged);
        self.init_receiver(store, None);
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
        self.open = None;
        self.bad = 0;
        self.hashes.iter_mut().for_each(|h| *h = None);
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
        let staging = std::mem::take(&mut self.staging);
        staging.over.store(true, Ordering::SeqCst);
        self.inflight.clear();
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
        let span = self.chunk_span(f as usize, i);
        paths.filter_map(|path| Some((path, span?.0))).collect()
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
        let mut m = TransferMap {
            total_bytes: total,
            chunk_size: self.manifest.chunk_size,
            chunks,
            wire_bytes: self.wire_bytes,
            raw_bytes: self.raw_bytes,
            dedup_bytes: self.dedup_bytes,
            ..Default::default()
        };
        let n = chunks.min(512) as usize;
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
            let bm = self.progress_bitmap(fi).filter(|_| !complete);
            let sent = self.sent.get(fi).and_then(|b| b.as_ref());
            let sent = sent.filter(|_| self.rec.role == Role::Sender && self.peer_acks);
            let dedup = self.deduped.get(fi).and_then(|b| b.as_ref());
            // Nobody may know its chunks: not yet, or not any more.
            let known = self.file_chunk_count(fi);
            // From which cell to which one of them goes.
            let at = |i| {
                let (from, len) = match known {
                    Some(_) => self.chunk_span(fi, i).map_or((0, 0), |s| (s.0, s.1 as u64)),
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
        for &(f, i) in self.inflight.keys() {
            let Ok(nth) = m.files.binary_search_by_key(&f, |file| file.index) else {
                continue;
            };
            if let Some((at, len)) = self.chunk_span(f as usize, i).filter(|_| n > 0) {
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

    fn worth_compressing(&self, f: usize) -> bool {
        match self.zstats.get(f) {
            Some(z) if z.misses >= 4 => z.tries % 32 == 0,
            Some(_) => true,
            None => false,
        }
    }

    /// Chunks we hold (receiver) or have sent (sender) for file `i`.
    fn progress_bitmap(&self, i: usize) -> Option<&Bitmap> {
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
        let Some(bm) = self.progress_bitmap(i) else {
            return 0;
        };
        if bm.is_empty() {
            return 0;
        }
        let size = self.manifest.files[i].size;
        if self.is_cdc() {
            let mut n = 0u64;
            for idx in 0..bm.len() {
                if bm.get(idx) {
                    if let Some((_, len)) = self.chunk_span(i, idx) {
                        n += len as u64;
                    }
                }
            }
            return n.min(size);
        }
        let cs = self.manifest.chunk_size as u64;
        let mut n = bm.count() * cs;
        if size > 0 && bm.get(bm.len() - 1) {
            n = n - cs + (size - (bm.len() - 1) * cs);
        }
        n.min(size)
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

/// Convenience: the default state/download dirs for this OS.
/// Plaintext of a sealed (mailbox) transfer.
#[derive(serde::Serialize, serde::Deserialize)]
struct SealedPayload {
    manifest: SignedManifest,
    files: Vec<serde_bytes::ByteBuf>,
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
