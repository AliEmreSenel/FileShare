//! The transfer engine.
//!
//! A [`Node`] owns: an identity, a set of transports, secure suites and
//! discovery backends, a durable [`FsStore`], and every transfer. UIs
//! drive it through its async API and observe it through [`Event`]s.
//!
//! ## Robustness model
//! * **Sessions are disposable; transfers are not.** Any session error
//!   (malformed frame, AEAD failure, timeout, reset, network change) closes
//!   only that session. Transfers persist and resume on the next session,
//!   over whichever transport/path works, after any delay.
//! * **One set of rules.** What each side says of a transfer, and what follows
//!   from it, is in [`rules`], and proven there.
//! * **Receiver-driven pull.** The receiver asks for what it lacks. Everything
//!   that's asked for is answered, or the session ends: nobody has to guess.
//! * **Verify before write.** Every piece is checked against the hash that the
//!   sender said for it before.
//! * **Either side is in control.** Pause, resume, cancel and reject are
//!   honoured by both ends and remembered across reconnects.

pub mod activity;
mod all;
pub mod apart;
mod asked;
pub mod change;
#[cfg(all(test, target_os = "linux"))]
mod chaos;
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
#[cfg(kani)]
pub(crate) mod crash;
mod deal;
mod earlier;
pub mod events;
pub(crate) mod fsio;
pub mod get;
mod give;
mod limits;
mod line;
pub mod list;
mod names;
mod paths;
mod pieces;
pub mod ranges;
pub mod rules;
mod shares;
mod shown;
#[cfg(kani)]
pub mod small;
#[cfg(not(kani))]
mod staged;
mod take;
#[cfg(not(kani))]
mod volume;
pub mod walk;
#[cfg(kani)]
mod whole;
pub use apart::Version;
pub use fsio::place;
pub use limits::{Bucket, SharedPolicy, Trust};
pub use ranges::Ranges;
#[cfg(kani)]
use whole::disk::{self as staged, self as volume};
/// The real ones, which that does without.
#[cfg(kani)]
#[path = "."]
mod real {
    use super::{activity, fsio, get};
    mod staged;
    mod volume;
}

pub use events::{
    Event, FileCounts, FileSpan, FileSummary, Item, Reason, Shared, Status, TransferMap,
    TransferSummary, Wait, MAP_DEDUP, MAP_FAILED, MAP_IN_FLIGHT, MAP_SENT,
};

use self::activity::{meter, Io};
use self::all::Transfers;
use self::asked::Asked;
use self::change::{Changers, Packed, Piece, Zstd, ZSTD};
use self::deal::{Folder, Offer, Transfer};
use self::limits::tightest;
use self::names::Names;
use self::paths::{Kind, Lane, Room, Speed, Tried};
use self::rules::{End, Waits};
use crate::{
    cdc::{self, How},
    crypto::{self, HandshakeParams, PakeCode, SecureChannel, SecureSuite},
    discovery::{Discovery, DiscoverySet, PeerRecord, SignedPeerRecord},
    drives::Drives,
    hidden::Circle,
    id::PeerId,
    interface::Interface,
    manifest::{self, Hash, Share, TransferId},
    retry::Backoff,
    store::{FilePriority, FsStore, PeerEntry, RateLimits, Record},
    transport::{Address, Begun, Link, LinkInfo, Signals, Transport, TransportSet},
    wire::{Msg, Role},
    Error, Identity, Result, PROTOCOL_OLDEST, PROTOCOL_VERSION,
};
use futures::{
    stream::{self, FuturesUnordered},
    Stream, StreamExt,
};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    fs::File,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex, RwLock, Weak,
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
    /// How files are cut into pieces.
    pub cut: How,
    /// How many bytes of small pieces go together.
    pub together: usize,
    /// Pieces of full size requested but not yet received, per transfer. Of
    /// smaller ones it's as many bytes.
    pub max_inflight: usize,
    pub request_timeout: Duration,
    pub idle_timeout: Duration,
    pub keepalive: Duration,
    pub dial_timeout: Duration,
    pub handshake_timeout: Duration,
    pub reconnect_base: Duration,
    pub reconnect_max: Duration,
    pub tick: Duration,
    /// Make sure of what came after so many bytes, and every two seconds.
    pub flush_every: u64,
    /// What comes in goes into a folder of its own, named by its id, unless
    /// it's told where.
    pub folder_each: bool,
    pub max_sessions_per_peer: usize,
    /// Of a device that the user doesn't know.
    pub max_pending_offers_per_peer: usize,
    /// What's the same in several places only comes once.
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
            request_timeout: Duration::from_secs(20),
            idle_timeout: Duration::from_secs(45),
            keepalive: Duration::from_secs(15),
            dial_timeout: Duration::from_secs(10),
            handshake_timeout: Duration::from_secs(20),
            reconnect_base: Duration::from_millis(500),
            reconnect_max: Duration::from_secs(60),
            tick: Duration::from_millis(500),
            flush_every: 1 << 30,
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
    /// Which files, by their numbers; `None` = all.
    pub files: Option<Ranges>,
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
    extra_addresses: Vec<Address>,
    policy: Option<Arc<SharedPolicy>>,
    changers: Arc<Changers>,
    circle: Arc<Circle>,
}

impl NodeBuilder {
    pub fn new(identity: Identity, cfg: NodeConfig) -> Self {
        let changers = Changers::default();
        changers.add(Arc::new(Zstd));
        Self {
            changers: Arc::new(changers),
            circle: Arc::default(),
            identity,
            cfg,
            transports: TransportSet::default(),
            suites: Vec::new(),
            discovery: DiscoverySet::default(),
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
    /// These change what's sent and received, instead of FileShare's
    /// compression.
    pub fn changers(mut self, c: Arc<Changers>) -> Self {
        self.changers = c;
        self
    }
    /// What finds devices nearby goes by this, and the node keeps it up to date.
    pub fn circle(mut self, c: Arc<Circle>) -> Self {
        self.circle = c;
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
        node.note_folders();
        node.forget_all();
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
        let store = FsStore::open(&self.cfg.state_dir)?;
        let earlier = earlier::Earlier::open(&self.cfg.state_dir, self.cfg.dedup);
        // Version 0.2 took small files from servers.
        let _ = std::fs::remove_dir_all(self.cfg.state_dir.join("sealed"));
        let (events, _) = broadcast::channel(4096);
        let (shutdown, _) = watch::channel(false);
        let mut state = State {
            circle: self.circle.clone(),
            ..Default::default()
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
        let drives = Arc::new(Drives::new(store.load_drives()?, self.cfg.picked.clone()));
        let said = Mutex::new(store.load_said());
        for rec in store.load_all()? {
            let id = rec.id;
            let mut t = Transfer::restore(rec, &store, &drives);
            t.meets(self.identity.peer_id());
            // They were blocked, and it ended before this was over too.
            let blocked = state.peers.get(&t.rec.peer).is_some_and(|p| p.blocked);
            if blocked && t.rec.deal.say(rules::Says::Stops) {
                (t.rec.why, t.stale) = (None, true);
            }
            state.transfers.insert(id, t);
        }
        state.sort_people();
        state.names.changed();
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
            circle: self.circle,
            known: Mutex::default(),
            earlier,
            transports: self.transports,
            suites: self.suites,
            discovery: RwLock::new(self.discovery),
            store,
            drives,
            events,
            st: Locked::new(state),
            listen_addrs: Mutex::new(self.extra_addresses),
            listeners: Mutex::new(Vec::new()),
            net: Mutex::new(NetWatch::default()),
            networks: watch::Sender::new(0),
            wake: Notify::new(),
            said,
            epoch: Instant::now(),
            codes: Mutex::default(),
            shutdown,
            writing: RwLock::new(()),
            saving_peers: Mutex::default(),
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
    circle: Arc<Circle>,
    cfg: NodeConfig,
    changers: Arc<Changers>,
    transports: TransportSet,
    suites: Vec<Arc<dyn SecureSuite>>,
    discovery: RwLock<DiscoverySet>,
    store: FsStore,
    drives: Arc<Drives>,
    events: broadcast::Sender<Event>,
    st: Locked<State>,
    listen_addrs: Mutex<Vec<Address>>,
    /// What each listener advertised, and how to recompute it.
    listeners: Mutex<Vec<(Vec<Address>, Option<crate::transport::AddressSource>)>>,
    /// Network-change watch: last interface signature, pending probe.
    net: Mutex<NetWatch>,
    networks: watch::Sender<u64>,
    known: Mutex<give::Known>,
    earlier: earlier::Earlier,
    /// Something may be due before the next tick.
    wake: Notify,
    /// The number of the last [`record`](Node::record).
    said: Mutex<u64>,
    epoch: Instant,
    codes: Mutex<Codes>,
    shutdown: watch::Sender<bool>,
    /// Held by whoever writes files without holding `st`. Nobody does any
    /// more once this node is shut down.
    writing: RwLock<()>,
    /// Held while devices are saved, by who may hold `st` as well. Whether that
    /// failed the last time.
    saving_peers: Mutex<bool>,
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
}

/// What's left on the disk of a transfer that's over.
#[derive(Debug)]
struct Left {
    id: TransferId,
    dirs: Vec<PathBuf>,
    /// Its drive may be back soon.
    recent: bool,
    /// It's off the list, and only noted until they're gone.
    forget: bool,
}

/// A session may be dead without a word: if its peer doesn't answer for `probe_timeout`, it's closed.
#[derive(Clone)]
struct Probe {
    began: Instant,
    since_ms: u64,
    /// How much it had carried halfway. The answer may still be on its way
    /// behind a lot of data on a slow line, which works if more goes through
    /// after that: what was in flight when it died doesn't take so long.
    halfway: Option<u64>,
    /// There was reason to ask again since, and when. That's looked at next:
    /// networks that come and go all the time don't put it off for ever.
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

fn no_transfer() -> Error {
    Error::NotFound("This transfer isn't there any more.".into())
}

#[derive(Default)]
struct Codes {
    next: u64,
    slots: HashMap<String, CodeSlot>,
}

impl Codes {
    fn insert(&mut self, np: String, code: PakeCode, expires: Instant) -> u64 {
        self.next += 1;
        let id = self.next;
        self.slots.insert(
            np,
            CodeSlot {
                id,
                code,
                failures: 0,
                expires,
            },
        );
        id
    }
}

struct CodeSlot {
    id: u64,
    code: PakeCode,
    failures: u32,
    expires: Instant,
}

/// Serializes PAKE message 3 per responder and refuses blocked peers or self.
struct PakeGate {
    inner: Arc<Inner>,
    peers: Mutex<HashMap<PeerId, Arc<tokio::sync::Mutex<bool>>>>,
}

#[async_trait::async_trait]
impl crypto::HandshakeGate for PakeGate {
    async fn before_finish(&self, remote: PeerId) -> Result<tokio::sync::OwnedMutexGuard<bool>> {
        self.inner.check_pairable(&remote)?;
        let lock = self
            .peers
            .lock()
            .unwrap()
            .entry(remote)
            .or_default()
            .clone();
        let guard = lock.lock_owned().await;
        if *guard {
            return Err(Error::Closed);
        }
        Ok(guard)
    }
}

impl Inner {
    fn check_pairable(&self, peer: &PeerId) -> Result<()> {
        if *peer == self.identity.peer_id() {
            return Err(Error::Refused(
                "That's this device itself: use the code on the other one.".into(),
            ));
        }
        if self
            .st
            .lock()
            .unwrap()
            .peers
            .get(peer)
            .is_some_and(|p| p.blocked)
        {
            return Err(Error::Refused("this device is blocked".into()));
        }
        Ok(())
    }
}

/// Wrong guesses that burn a code (online-guessing defence).
const CODE_MAX_FAILURES: u32 = 3;

#[derive(Default)]
struct State {
    transfers: Transfers,
    /// What the one that last asked for something had until then (`Transfer::had`).
    had: u64,
    /// Ended, by connected peer, and not among the `transfers`: an offer of
    /// one may still be on its way over a slower connection.
    over: HashMap<PeerId, VecDeque<(TransferId, End)>>,
    /// The same of those that were received here since the start. Some of one may still be written or
    /// moved: so it's never begun anew.
    came: HashMap<TransferId, End>,
    /// What's kept for others who are sent the same, by what it's called there.
    keeps: HashMap<TransferId, shares::Keeps>,
    /// Of those that are over: folders that couldn't be deleted yet, and when to try again.
    left: Vec<Left>,
    left_at: Option<Instant>,
    sessions: HashMap<PeerId, Vec<Sess>>,
    peers: HashMap<PeerId, PeerEntry>,
    names: Names,
    circle: Arc<Circle>,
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
    /// Why someone on the way doesn't let us through to a device.
    refused: HashMap<PeerId, String>,
    /// Those whose version speaks another protocol.
    others: HashMap<PeerId, apart::Other>,
    /// When those were last called that may have version 0.2.
    called_old: Option<Instant>,
    /// When to try again for more paths to a connected device.
    widen: HashMap<PeerId, (Backoff, Instant, Tried)>,
    /// How often in a row a connection to someone through each relay was of no
    /// use. Others go first.
    spoilt: HashMap<PeerId, HashMap<String, u32>>,
    next_sess: u64,
    /// Per-peer speed limit buckets.
    peer_up: HashMap<PeerId, Bucket>,
    peer_down: HashMap<PeerId, Bucket>,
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

#[derive(Clone)]
struct Sess {
    id: u64,
    ctl: Ctl,
    info: LinkInfo,
    close: watch::Sender<bool>,
    /// What they asked for over it.
    asked: Arc<Asked>,
    feats: Arc<Feats>,
    /// The latest answer to a probe (see `PROBE_PING`).
    /// Starts at the session's birth: one opened after a probe began is
    /// on a working path.
    probe_ack: Arc<AtomicU64>,
    /// See [`SecureChannel::taken`].
    taken: Arc<AtomicU64>,
    speed: Arc<Mutex<Speed>>,
    /// When a transfer last needed this path.
    since: Instant,
    used: Instant,
    probe: Option<Probe>,
}

impl Sess {
    /// See whether it still works.
    fn probe(&mut self, at: (Instant, u64)) {
        match &mut self.probe {
            Some(probe) => probe.then = Some(at),
            none => *none = Some(Probe::new(at)),
        }
        let n = PROBE_PING | at.1;
        self.ctl.send(Msg::Ping { n });
    }

    /// False if it was asked, and doesn't.
    fn works(&mut self, now: Instant, timeout: Duration) -> bool {
        let Some(probe) = &mut self.probe else {
            return true;
        };
        let taken = self.taken.load(Ordering::Relaxed);
        let carried = self.speed.lock().unwrap().received() + taken;
        let passed = now.duration_since(probe.began);
        if passed <= timeout / 2 {
            return true;
        }
        let halfway = *probe.halfway.get_or_insert(carried);
        if passed <= timeout {
            return true;
        }
        let asked = PROBE_PING | probe.since_ms;
        self.probe = probe.then.map(Probe::new);
        // No network change affects Bluetooth.
        Kind::of(&self.info) == Kind::Nearby
            || self.probe_ack.load(Ordering::Relaxed) >= asked
            || carried > halfway
    }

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

/// How long a drive that's away may still have something to delete.
const BACK_WITHIN: u64 = 30 * 86_400;

/// How long to look for a device only to tell it how a transfer ended. If it
/// comes by later, it's still told.
const TELL_FOR: u64 = 7 * 24 * 3600;

impl State {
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
        all.any(|t| t.rec.peer == *p && t.role() == role && t.is_moving())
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
            if t.is_open() {
                let (moving, unheard) = (t.is_moving(), t.is_unheard());
                *busy.entry(t.rec.peer).or_default() |= moving || unheard;
                if moving && !t.sends() || unheard {
                    gets.insert(t.rec.peer);
                }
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

    /// How many pieces are on their way over each session, and how much that is.
    fn load(&self) -> Load {
        let mut load = Load::new();
        for c in self.transfers.going().flat_map(|t| t.inflight.values()) {
            let l = load.entry(c.sess).or_default();
            l.0 += 1;
            l.1 += c.len;
        }
        load
    }

    /// Pieces came, and so many bytes of them.
    fn arrived(&self, ctx: &SessCtx, size: u64) {
        let session = self.sessions(&ctx.peer).iter().find(|s| s.id == ctx.sid);
        if let Some(s) = session {
            s.speed.lock().unwrap().arrived(Instant::now(), size);
        }
    }

    /// Sessions with something on its way that takes twice as long as it should.
    fn behind(&self, now: Instant) -> HashSet<u64> {
        let all = self.transfers.going().flat_map(|t| t.inflight.values());
        let late = all.filter(|c| now.duration_since(c.at) > (c.due - c.at) * 2);
        late.map(|c| c.sess).collect()
    }

    /// How busy each of the sessions to someone is. Pieces asked of one that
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
        let dealt = |t: &&Transfer| t.sends() || t.rec.dest.is_some();
        let by_transfer = self.transfers.values().filter(dealt).map(|t| t.rec.peer);
        let known = self.peers.iter().filter(|(_, e)| !e.is_stranger());
        let known = known.map(|(p, _)| *p);
        known.chain(by_transfer).collect()
    }

    /// Those, and who passes on what's coming: they may connect, but that's no
    /// reason to take more from them than from anyone.
    fn expected(&self) -> HashSet<PeerId> {
        let swarms = self.transfers.going().filter_map(|t| t.swarm.as_ref());
        let mut all = self.familiar();
        all.extend(swarms.flat_map(|s| s.others()));
        all.extend(self.keeps.values().flat_map(|k| k.others()));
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
        self.sort_people();
    }

    /// Whom it knows, or something about them, isn't what it was.
    fn sort_people(&mut self) {
        self.names.sort(&self.peers);
        let known = |(_, e): &(&PeerId, &PeerEntry)| !e.blocked && !e.is_stranger();
        let known = self.peers.iter().filter(known);
        self.circle.know(known.map(|(p, _)| *p));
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
            theirs.any(Transfer::is_open)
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
            for s in st.every_session() {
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

    /// Strangers nearby may see this device and what it's called, or not.
    /// Contacts always do.
    pub fn set_discoverable(&self, on: bool) {
        if self.inner.circle.set_open(on) != on {
            self.inner.circle.open_for(None);
            self.announce_nearby();
        }
    }

    /// They may for so long from now: someone is about to be added.
    pub fn discoverable_for(&self, long: Duration) {
        let was = self.is_discoverable();
        self.inner.circle.open_for(Some(long));
        let is = self.is_discoverable();
        if was != is {
            self.announce_nearby();
        }
        if was || !is {
            return;
        }
        let (node, mut shut) = (self.clone(), self.inner.shutdown.subscribe());
        tokio::spawn(async move {
            while let Some(left) = node.inner.circle.left() {
                tokio::select! {
                    _ = tokio::time::sleep(left) => {}
                    _ = shut.wait_for(|over| *over) => return,
                }
            }
            node.announce_nearby();
        });
    }

    pub fn is_discoverable(&self) -> bool {
        self.inner.circle.is_open()
    }

    /// What those nearby hear isn't what they should any more.
    fn announce_nearby(&self) {
        let (me, set) = (self.clone(), self.inner.discovery.read().unwrap().clone());
        tokio::spawn(async move {
            set.nearby_only()
                .publish(|_| me.signed_local_record())
                .await
        });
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

    /// Try to reach `peer`, unless they're connected or it's too soon.
    fn dial_if_due(&self, st: &mut State, peer: PeerId) {
        let here = !st.sessions(&peer).is_empty() || !st.apart(&peer).is_empty();
        let now = Instant::now();
        let due = st.backoff.get(&peer).is_none_or(|(_, at)| *at <= now);
        if due && !here && !st.dialing.contains_key(&peer) {
            self.dial(st, peer);
        }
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
        let why = match e {
            Error::Refused(why) => Some(why),
            _ => None,
        };
        let was = match &why {
            Some(why) => st.refused.insert(peer, why.clone()),
            None => st.refused.remove(&peer),
        };
        drop(st);
        if was != why {
            self.emit_person(peer);
            if let Some(why) = why {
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
        if st.unsaved_peers {
            let _ = self.save_peers(&mut st);
        }
        for t in st.transfers.going_mut() {
            t.give.stop();
            #[cfg(all(test, target_os = "linux"))]
            disk::may_wait(|| t.close(&self.inner.store));
            #[cfg(not(all(test, target_os = "linux")))]
            t.close(&self.inner.store);
        }
        // The clock may be put back before the next start.
        let said = *self.inner.said.lock().unwrap();
        if said > 0 {
            let _ = self.inner.store.save_said(said);
        }
        self.inner.store.close();
        for s in st.every_session() {
            let _ = s.close.send(true);
        }
        // Handlers still running look transfers up and find none.
        st.transfers.clear();
    }

    fn emit(&self, e: Event) {
        let _ = self.inner.events.send(e);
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
        for s in st.sessions(peer).iter().chain(st.apart(peer)) {
            let _ = s.close.send(true);
        }
        st.others.remove(peer);
        drop(st);
        self.emit_person(*peer);
        saved.map(|()| true)
    }

    /// Block (or unblock) a device: no sessions with it, so no offers.
    /// Blocking drops its trust and auto-accept,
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
        let open: Vec<_> = {
            let st = self.inner.st.lock().unwrap();
            for s in st.sessions(&peer).iter().chain(st.apart(&peer)) {
                let _ = s.close.send(true);
            }
            let theirs = st.transfers.going().filter(|t| t.rec.peer == peer);
            theirs.filter(|t| t.is_open()).map(|t| t.rec.id).collect()
        };
        // They hear of it if they're unblocked, but not why.
        open.into_iter().for_each(|id| _ = self.cancel(id, false));
        saved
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
        st.sort_people();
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
        let apart = |p: &&PeerId| !st.apart(p).is_empty() && st.sessions(p).is_empty();
        let apart = st.others.keys().filter(apart);
        some.map(|(peer, _)| peer).chain(apart).copied().collect()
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
            let (rec, b) = (rec.clone(), b.clone());
            async move {
                match tokio::time::timeout(Duration::from_secs(6), b.claim_nameplate(&rec)).await {
                    Ok(Ok(np)) => Some((np, b)),
                    _ => None,
                }
            }
        });
        let claimed: Vec<_> = futures::future::join_all(claims)
            .await
            .into_iter()
            .flatten()
            .collect();
        let valid_np = |np: &str| {
            !np.is_empty()
                && np.len() <= 32
                && np.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        };
        let mut to_release = Vec::new();
        let mut chosen: Option<(String, &'static str, PakeCode, u64)> = None;
        {
            let mut codes = self.inner.codes.lock().unwrap();
            let now = Instant::now();
            for (np, backend) in claimed {
                if !valid_np(&np) {
                    to_release.push((np, backend));
                    continue;
                }
                let active = codes.slots.get(&np).is_some_and(|s| s.expires > now);
                if chosen.is_some() {
                    if !active {
                        to_release.push((np, backend));
                    }
                    continue;
                }
                if active {
                    continue;
                }
                let code = PakeCode::generate(&np, 3);
                let id = codes.insert(np.clone(), code.clone(), now + ttl);
                chosen = Some((np, backend.name(), code, id));
            }
        }
        for (np, backend) in to_release {
            backend.release_nameplate(&np).await;
        }
        let (nameplate, claimed_by, code, code_id) = match chosen {
            Some((n, by, code, id)) => (n, Some(by), code, id),
            None => {
                let mut codes = self.inner.codes.lock().unwrap();
                let now = Instant::now();
                let mut picked = None;
                for _ in 0..64 {
                    let mut b = [0u8; 4];
                    getrandom::fill(&mut b).map_err(|e| Error::Other(e.to_string()))?;
                    let np = format!("{}", u32::from_le_bytes(b) % 1_000_000);
                    if !codes.slots.get(&np).is_some_and(|s| s.expires > now) {
                        let code = PakeCode::generate(&np, 3);
                        let id = codes.insert(np.clone(), code.clone(), now + ttl);
                        picked = Some((np, code, id));
                        break;
                    }
                }
                let (np, code, id) = picked
                    .ok_or_else(|| Error::Other("unable to allocate local nameplate".into()))?;
                (np, None, code, id)
            }
        };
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
                let (rec, np, tx, inner) = (
                    rec.clone(),
                    nameplate.clone(),
                    tx.clone(),
                    self.inner.clone(),
                );
                tokio::spawn(async move {
                    let slot_state = || {
                        inner
                            .codes
                            .lock()
                            .unwrap()
                            .slots
                            .get(&np)
                            .map(|s| (s.id, s.expires > Instant::now()))
                    };
                    if slot_state() != Some((code_id, true)) {
                        let _ = tx.send(false).await;
                        return;
                    }
                    let ok = b.publish_nameplate(&np, &rec).await;
                    if let Err(e) = &ok {
                        tracing::debug!("{}: publishing code {np} failed: {e}", b.name());
                    }
                    if matches!(slot_state(), None | Some((_, false))) {
                        b.release_nameplate(&np).await;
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
    /// Paths are dialled concurrently up to the responder's identity so a
    /// wrong or silent address cannot hold up the right one; the code itself
    /// is tried on one connection per peer at a time so a typo costs one try.
    pub async fn pair_with_code(&self, code: &PakeCode, hint_addrs: &[Address]) -> Result<PeerId> {
        let ch = self.pair_with_code_inner(code, hint_addrs).await?;
        let peer = ch.remote;
        self.inner.check_pairable(&peer)?;
        let _ = self.set_peer(peer, |e| e.verified = true);
        self.register_session(ch);
        Ok(peer)
    }

    async fn pair_with_code_inner(
        &self,
        code: &PakeCode,
        hint_addrs: &[Address],
    ) -> Result<SecureChannel> {
        let set = self.inner.discovery.read().unwrap().clone();
        let lookup_budget = self.inner.cfg.dial_timeout + self.inner.cfg.handshake_timeout;
        let recs = tokio::time::timeout(lookup_budget, set.lookup_nameplate(&code.nameplate))
            .await
            .map_err(|_| Error::Timeout)?;
        if hint_addrs.is_empty() && recs.iter().all(|r| r.addresses.is_empty()) {
            return Err(Error::NotFound(format!(
                "nobody is listening on code {}",
                code.nameplate
            )));
        }
        // Take addresses round-robin across hints and each returned record so
        // one bogus record full of addresses cannot crowd out the real holder,
        // and bound total dials to what a single peer record can hold.
        let mut sources: Vec<std::slice::Iter<'_, Address>> = Vec::with_capacity(1 + recs.len());
        if !hint_addrs.is_empty() {
            sources.push(hint_addrs.iter());
        }
        for r in &recs {
            sources.push(r.addresses.iter());
        }
        let mut addrs = Vec::new();
        let mut seen = HashSet::new();
        while addrs.len() < crate::discovery::MAX_ADDRESSES {
            let mut progressed = false;
            for src in &mut sources {
                for a in src.by_ref() {
                    if seen.insert(a.clone()) && self.inner.transports.knows(a) {
                        addrs.push(a.clone());
                        progressed = true;
                        break;
                    }
                }
                if addrs.len() >= crate::discovery::MAX_ADDRESSES {
                    break;
                }
            }
            if !progressed {
                break;
            }
        }
        let params = HandshakeParams {
            expect: None,
            pake: Some(code.clone()),
        };
        let gate: Arc<dyn crypto::HandshakeGate> = Arc::new(PakeGate {
            inner: self.inner.clone(),
            peers: Mutex::default(),
        });
        let plan = self.dial_plan(&addrs);
        let stagger = Duration::from_millis(plan.iter().map(|(_, d)| *d).max().unwrap_or(0))
            .min(self.inner.cfg.dial_timeout);
        let deadline = tokio::time::Instant::now()
            + stagger
            + self.inner.cfg.dial_timeout
            + self.inner.cfg.handshake_timeout;
        let mut futs: FuturesUnordered<_> = plan
            .into_iter()
            .map(|(a, delay)| {
                let params = params.clone();
                let gate = gate.clone();
                async move {
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                    let link = self.dial_link(&a, None).await?;
                    tokio::time::timeout(
                        self.inner.cfg.handshake_timeout,
                        crypto::connect_gated(
                            &self.inner.suites,
                            link,
                            &self.inner.identity,
                            &params,
                            Some(gate),
                        ),
                    )
                    .await
                    .unwrap_or(Err(Error::Timeout))
                }
            })
            .collect();
        // Keep the most telling error rather than aborting other in-flight
        // paths: a wrong or blocked address must not kill the real holder.
        let telling = |e: &Error| match e {
            Error::Auth(_) => 2,
            Error::Refused(_) => 1,
            _ => 0,
        };
        let mut best: Option<Error> = None;
        let mut last = Error::NotFound("no dialable address".into());
        loop {
            match tokio::time::timeout_at(deadline, futs.next()).await {
                Ok(Some(Ok(ch))) => return Ok(ch),
                Ok(Some(Err(e))) if telling(&e) > 0 => {
                    if best.as_ref().is_none_or(|b| telling(&e) > telling(b)) {
                        best = Some(e);
                    }
                }
                Ok(Some(Err(e))) => last = e,
                Ok(None) => break,
                Err(_) => return Err(best.unwrap_or(Error::Timeout)),
            }
        }
        if let Some(e) = best {
            return Err(e);
        }
        Err(Error::NotFound(format!(
            "no device took code {}: it may have expired or been used already, or its device can't be reached ({last})",
            code.nameplate
        )))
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
                                if matches!(e, Error::Unsupported(_)) {
                                    n.old_called();
                                }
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
        let used_code: Mutex<Option<(String, u64)>> = Mutex::new(None);
        let committed = AtomicBool::new(false);
        self.prune_expired_codes(Instant::now());
        let fut = crypto::accept_with(
            &self.inner.suites,
            link,
            &self.inner.identity,
            |pre| {
                if !pre.pake {
                    return Ok(HandshakeParams::default());
                }
                let codes = inner.codes.lock().unwrap();
                let now = Instant::now();
                // A code that already paired a device is not reported as such:
                // whoever asks can't tell it from a code that never existed.
                let slot = codes
                    .slots
                    .get(&pre.nameplate)
                    .filter(|s| s.expires > now)
                    .ok_or_else(|| Error::Handshake("unknown or expired code".into()))?;
                *used_code.lock().unwrap() = Some((pre.nameplate.clone(), slot.id));
                Ok(HandshakeParams {
                    expect: None,
                    pake: Some(slot.code.clone()),
                })
            },
            |peer| {
                inner.check_pairable(&peer)?;
                let Some((np, id)) = used_code.lock().unwrap().clone() else {
                    return Ok(());
                };
                let mut codes = inner.codes.lock().unwrap();
                let now = Instant::now();
                if codes
                    .slots
                    .get(&np)
                    .is_some_and(|s| s.id == id && s.expires > now)
                {
                    codes.slots.remove(&np);
                    committed.store(true, Ordering::Release);
                    Ok(())
                } else {
                    Err(Error::Handshake(format!("code {np} is no longer valid")))
                }
            },
        );
        let res = tokio::time::timeout(self.inner.cfg.handshake_timeout, fut)
            .await
            .unwrap_or(Err(Error::Timeout));
        let used_code = used_code.into_inner().unwrap();
        match (res, used_code) {
            (Ok(ch), None) => {
                self.register_session(ch);
                Ok(())
            }
            (Ok(ch), Some((np, id))) => {
                self.spawn_release_code(np.clone(), id);
                let peer = ch.remote;
                self.inner.check_pairable(&peer)?;
                let _ = self.set_peer(peer, |e| e.verified = true);
                self.register_session(ch);
                self.emit(Event::CodeUsed {
                    nameplate: np,
                    peer,
                });
                Ok(())
            }
            (Err(e), Some((np, id))) => {
                // If the link died while sending CONFIRM after taking the code,
                // keep the code consumed so no second device can pair with it,
                // and withdraw its nameplate.
                if committed.load(Ordering::Acquire)
                    || (matches!(e, Error::Auth(_)) && self.note_wrong_guess(&np, id))
                {
                    self.spawn_release_code(np, id);
                }
                Err(e)
            }
            (Err(e), None) => Err(e),
        }
    }

    /// Count a wrong guess at code `id`; burn the code on the last allowed
    /// one. Returns whether it was burned.
    fn note_wrong_guess(&self, np: &str, id: u64) -> bool {
        let mut codes = self.inner.codes.lock().unwrap();
        let Some(s) = codes.slots.get_mut(np).filter(|s| s.id == id) else {
            return false;
        };
        s.failures += 1;
        if s.failures < CODE_MAX_FAILURES {
            return false;
        }
        codes.slots.remove(np);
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
        let removed = self
            .inner
            .codes
            .lock()
            .unwrap()
            .slots
            .remove(nameplate)
            .map(|s| s.id);
        if let Some(id) = removed {
            self.release_code_nameplate(nameplate, id).await;
        }
    }

    /// Withdraw `np` from discovery unless a newer code took `np`.
    async fn release_code_nameplate(&self, np: &str, id: u64) {
        let superseded = self
            .inner
            .codes
            .lock()
            .unwrap()
            .slots
            .get(np)
            .is_some_and(|s| s.id > id && s.expires > Instant::now());
        if superseded {
            return;
        }
        let set = self.inner.discovery.read().unwrap().clone();
        set.release_nameplate(np).await;
    }

    fn spawn_release_code(&self, np: String, id: u64) {
        let node = self.clone();
        tokio::spawn(async move {
            node.release_code_nameplate(&np, id).await;
        });
    }

    /// Drop expired codes and withdraw any unused ones from discovery.
    fn prune_expired_codes(&self, now: Instant) {
        let expired: Vec<(String, u64)> = {
            let mut codes = self.inner.codes.lock().unwrap();
            let mut gone = Vec::new();
            codes.slots.retain(|np, s| {
                if s.expires <= now {
                    gone.push((np.clone(), s.id));
                    false
                } else {
                    true
                }
            });
            gone
        };
        if !expired.is_empty() {
            let node = self.clone();
            tokio::spawn(async move {
                for (np, id) in expired {
                    node.release_code_nameplate(&np, id).await;
                }
            });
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
        if self.is_blocked(&peer) {
            return Err(Error::Auth("this device is blocked".into()));
        }
        if self.is_connected(&peer) || !self.inner.st.lock().unwrap().apart(&peer).is_empty() {
            return Ok(());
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
        let said = Msg::Signal { data };
        if !said.fits() {
            return Err(Error::protocol("that's too much to say at once"));
        }
        let st = self.inner.st.lock().unwrap();
        let session = st.sessions(&to).iter().find(|s| s.feats.said_hello());
        let session = session.ok_or(Error::Closed)?;
        // It may well be an answer.
        session.ctl.reply(said);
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
        let agreeing = self.inner.st.lock().unwrap().knows(&peer);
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
            let (behind, around) = (st.behind(now), st.knows(&peer));
            let has = st.sessions.entry(peer).or_default();
            if let Some((_, _, tried)) = st.widen.get_mut(&peer) {
                let best = tried.best;
                let poor = |s: &&Sess| s.is_poor(now, best, &behind);
                let poor = has.iter().filter(|s| !is_alone(s, has, None)).filter(poor);
                let poor = poor.count();
                // With that much still to come it's worth to look at all.
                let pace: f64 = has.iter().filter_map(|s| s.pace(now, &behind)).sum();
                let coming = st.transfers.going().filter(|t| t.rec.peer == peer);
                let coming = coming.filter(|t| !t.sends());
                let left: u64 = coming.map(Transfer::left).sum();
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
        let old = suite == apart::old::SUITE;
        let (ctl_tx, ctl_rx) = Ctl::new();
        let (data_tx, data_rx) = mpsc::channel::<Msg>(2);
        let (close_tx, close_rx) = watch::channel(false);
        let asked = Arc::<Asked>::default();
        let feats = Arc::<Feats>::default();
        let probe_ack = Arc::new(AtomicU64::new(
            PROBE_PING | self.inner.epoch.elapsed().as_millis() as u64,
        ));
        let sid;
        let (learn, refused);
        {
            let mut st = self.inner.st.lock().unwrap();
            // They may just have been blocked.
            if st.peers.get(&remote).is_some_and(|p| p.blocked) {
                tracing::debug!("{} is blocked", remote.fingerprint());
                return;
            }
            if !st.let_in(&remote) {
                tracing::debug!("too many strangers: not {}", remote.fingerprint());
                return;
            }
            st.next_sess += 1;
            sid = st.next_sess;
            // While files are on the move there can be more for a moment: who receives
            // them sees which are the best, and closes the others.
            let moves = [Role::Receiver, Role::Sender].map(|role| st.moves(&remote, role));
            let more = moves != [false; 2] && st.knows(&remote);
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
                probe: None,
            });
            // Best kind first: control messages take the first. Of two alike
            // the older one may be dead, and the other side have moved on.
            list.sort_by_key(|s| (Kind::of(&s.info), std::cmp::Reverse(s.id)));
            refused = st.refused.remove(&remote).is_some();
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
        if refused {
            self.emit_person(remote);
        }
        self.emit(Event::SessionUp {
            peer: remote,
            info: info.clone(),
            suite: suite.to_string(),
        });
        {
            // One that says something newer comes after it.
            let _st = self.inner.st.lock().unwrap();
            ctl_tx.send(self.hello());
        }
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
                let bytes = match old {
                    true => apart::old::encode(m),
                    false => {
                        let failed = |e: &Error| tracing::error!("not sent: {e}");
                        m.encode().inspect_err(failed).ok()
                    }
                };
                let Some(bytes) = bytes else { continue };
                if tx.put(&bytes).await.is_err() {
                    break;
                }
                meter().add(Io::NetOut, bytes.len());
            }
        });

        // Server: reads what was asked for from disk, outside the state lock.
        let node = self.clone();
        let asked2 = asked.clone();
        let ctl2 = ctl_tx.clone();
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
                    true => asked2.next(|of| match since.values().any(|(its, _)| its == of) {
                        true => SLOW,
                        // That's next to nothing.
                        false if of.1 != asked::Kind::Pieces => Duration::ZERO,
                        false => node.upload_wait(remote, &of.0, 0),
                    }),
                    false => Err(Some(SLOW)),
                };
                let wait = match next {
                    Ok(req) => {
                        let (node, asked, of) = (node.clone(), asked2.clone(), req.of());
                        let (ctl, data) = (ctl2.clone(), data_tx.clone());
                        let held = Held::new(&node, remote, of);
                        let done = held.clone();
                        let one = serves.spawn(async move {
                            let served = node.serve(remote, req, &asked).await;
                            served.said.into_iter().for_each(|m| ctl.reply(m));
                            if let Some((msg, wire)) = served.pieces {
                                node.upload_wait(remote, &of.0, wire as i64);
                                done.over();
                                let _ = data.send(msg).await;
                            }
                        });
                        since.insert(one.id(), (of, held));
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
                let msg = match () {
                    () if old => node.old_says(&ctx, &bytes),
                    () if ctx.feats.apart.load(Ordering::Relaxed) => Msg::decode_common(&bytes),
                    () => match Msg::decode(&bytes) {
                        Ok(m) => Some(m),
                        Err(e) => break format!("malformed message: {e}"),
                    },
                };
                let Some(msg) = msg else { continue };
                if node.is_shut_down() {
                    break "shut down".to_string();
                }
                if let Err(e) = node.on_msg(&ctx, msg) {
                    break format!("protocol error: {e}");
                }
            };
            writer.abort();
            server.abort();
            let met = ctx.feats.said_hello();
            node.on_session_down(remote, sid, reason, met);
        });
    }

    /// `met` if they said anything on it.
    fn on_session_down(&self, peer: PeerId, sid: u64, reason: String, met: bool) {
        let mut st = self.inner.st.lock().unwrap();
        let apart = st.apart(&peer).iter().any(|s| s.id == sid);
        if apart && st.sessions(&peer).iter().all(|s| s.id != sid) {
            drop(st);
            return self.apart_is_down(peer, sid, reason);
        }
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
            of_use = reason != SILENCE && worked || apart;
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
        let other = st.sessions(&peer).iter().find(|s| s.feats.said_hello());
        if let Some(s) = other {
            st.greet(&peer, &s.ctl);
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
        // One that doesn't want us closes it right after the handshake. That's
        // no better than not being there.
        if away && (!met || !of_use) {
            self.put_off(&mut st, peer);
        }
        let mut without = HashSet::new();
        for t in st.transfers.going_mut().filter(|_| away) {
            if t.swarm.as_ref().is_some_and(|s| s.has(&peer)) {
                t.leaves(&peer, false);
                without.insert(t.rec.peer);
            }
        }
        let waits = |t: &&Transfer| away && t.rec.peer == peer && t.status() == Status::Active;
        let wait: Vec<_> = st
            .transfers
            .going()
            .filter(waits)
            .map(|t| t.rec.id)
            .collect();
        drop(st);
        if !away {
            // It may have been the one that said more than the others.
            self.agree_anew(peer);
        }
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
                version,
                features,
                oldest,
                ..
            } => match apart::Version::of(version, oldest) {
                Some(theirs) => self.comes_apart(ctx, theirs)?,
                None => self.on_hello(ctx, &features),
            },
            Msg::Waiting { files } => self.waits_there(ctx.peer, files),
            Msg::Signal { data } => {
                // One nobody here knows of isn't worth the session.
                if let Ok(what) = serde_json::from_slice(&data) {
                    self.inner.signals.heard(ctx.peer, what, data.len());
                }
            }
            Msg::Ping { n } => ctx.ctl.reply(Msg::Pong { n }),
            Msg::Pong { n } => {
                if n & PROBE_PING != 0 {
                    ctx.probe_ack.fetch_max(n, Ordering::Relaxed);
                }
            }
            Msg::Profile { name } => self.on_profile(ctx, name),
            Msg::Offer {
                id,
                said,
                note,
                share,
                pages,
                page,
            } => {
                let offer = Offer {
                    said,
                    note,
                    share,
                    pages,
                    page,
                };
                self.on_offer(ctx, id, offer)?;
            }
            Msg::Say { id, said, heard } => self.on_say(ctx, id, said, heard),
            Msg::Over { id, how } => self.on_over(ctx, id, how),
            Msg::GetList { id, page } => self.on_get_list(ctx, id, page)?,
            Msg::List { id, page, data } => self.on_list(ctx, id, page, data),
            Msg::GetCuts { id, of } => self.on_get_cuts(ctx, id, of)?,
            Msg::Cuts { id, of, cuts, not } => self.on_cuts(ctx, id, of, (cuts, not)),
            Msg::Get { id, what } => self.on_get(ctx, id, what)?,
            Msg::Pieces { id, what, by, data } => self.on_pieces(ctx, id, (what, by), data)?,
            Msg::Without { id, what, not } => self.on_without(ctx, id, what, not),
            Msg::Got {
                id,
                files,
                bytes,
                new,
            } => self.on_got(ctx, id, (files, bytes), new),
            Msg::Shares { id, what } => self.on_shares(ctx, id, what),
        }
        Ok(())
    }

    /// The first word on a connection. It can come again, when what they can do changes.
    fn on_hello(&self, ctx: &SessCtx, features: &[String]) {
        let there: HashMap<_, _> = features.iter().filter_map(|f| change::feature(f)).collect();
        let mut changers = ctx.feats.changers.lock().unwrap();
        let same = *changers == there;
        *changers = there;
        drop(changers);
        let known = ctx.feats.hello.swap(true, Ordering::Relaxed);
        if !known || !same {
            self.agree_anew(ctx.peer);
        }
        if known {
            return;
        }
        let mut st = self.inner.st.lock().unwrap();
        // They were updated, or this one was.
        let was_apart = st.others.remove(&ctx.peer).is_some();
        let on = st.sessions(&ctx.peer).iter().find(|s| s.id == ctx.sid);
        let on = on.filter(|s| Kind::of(&s.info) == Kind::Relayed);
        if on.is_none_or(|s| st.spoilt(&ctx.peer, &s.info.remote) < 2) {
            st.backoff.remove(&ctx.peer);
        }
        // Who has a better one hardly comes this way: they may have been started anew, or be on another
        // network, and nothing says that the others are dead.
        let at = self.probed_at();
        let all = st.sessions.get_mut(&ctx.peer).into_iter().flatten();
        let better = all.take_while(|s| s.id != ctx.sid);
        better.for_each(|s| s.probe(at));
        st.greet(&ctx.peer, &ctx.ctl);
        self.share_with(&mut st, ctx);
        let theirs = st.transfers.going().filter(|t| t.rec.peer == ctx.peer);
        let theirs = Vec::from_iter(theirs.filter(|t| t.takes()).map(|t| t.rec.id));
        drop(st);
        // They may have been started anew, and know nothing of what they couldn't read.
        for id in theirs {
            self.deals(&id, Transfer::tries_all);
        }
        self.inner
            .signals
            .heard(ctx.peer, serde_json::Value::Null, 0);
        self.inner.wake.notify_one();
        self.pump_peer(&ctx.peer);
        if was_apart {
            self.emit_person(ctx.peer);
        }
    }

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
    /// Do this to a transfer, if it's still there.
    fn with<R>(&self, id: &TransferId, what: impl FnOnce(&mut Transfer) -> R) -> Option<R> {
        let mut st = self.inner.st.lock().unwrap();
        st.transfers.get_mut(id).map(what)
    }

    // ----- what's left of those that are over --------------------------------

    /// Delete what's left of a transfer that's over, but not what was received
    /// of it. That may take a while with many files.
    fn clear(&self, t: &mut Transfer) {
        self.delete(vec![self.left(t)]);
    }

    /// The folders that are no longer needed, as it's over.
    fn left(&self, t: &mut Transfer) -> Left {
        let staging = &t.get.staging;
        staging.over.store(true, Ordering::SeqCst);
        t.rec.staged |= staging.made.load(Ordering::SeqCst);
        let its = t.staging_dir().filter(|_| t.rec.staged && !t.sends());
        Left {
            id: t.rec.id,
            dirs: t.rec.made.clone().into_iter().chain(its).collect(),
            recent: t.rec.updated_at + BACK_WITHIN > crate::store::now_secs(),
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
                let gone = |dir: &PathBuf| match std::fs::remove_dir_all(dir) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        !node.inner.drives.may_have(dir)
                    }
                    done => done.is_ok(),
                };
                let (id, store) = (left.id, &node.inner.store);
                let gone = left.dirs.iter().filter(|dir| !gone(dir)).count() == 0;
                if !gone && left.recent {
                    let mut st = node.inner.st.lock().unwrap();
                    st.left_at = Some(Instant::now() + LEFT_AGAIN);
                    st.left.push(left);
                } else if left.forget {
                    if let Err(e) = store.delete_transfer(&id) {
                        tracing::warn!("forgetting transfer {id}: {e}");
                    }
                } else if gone {
                    node.with(&id, |t| {
                        (t.rec.made, t.rec.staged) = (None, false);
                        t.get.staging.made.store(false, Ordering::SeqCst);
                        let _ = t.save(store);
                    });
                }
            }
        });
    }

    /// FileShare ended before that was done.
    fn forget_all(&self) {
        let mut st = self.inner.st.lock().unwrap();
        let over = |t: &&Transfer| t.rec.removed && t.rec.deal.settled();
        let over = st.transfers.values().filter(over).map(|t| t.rec.id);
        for id in over.collect::<Vec<_>>() {
            self.forget(&mut st, &id);
        }
        let ended = st.transfers.values_mut().filter(|t| !t.is_open());
        let left = ended.map(|t| self.left(t)).collect();
        self.delete(left);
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
        for s in self.inner.st.lock().unwrap().every_session_mut() {
            if !s.works(now, self.inner.cfg.probe_timeout) {
                let _ = s.close.send(true);
            }
        }
        let changed = {
            let mut w = self.inner.net.lock().unwrap();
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

    fn probed_at(&self) -> (Instant, u64) {
        let since_ms = self.inner.epoch.elapsed().as_millis() as u64;
        (Instant::now(), since_ms)
    }

    /// Tell the node the network changed (apps can call this from OS
    /// connectivity callbacks; the node also notices by itself within a
    /// couple of seconds). Sessions that stay silent for `probe_timeout`
    /// are dropped and redialled.
    pub fn network_changed(&self) {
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
            let at = self.probed_at();
            st.every_session_mut().for_each(|s| s.probe(at));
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
        self.note_peers();
        let now = Instant::now();
        self.prune_expired_codes(now);
        let mut pump = HashSet::new();
        let (mut steps, mut more) = (Vec::new(), Vec::new());
        let apart;
        {
            let mut st = self.inner.st.lock().unwrap();
            let listing = |t: &Transfer| !t.sends() && !t.rec.listed && t.is_open();
            let familiar = match st.transfers.going().any(listing) {
                true => st.familiar(),
                false => HashSet::new(),
            };
            let st = &mut *st;
            let node_limit = self.inner.policy.limits().download;
            for s in st.sessions.values().flatten() {
                s.speed.lock().unwrap().look(now);
            }
            let (near, others) = self.share_tick(st, now);
            steps.extend(others.into_iter().map(|id| (id, Step::Shows)));
            // The others may have what didn't come of the limits.
            let mut give_back = |back: line::Back| -> u64 {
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
                    let _ = t.save(&self.inner.store);
                }
                steps.extend(t.next_step(now).map(|step| (t.rec.id, step)));
                if t.untold {
                    more.push((t.rec.id, t.more()));
                }
                if t.sends() {
                    continue;
                }
                let peer = t.rec.peer;
                let theirs = st.sessions.get(&peer).map_or(&[][..], |s| s);
                // On connecting they're told of all of it.
                let new: Vec<_> = std::mem::take(&mut t.news).iter().collect();
                deal::say_on_each(theirs, &t.tells_got(&new));
                if t.takes() || familiar.contains(&peer) {
                    if let Some(s) = t.asks_pages_on(theirs) {
                        t.next_pages(s.id, &s.ctl);
                    }
                }
                let back = t.inflight.given_up();
                if !back.is_empty() {
                    let back = give_back(back);
                    t.had = t.had.saturating_sub(back);
                    t.bucket.charge(t.rec.rate_limit, -(back as i64), now);
                }
                if !t.takes() || !t.is_moving() {
                    continue;
                }
                // A download held back by a speed limit asks for more as its
                // allowance comes back. And of several paths one may have gone
                // silent.
                let limits = [node_limit, t.rec.rate_limit];
                let peer_limit = st.peers.get(&peer).and_then(|p| p.limits.download);
                let limited = limits.into_iter().chain([peer_limit]).any(|l| l.is_some());
                let idle = t.load() == 0 && t.regions.is_empty();
                let asked = !t.inflight.is_empty() || !t.regions.is_empty();
                let several = theirs.len() > 1 && asked;
                if limited || idle || several || t.swarm.is_some() {
                    pump.insert(peer);
                }
            }
            if st.left_at.is_none_or(|at| at <= now) {
                self.delete(std::mem::take(&mut st.left));
            }
            let wants = st.transfers.going().filter(|t| t.wants_connection());
            let wanted: HashSet<PeerId> = wants
                .map(|t| t.rec.peer)
                .chain(near)
                .chain(st.wanted.iter().copied())
                .collect();
            for p in wanted {
                let blocked = st.peers.get(&p).is_some_and(|e| e.blocked);
                if !blocked {
                    self.dial_if_due(st, p);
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
            apart = st.wait_apart();
        }
        self.tell_apart(apart);
        for (id, more) in more {
            self.emit_progress(id, more);
        }
        for (id, step) in steps {
            self.goes_on(id, step);
        }
        self.update_holds();
        for p in pump {
            self.pump_peer(&p);
        }
    }

    fn goes_on(&self, id: TransferId, step: Step) {
        match step {
            Step::Lists => {
                let node = self.clone();
                // If it doesn't work, the transfer says so.
                tokio::spawn(async move { _ = node.lists(id).await });
            }
            Step::Shows => self.emit_update(&id),
            Step::Agrees => self.agree_once_more(&id),
            Step::Offers => self.offers_again(&id),
            Step::LooksForHeld => {
                self.apart(("held", id), |node, (_, id)| node.look_held(id));
            }
            Step::IsListed => self.is_listed(id),
            Step::Looks => self.look(id),
            Step::Keeps => self.keep(id, false),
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
}

/// What's to be done about a transfer as time goes by.
enum Step {
    /// Sender: find out what's in it.
    Lists,
    /// Say how far that is.
    Shows,
    /// See whether a module works by now.
    Agrees,
    LooksForHeld,
    /// Say once more what there is for them.
    Offers,
    /// Receiver: all of its list came.
    IsListed,
    Looks,
    Keeps,
}

impl Transfer {
    fn next_step(&self, now: Instant) -> Option<Step> {
        let waits = self.rec.deal.mine.waits;
        let has = |some: &[Waits]| some.iter().any(|w| waits.has(*w));
        let due = self.look_at.is_none_or(|at| at <= now) && !waits.has(Waits::PAUSED);
        if !self.is_open() {
            return None;
        }
        if self.sends() {
            return match self.rec.listed {
                false if self.looking => Some(Step::Shows),
                false => due.then_some(Step::Lists),
                true if !due || self.looking => None,
                true if waits.has(Waits::MODULE) => Some(Step::Agrees),
                true if !self.give.held.is_empty() => Some(Step::LooksForHeld),
                true => self.is_unheard().then_some(Step::Offers),
            };
        }
        if self.looking {
            return None;
        }
        let wrong = has(&[Waits::PLACE, Waits::FULL, Waits::MODULE]);
        let looks = self.folder != Folder::There || wrong;
        match () {
            () if !self.rec.listed && self.is_listed() => Some(Step::IsListed),
            () if self.takes() && looks && due => Some(Step::Looks),
            () => self.is_due().then_some(Step::Keeps),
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

/// How much of what a peer asked for may wait to be sent before we stop
/// listening to it. Far more than a device asks for at once for one transfer,
/// or two that ask each other for a lot would both stop.
const MAX_DUE: usize = 4 << 20;
/// How many files of each transfer are in events and lists. With all of them, one
/// of many files would take megabytes each time.
pub(crate) const FIRST_FILES: usize = 100;
/// How many pieces are on their way for one transfer at most, however small.
const MAX_INFLIGHT: usize = 512;
/// Transfers that something is read of side by side for one connection. One that
/// takes longer isn't counted, but for so many.
const SERVES: usize = 4;
const SERVES_SLOW: usize = 32;
const SLOW: Duration = Duration::from_millis(100);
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
        let size = m.size();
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
    /// It was of a version that speaks another protocol.
    apart: AtomicBool,
    /// Its modules that change pieces, and what each says.
    changers: Mutex<HashMap<String, String>>,
}

impl Feats {
    fn said_hello(&self) -> bool {
        self.hello.load(Ordering::Relaxed)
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

/// Files that are all here get their place once there are so many of them.
const FINISH_TOGETHER: usize = if cfg!(test) { 2 } else { 64 };

/// How many are open until then: some systems allow no more than 256.
const OPEN_TOGETHER: usize = if cfg!(test) { 1 } else { 64 };

/// How many are made safe at once.
const SAFE_TOGETHER: usize = if cfg!(test) { 2 } else { 4096 };

/// When to try again to delete what couldn't be.
const LEFT_AGAIN: Duration = Duration::from_secs(10);

/// What [`Node::apart`] works with. In words it says what's done, for tests.
trait Work: std::fmt::Debug + Send + 'static {}
impl<T: std::fmt::Debug + Send + 'static> Work for T {}

#[cfg(test)]
type Apart = Box<dyn FnOnce(&Node) + Send>;
/// By session, how many pieces are on their way, and their bytes.
type Load = HashMap<u64, (usize, u64)>;

/// So much is taken of the limits before something is read to be sent, until it's
/// known how much it is or one of these is gone: what comes next waits for it, also
/// over another path.
#[derive(Clone)]
struct Held {
    node: Node,
    peer: PeerId,
    id: TransferId,
    size: i64,
    since: Instant,
    over: Arc<AtomicBool>,
}

impl Held {
    fn new(node: &Node, peer: PeerId, (id, kind): asked::Of) -> Self {
        let size = match kind {
            asked::Kind::Pieces => manifest::MAX_CHUNK_SIZE.into(),
            _ => 0,
        };
        node.upload_wait(peer, &id, size);
        Self {
            node: node.clone(),
            peer,
            id,
            size,
            since: Instant::now(),
            over: Arc::default(),
        }
    }

    fn over(&self) {
        if !self.over.swap(true, Ordering::SeqCst) {
            self.node.upload_wait(self.peer, &self.id, -self.size);
        }
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.over();
    }
}

/// Ask a disk that may take its time, without holding up others.
fn waiting<R>(what: impl FnOnce() -> R) -> R {
    use tokio::runtime::{Handle, RuntimeFlavor};
    match Handle::try_current().map(|h| h.runtime_flavor()) {
        Ok(RuntimeFlavor::MultiThread) => tokio::task::block_in_place(what),
        _ => what(),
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
