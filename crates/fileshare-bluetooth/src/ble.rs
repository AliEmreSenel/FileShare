//! Finding FileShare devices nearby over Bluetooth LE.
//!
//! Each device advertises FileShare's service and serves its signed peer
//! record from one readable characteristic, encrypted for its contacts unless
//! it's discoverable ([`fileshare_core::hidden`]). A device that sees the
//! service connects, reads the record, checks its signature and lists the peer
//! as nearby; files then go over the LAN or a relay as usual, and over
//! Bluetooth itself ([`crate::link`]). Records are signed by the device key,
//! so Bluetooth can hide devices but never forge them. The record is trimmed
//! to fit one attribute (512 bytes), keeping the addresses most likely to
//! work from elsewhere.

use crate::link;
use async_trait::async_trait;
#[cfg(kani)]
use fileshare_core::engine::small::HashMap;
use fileshare_core::{
    discovery::{Discovery, PeerRecord, SignedPeerRecord},
    hidden::{Circle, Said},
    Identity, PeerId, Result,
};
#[cfg(not(kani))]
use std::collections::HashMap;
use std::{
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};
use tokio::sync::watch;

/// FileShare's GATT service, advertised by every device that can be found.
pub const SERVICE_UUID: &str = "625bd8b3-5bcd-4551-8eae-e6c071fe214b";
/// Its one characteristic: the device's signed peer record ([`Said`], postcard).
pub const RECORD_UUID: &str = "625bd8b4-5bcd-4551-8eae-e6c071fe214b";
/// An attribute value can't be longer.
pub const MAX_VALUE: usize = 512;
/// A device not seen again for this long is no longer nearby.
const NEARBY_FOR: Duration = Duration::from_secs(150);
/// Read a device's record again at most this often.
const REREAD_AFTER: Duration = Duration::from_secs(60);
/// After a read that didn't work. Longer than one may take.
const RETRY_AFTER: Duration = Duration::from_secs(20);
const MAX_SEEN: usize = if cfg!(kani) { 2 } else { 256 };

/// What the platform code and the discovery backend share.
#[derive(Default)]
pub struct Shared {
    served: RwLock<Option<Vec<u8>>>,
    near: Mutex<Near>,
    /// When each Bluetooth address is next due a read.
    due: Mutex<HashMap<String, Instant>>,
    circle: Arc<Circle>,
    pub(crate) links: link::Links,
}

/// Who is nearby.
#[derive(Default)]
struct Near(HashMap<PeerId, Seen>);

struct Seen {
    record: SignedPeerRecord,
    /// The record's number.
    seq: u64,
    at: Instant,
    /// The Bluetooth address it was read from.
    address: String,
}

impl Seen {
    fn is_nearby(&self, now: Instant) -> bool {
        now.duration_since(self.at) < NEARBY_FOR
    }
}

impl Near {
    fn all(&self, now: Instant) -> impl Iterator<Item = (&PeerId, &Seen)> {
        self.0.iter().filter(move |(_, s)| s.is_nearby(now))
    }

    fn get(&self, peer: &PeerId, now: Instant) -> Option<&Seen> {
        self.0.get(peer).filter(|s| s.is_nearby(now))
    }

    /// `peer` was just `seen`, unless there are too many.
    fn add(&mut self, peer: PeerId, mut seen: Seen) -> bool {
        let now = seen.at;
        self.0.retain(|_, s| s.is_nearby(now));
        let known = self.0.remove(&peer);
        if known.is_none() && self.0.len() >= MAX_SEEN {
            return false;
        }
        // An older record than the one we have (from another address, say)
        // still says the device is here.
        if let Some(newer) = known.filter(|old| old.seq > seen.seq) {
            (seen.record, seen.seq) = (newer.record, newer.seq);
        }
        self.0.insert(peer, seen);
        true
    }
}

impl Shared {
    /// The value to serve from the record characteristic.
    pub fn served(&self) -> Option<Vec<u8>> {
        self.served.read().unwrap().clone()
    }

    /// Whether the device at `address` is due a read.
    pub fn should_read(&self, address: &str) -> bool {
        self.due_within(address, Duration::ZERO)
    }

    /// The device at `address` just read our record, so it is here: whether
    /// to read its record now too, a little before it is due.
    pub fn should_read_back(&self, address: &str) -> bool {
        self.due_within(address, REREAD_AFTER / 2)
    }

    fn due_within(&self, address: &str, early: Duration) -> bool {
        let mut due = self.due.lock().unwrap();
        let now = Instant::now();
        due.retain(|_, t| *t > now);
        if due.get(address).is_some_and(|t| *t > now + early) {
            return false;
        }
        due.insert(address.to_string(), now + RETRY_AFTER);
        true
    }

    /// A value read from the device at `address`. Returns the peer when it
    /// was a valid record.
    pub fn found(&self, address: &str, value: &[u8]) -> Option<PeerId> {
        let said: Said = postcard::from_bytes(value).ok()?;
        let heard = self.circle.hear(said.clone());
        // Someone who can't be told may be by the next time.
        if heard.is_some() || matches!(said, Said::Sealed(_)) {
            let next = Instant::now() + REREAD_AFTER;
            self.due.lock().unwrap().insert(address.to_string(), next);
        }
        let (signed, record) = heard?;
        let seen = Seen {
            record: signed,
            seq: record.seq,
            at: Instant::now(),
            address: address.to_string(),
        };
        let added = self.near.lock().unwrap().add(record.peer, seen);
        added.then_some(record.peer)
    }

    fn nearby(&self) -> Vec<SignedPeerRecord> {
        let near = self.near.lock().unwrap();
        near.all(Instant::now())
            .map(|(_, s)| s.record.clone())
            .collect()
    }

    /// The Bluetooth address of a FileShare device nearby.
    pub(crate) fn address_of(&self, peer: &PeerId) -> Option<String> {
        let near = self.near.lock().unwrap();
        Some(near.get(peer, Instant::now())?.address.clone())
    }

    /// The FileShare device at a Bluetooth address, if one is nearby.
    fn peer_at(&self, address: &str) -> Option<PeerId> {
        let near = self.near.lock().unwrap();
        let mut all = near.all(Instant::now());
        all.find(|(_, s)| s.address == address).map(|(p, _)| *p)
    }
}

/// How a started [`Beacon`] is doing.
pub enum Health {
    Working,
    /// Not now, for this reason. It goes on by itself when it can.
    Waiting(String),
    /// It has to be started again.
    Stopped,
}

/// A started [`Beacon`]; dropping it stops it.
#[async_trait]
pub trait Running: Send + Sync {
    fn health(&self) -> Health;
    /// Open a data channel to the device at `address`, where it takes them
    /// at `psm`.
    async fn open(&self, _address: &str, _psm: u16) -> std::io::Result<link::Opened> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
}

/// The platform's Bluetooth LE: advertise and serve the record, and look
/// for others all the time.
#[async_trait]
pub trait Beacon: Send + Sync + 'static {
    async fn start(&self, shared: Arc<Shared>) -> std::io::Result<Box<dyn Running>>;
}

pub struct BleDiscovery {
    identity: Identity,
    shared: Arc<Shared>,
    beacon: Arc<dyn Beacon>,
    state: Mutex<(bool, Option<String>)>,
    /// The record last published, and where it said links are taken.
    published: Mutex<(Option<PeerRecord>, Option<u16>)>,
}

impl BleDiscovery {
    pub fn new(identity: Identity, beacon: Arc<dyn Beacon>, circle: Arc<Circle>) -> Arc<Self> {
        Arc::new(Self {
            identity,
            shared: Arc::new(Shared {
                circle,
                ..Default::default()
            }),
            beacon,
            state: Mutex::new((false, None)),
            published: Mutex::default(),
        })
    }

    /// Links over Bluetooth to and from the devices this finds.
    pub fn transport(&self) -> link::BleTransport {
        link::BleTransport::new(self.shared.clone())
    }

    /// Serve the published record, with where links are taken now.
    fn serve(&self) -> Result<()> {
        let mut published = self.published.lock().unwrap();
        published.1 = self.shared.links.psm();
        if let (Some(record), psm) = &*published {
            let value = trimmed(record, &self.identity, *psm, &self.shared.circle)?;
            *self.shared.served.write().unwrap() = Some(value);
        }
        Ok(())
    }

    /// Whether it is advertising and looking now, and if it should be but
    /// can't, why.
    pub fn state(&self) -> (bool, Option<String>) {
        self.state.lock().unwrap().clone()
    }

    /// The FileShare device at a Bluetooth address, if one is nearby.
    pub fn peer_at(&self, address: &str) -> Option<PeerId> {
        self.shared.peer_at(address)
    }

    fn set_state(&self, now: (bool, Option<String>)) {
        let mut state = self.state.lock().unwrap();
        if *state == now {
            return;
        }
        match &now {
            (true, _) => {
                tracing::info!("visible to and looking for FileShare devices over Bluetooth")
            }
            (false, Some(why)) => tracing::warn!(%why, "Bluetooth discovery isn't working"),
            (false, None) => tracing::info!("Bluetooth discovery is off"),
        }
        *state = now;
    }

    /// Advertise and look while `enabled()` says so, until `shut`. Starts
    /// again by itself when Bluetooth comes back.
    pub async fn run(
        self: Arc<Self>,
        enabled: impl Fn() -> bool + Send + 'static,
        mut shut: watch::Receiver<bool>,
    ) {
        let mut running: Option<Arc<dyn Running>> = None;
        let mut tick = tokio::time::interval(Duration::from_secs(3));
        loop {
            tokio::select! {
                _ = shut.changed() => break,
                _ = tick.tick() => {}
            }
            if !enabled() {
                running = None;
                self.shared.links.set_opener(None);
                self.set_state((false, None));
                continue;
            }
            if running
                .as_ref()
                .is_some_and(|r| matches!(r.health(), Health::Stopped))
            {
                running = None;
            }
            if running.is_none() {
                match self.beacon.start(self.shared.clone()).await {
                    Ok(r) => running = Some(r.into()),
                    Err(e) => self.set_state((false, Some(e.to_string()))),
                }
                self.shared.links.set_opener(running.as_ref());
            }
            if self.published.lock().unwrap().1 != self.shared.links.psm() {
                let _ = self.serve();
            }
            match running.as_ref().map(|r| r.health()) {
                Some(Health::Working) => self.set_state((true, None)),
                Some(Health::Waiting(why)) => self.set_state((false, Some(why))),
                Some(Health::Stopped) | None => {}
            }
        }
        drop(running);
        self.set_state((false, None));
    }
}

/// `record`, signed again with as much of it as fits one attribute, and with
/// where links are taken over Bluetooth itself (`psm`), as it's said now.
pub fn trimmed(
    record: &PeerRecord,
    identity: &Identity,
    psm: Option<u16>,
    circle: &Circle,
) -> Result<Vec<u8>> {
    let mut addresses = record.addresses.clone();
    // Means the reader itself, over there.
    addresses.retain(|a| !a.rest().starts_with("127.") && !a.rest().starts_with("[::1]"));
    if let Some(psm) = psm {
        addresses.insert(0, link::address(&record.peer, psm)?);
    }
    let name = record.name.as_ref();
    let trimmed = PeerRecord {
        addresses,
        name: name.map(|n| n.chars().take(40).collect::<String>()),
        // Handles are for servers; nearby devices go by name.
        handle: None,
        ..record.clone()
    };
    trimmed.sign_fitting(identity, |signed| {
        let value = postcard::to_stdvec(&circle.say(signed, &record.peer)?)?;
        let fits = Some(value).filter(|v| v.len() <= MAX_VALUE);
        fits.ok_or_else(|| fileshare_core::Error::malformed("too long for an attribute"))
    })
}

#[async_trait]
impl Discovery for BleDiscovery {
    fn name(&self) -> &'static str {
        "bluetooth"
    }

    fn local_only(&self) -> bool {
        true
    }

    async fn publish(&self, record: &SignedPeerRecord) -> Result<()> {
        let record = record.verify(0)?;
        self.published.lock().unwrap().0 = Some(record);
        self.serve()
    }

    async fn lookup(&self, peer: &PeerId) -> Result<Vec<SignedPeerRecord>> {
        self.shared.circle.seek(*peer);
        let near = self.shared.near.lock().unwrap();
        let here = near.get(peer, Instant::now());
        Ok(here.map(|s| s.record.clone()).into_iter().collect())
    }

    async fn nearby(&self) -> Result<Vec<SignedPeerRecord>> {
        Ok(self.shared.nearby())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fileshare_core::{store::now_secs, transport::Address};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

    fn record(id: &Identity, addresses: usize) -> PeerRecord {
        PeerRecord {
            peer: id.peer_id(),
            seq: 7,
            expires_at: now_secs() + 600,
            name: Some("A rather long device name that goes on and on and on".into()),
            handle: Some("alice@example.org".into()),
            addresses: (0..addresses)
                .map(|i| Address::new(format!("tcp://192.168.1.{i}:53317")).unwrap())
                .chain([
                    Address::new("quic://127.0.0.1:5000").unwrap(),
                    Address::new("relay+wss://relay.example.org/abcdefabcdef").unwrap(),
                ])
                .collect(),
        }
    }

    #[test]
    fn a_trimmed_record_fits_and_keeps_relays_first() {
        let id = Identity::generate();
        let circle = Circle::default();
        circle.seek(id.peer_id());
        let read = |psm| {
            let value = trimmed(&record(&id, 40), &id, psm, &circle).unwrap();
            assert!(value.len() <= MAX_VALUE, "{}", value.len());
            circle.hear(postcard::from_bytes(&value).unwrap())
        };
        let (_, r) = read(None).unwrap();
        assert_eq!(r.peer, id.peer_id());
        assert!(r.addresses[0].as_str().starts_with("relay+wss://"));
        assert!(r.addresses[1].as_str().starts_with("tcp://"));
        assert!(r.addresses.len() > 3);
        assert!(r.handle.is_none());
        assert_eq!(r.name.as_ref().unwrap().chars().count(), 40);
        // Where links are taken comes before all of them.
        let (_, r) = read(Some(0x80)).unwrap();
        assert_eq!(r.addresses[0], link::address(&r.peer, 0x80).unwrap());
        assert!(r.addresses[1].as_str().starts_with("relay+wss://"));
    }

    #[test]
    fn found_records_are_verified_and_listed() {
        let shared = Shared::default();
        let id = Identity::generate();
        let value = trimmed(&record(&id, 2), &id, None, &Circle::default()).unwrap();
        assert_eq!(shared.found("AA", &value), None, "a stranger who hides");
        shared.circle.seek(id.peer_id());
        assert_eq!(shared.found("AA", &value), Some(id.peer_id()));
        assert_eq!(shared.peer_at("AA"), Some(id.peer_id()));
        assert_eq!(shared.peer_at("BB"), None);
        assert_eq!(shared.nearby().len(), 1);
        // Nothing that was changed on the way is taken.
        for bit in 0..value.len() * 8 {
            let mut bad = value.clone();
            bad[bit / 8] ^= 1 << (bit % 8);
            assert_eq!(shared.found("BB", &bad), None, "bit {bit}");
        }
        for end in 0..value.len() {
            assert_eq!(shared.found("BB", &value[..end]), None, "{end} bytes");
        }
        assert_eq!(shared.peer_at("AA"), Some(id.peer_id()));
        assert_eq!(shared.found("AA", b"junk"), None);
        assert_eq!(shared.nearby().len(), 1);
    }

    /// Whoever looks for it would take that for an answer, and wait less for others.
    #[tokio::test]
    async fn who_left_is_not_found() {
        let id = Identity::generate();
        let ble = BleDiscovery::new(id.clone(), Arc::new(Off), Arc::default());
        ble.shared.circle.seek(id.peer_id());
        let value = trimmed(&record(&id, 2), &id, None, &Circle::default()).unwrap();
        ble.shared.found("AA", &value);
        assert_eq!(ble.lookup(&id.peer_id()).await.unwrap().len(), 1);
        for seen in ble.shared.near.lock().unwrap().0.values_mut() {
            seen.at -= NEARBY_FOR;
        }
        assert!(ble.nearby().await.unwrap().is_empty());
        assert!(ble.lookup(&id.peer_id()).await.unwrap().is_empty());
    }

    struct Off;
    #[async_trait]
    impl Beacon for Off {
        async fn start(&self, _: Arc<Shared>) -> std::io::Result<Box<dyn Running>> {
            Err(std::io::ErrorKind::Unsupported.into())
        }
    }

    #[test]
    fn a_device_is_read_once_a_minute() {
        let shared = Shared::default();
        assert!(shared.should_read("AA"));
        assert!(!shared.should_read("AA"));
        assert!(shared.should_read("BB"));
        // Sooner when it didn't work.
        let id = Identity::generate();
        let value = trimmed(&record(&id, 2), &id, None, &Circle::default());
        shared.found("AA", &value.unwrap());
        {
            let due = shared.due.lock().unwrap();
            assert!(due["AA"] > due["BB"] + Duration::from_secs(30));
        }
        // It reads ours every minute as well: read back then, not at once.
        assert!(!shared.should_read_back("AA"));
        let soon = Instant::now() + REREAD_AFTER / 3;
        shared.due.lock().unwrap().insert("AA".into(), soon);
        assert!(shared.should_read_back("AA"));
    }

    /// A stopped beacon is started again, and one that waits is kept.
    #[tokio::test(start_paused = true)]
    async fn it_starts_again_when_it_stops() {
        #[derive(Default)]
        struct Fake {
            starts: AtomicUsize,
            health: Arc<AtomicUsize>,
        }
        struct Guard(Arc<AtomicUsize>);
        impl Running for Guard {
            fn health(&self) -> Health {
                match self.0.load(SeqCst) {
                    0 => Health::Working,
                    1 => Health::Waiting("Bluetooth is off".into()),
                    _ => Health::Stopped,
                }
            }
        }
        #[async_trait]
        impl Beacon for Fake {
            async fn start(&self, _: Arc<Shared>) -> std::io::Result<Box<dyn Running>> {
                self.starts.fetch_add(1, SeqCst);
                self.health.store(0, SeqCst);
                Ok(Box::new(Guard(self.health.clone())))
            }
        }
        let fake = Arc::new(Fake::default());
        let ble = BleDiscovery::new(Identity::generate(), fake.clone(), Arc::default());
        let on = Arc::new(AtomicBool::new(true));
        let (shut, shut_rx) = watch::channel(false);
        let enabled = on.clone();
        let task = tokio::spawn(ble.clone().run(move || enabled.load(SeqCst), shut_rx));
        let tick = || tokio::time::sleep(Duration::from_secs(4));
        tick().await;
        assert_eq!(ble.state(), (true, None));
        fake.health.store(1, SeqCst);
        tick().await;
        assert_eq!(ble.state(), (false, Some("Bluetooth is off".into())));
        assert_eq!(fake.starts.load(SeqCst), 1);
        fake.health.store(2, SeqCst);
        tick().await;
        assert_eq!(ble.state(), (true, None));
        assert_eq!(fake.starts.load(SeqCst), 2);
        on.store(false, SeqCst);
        tick().await;
        assert_eq!(ble.state(), (false, None));
        shut.send(true).unwrap();
        task.await.unwrap();
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;
    use std::cmp::PartialEq as Same;

    fn same(a: &PeerId, b: &PeerId) -> bool {
        a.0[0] == b.0[0]
    }

    fn any_peer() -> PeerId {
        PeerId([kani::any_where(|p| *p < 3); 32])
    }

    fn any_seen() -> Seen {
        let secs: u32 = kani::any();
        Seen {
            record: SignedPeerRecord {
                bytes: Vec::new(),
                sig: Vec::new(),
            },
            seq: kani::any(),
            at: unsafe { std::mem::transmute([u64::from(secs), 0]) },
            address: String::new(),
        }
    }

    /// Whoever is read is there, unless there are too many already: of those nobody has to go for
    /// that. What it said last counts, whenever that's read.
    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::stub(<PeerId as Same>::eq, same)]
    fn who_was_read_is_near() {
        let one = || kani::any::<bool>().then(|| (any_peer(), any_seen()));
        let (a, b) = (one(), one());
        if let (Some((a, _)), Some((b, _))) = (&a, &b) {
            kani::assume(a != b);
        }
        let mut near = Near(HashMap::of([a, b, None]));
        // One of all there are.
        let (peer, seen, who) = (any_peer(), any_seen(), any_peer());
        let (now, seq) = (seen.at, seen.seq);
        let known = |near: &Near| near.get(&who, now).map(|s| (s.at, s.seq));
        let was = known(&near);
        // The clock doesn't go back.
        kani::assume(was.is_none_or(|(at, _)| at <= now));
        let added = near.add(peer, seen);
        let is = known(&near);
        let count = near.0.len();
        assert!(count <= MAX_SEEN && near.0.contains_key(&who) == is.is_some());
        if who != peer {
            assert!(is == was);
        } else if added {
            let newest = was.map_or(seq, |(_, old)| seq.max(old));
            assert!(is == Some((now, newest)));
            kani::cover!(newest > seq, "it's from before");
            kani::cover!(was.is_none() && count == 2);
        } else {
            assert!(was.is_none() && is.is_none() && count == MAX_SEEN);
            kani::cover!(true, "there are too many");
        }
    }
}
