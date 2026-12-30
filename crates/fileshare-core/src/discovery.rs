//! Discovery abstraction.
//!
//! Every discovery backend (our server, LAN mDNS, IPFS Kademlia, BitTorrent
//! mainline DHT, Nostr ...) publishes and resolves the same
//! self-signed [`PeerRecord`]. Records are signed by the device key, so a
//! backend can only withhold or delay them, never forge addresses for a peer.
//! (Addresses are hints anyway: connections are authenticated end to end.)

use crate::{id::PeerId, retry::Backoff, transport::Address, Error, Identity, Purpose, Result};
use async_trait::async_trait;
use futures::{
    stream::{self, BoxStream, FuturesUnordered},
    Stream, StreamExt,
};
use serde::{Deserialize, Serialize};
use std::{
    cmp::Reverse,
    collections::HashMap,
    sync::{
        atomic::{AtomicU64, Ordering::SeqCst},
        Arc,
    },
    time::Duration,
};

pub const MAX_RECORD_BYTES: usize = 8 * 1024;
/// There's room for this much in an announcement on the local network.
const MAX_SENT_BYTES: usize = 6 * 1024;
pub const MAX_ADDRESSES: usize = if cfg!(kani) { 3 } else { 64 };
const MAX_NAME_BYTES: usize = 128;
/// How wrong a clock may be. One that has the local time where UTC should be,
/// as computers with two systems often have, is up to 14 hours off.
pub const CLOCK_SLACK_SECS: u64 = 15 * 3600;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerRecord {
    pub peer: PeerId,
    /// Monotonic sequence (unix millis at signing); newer wins.
    pub seq: u64,
    pub expires_at: u64,
    /// Display name chosen by the device owner (untrusted, display only).
    pub name: Option<String>,
    /// Optional account handle (`alice@fileshare.example`).
    pub handle: Option<String>,
    pub addresses: Vec<Address>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedPeerRecord {
    pub bytes: Vec<u8>,
    pub sig: Vec<u8>,
}

impl PeerRecord {
    /// What nobody takes, and so nobody should send.
    fn check(&self) -> Result<()> {
        let name = self.name.as_ref().map_or(0, String::len);
        if self.addresses.len() > MAX_ADDRESSES || name > MAX_NAME_BYTES {
            return Err(Error::malformed("peer record fields too large"));
        }
        Ok(())
    }

    /// Whether it's out of date, whatever is wrong with the clocks.
    pub(crate) fn is_over(&self, now: u64) -> bool {
        self.expires_at.saturating_add(CLOCK_SLACK_SECS) < now
    }

    /// After its own addresses, those that only an older one has, as far as
    /// there's room.
    fn add_older(&mut self, older: PeerRecord) {
        for a in older.addresses {
            if self.addresses.len() < MAX_ADDRESSES && !self.addresses.contains(&a) {
                self.addresses.push(a);
            }
        }
    }

    /// Signed, as `encode` writes it. If that has no room for all of it, it
    /// has one address of every kind before more of any, and those most likely
    /// to work from elsewhere first.
    pub fn sign_fitting<T>(
        &self,
        id: &Identity,
        encode: impl Fn(&SignedPeerRecord) -> Result<T>,
    ) -> Result<T> {
        let mut some = self.clone();
        if let Some(name) = &mut some.name {
            name.truncate(name.floor_char_boundary(MAX_NAME_BYTES));
        }
        if let Ok(all) = some.sign(id).and_then(|signed| encode(&signed)) {
            return Ok(all);
        }
        let mut kinds: HashMap<String, usize> = HashMap::new();
        let mut addresses = std::mem::take(&mut some.addresses);
        let rank = |a: &Address| {
            let of_its_kind = kinds.entry(a.scheme().into()).or_default();
            *of_its_kind += 1;
            (*of_its_kind, a.reach())
        };
        let ranks: Vec<_> = addresses.iter().map(rank).collect();
        let mut ranked: Vec<_> = ranks.into_iter().zip(addresses.drain(..)).collect();
        ranked.sort_by_key(|(rank, _)| *rank);
        let mut best = encode(&some.sign(id)?)?;
        for (_, address) in ranked {
            some.addresses.push(address);
            match some.sign(id).and_then(|signed| encode(&signed)) {
                Ok(more) => best = more,
                Err(_) => {
                    some.addresses.pop();
                }
            }
        }
        Ok(best)
    }

    pub fn sign(&self, id: &Identity) -> Result<SignedPeerRecord> {
        if id.peer_id() != self.peer {
            return Err(Error::Auth(
                "record peer is not the signing identity".into(),
            ));
        }
        self.check()?;
        let bytes = postcard::to_stdvec(self)?;
        if bytes.len() > MAX_SENT_BYTES {
            return Err(Error::malformed("peer record too large"));
        }
        Ok(SignedPeerRecord {
            sig: id.sign(Purpose::Record, &[&bytes]).to_vec(),
            bytes,
        })
    }
}

impl SignedPeerRecord {
    /// What it says, if that device signed it, and it isn't out of date at
    /// `now`. That only keeps out what's of no use: addresses are hints, and
    /// who answers there has to prove who they are. So what comes from the
    /// device itself counts whatever its clock says: `verify(0)`.
    pub fn verify(&self, now: u64) -> Result<PeerRecord> {
        if self.bytes.len() > MAX_RECORD_BYTES {
            return Err(Error::malformed("peer record too large"));
        }
        let mut r: PeerRecord = postcard::from_bytes(&self.bytes)?;
        let sig: [u8; 64] = self
            .sig
            .as_slice()
            .try_into()
            .map_err(|_| Error::malformed("bad sig len"))?;
        r.peer.verify(Purpose::Record, &[&self.bytes], &sig)?;
        if r.is_over(now) {
            return Err(Error::Auth("peer record expired".into()));
        }
        r.check()?;
        r.name = r.name.and_then(|n| crate::manifest::shown_name(&n));
        Ok(r)
    }
}

#[async_trait]
pub trait Discovery: Send + Sync + 'static {
    /// Stable identifier used in config (`server`, `lan`, `kad`, `mainline`, `nostr`).
    fn name(&self) -> &'static str;

    /// Announce our record (re-called periodically and on address changes).
    async fn publish(&self, record: &SignedPeerRecord) -> Result<()>;

    /// Find records for a peer.
    async fn lookup(&self, peer: &PeerId) -> Result<Vec<SignedPeerRecord>>;

    /// Resolve a human handle to device records (accounts ...).
    async fn resolve_handle(&self, _handle: &str) -> Result<Vec<SignedPeerRecord>> {
        Err(Error::Unsupported(format!(
            "{} cannot resolve handles",
            self.name()
        )))
    }

    /// Ask the backend to allocate a fresh nameplate pointing at `record`
    /// (server-allocated nameplates avoid collisions between users).
    async fn claim_nameplate(&self, _record: &SignedPeerRecord) -> Result<String> {
        Err(Error::Unsupported(format!(
            "{} cannot allocate nameplates",
            self.name()
        )))
    }

    /// Register a short-lived nameplate (public half of a transfer code)
    /// pointing at our record, for code-based pairing.
    async fn publish_nameplate(&self, _nameplate: &str, _record: &SignedPeerRecord) -> Result<()> {
        Err(Error::Unsupported(format!(
            "{} has no nameplates",
            self.name()
        )))
    }

    async fn lookup_nameplate(&self, _nameplate: &str) -> Result<Vec<SignedPeerRecord>> {
        Err(Error::Unsupported(format!(
            "{} has no nameplates",
            self.name()
        )))
    }

    /// Stop pointing `nameplate` at us: its code was used or expired.
    /// Backends that can't withdraw a nameplate let it expire.
    async fn release_nameplate(&self, _nameplate: &str) {}

    /// Records of peers seen nearby (LAN). Polled by UIs.
    async fn nearby(&self) -> Result<Vec<SignedPeerRecord>> {
        Ok(Vec::new())
    }

    /// Devices as they come: each is there now, and wasn't a moment ago, or
    /// has something new to say about itself.
    fn appearing(&self) -> BoxStream<'static, PeerId> {
        Box::pin(stream::pending())
    }

    /// Whether records published here stay on the local network. Only such
    /// backends get our display name; everything that reaches a server or
    /// a public DHT carries just keys and addresses.
    fn local_only(&self) -> bool {
        false
    }
}

/// Fan-out over all enabled discovery backends.
#[derive(Clone, Default)]
pub struct DiscoverySet {
    backends: Vec<Arc<dyn Discovery>>,
    turns: Vec<Arc<Turn>>,
}

/// One backend publishes one record after the other: after a change of
/// networks there are a few, and what's said last has to be what's known.
#[derive(Default)]
struct Turn {
    now: tokio::sync::Mutex<()>,
    /// By the last one of these it's kept up to date.
    asked: AtomicU64,
}

/// How soon a record is said again: what's known elsewhere is forgotten in time.
const EVERY: Duration = Duration::from_secs(600);
/// The same if it failed the first time.
const SOON: Duration = Duration::from_secs(5);

async fn publish(
    to: &dyn Discovery,
    record: impl Fn(bool) -> Result<SignedPeerRecord>,
) -> Result<()> {
    to.publish(&record(to.local_only())?).await
}

impl DiscoverySet {
    pub fn add(&mut self, d: Arc<dyn Discovery>) {
        self.remove(d.name());
        self.backends.push(d);
        self.turns.push(Arc::default());
    }
    pub fn remove(&mut self, name: &str) {
        if let Some(at) = self.backends.iter().position(|b| b.name() == name) {
            self.backends.remove(at);
            self.turns.remove(at).asked.fetch_add(1, SeqCst);
        }
    }
    pub fn names(&self) -> Vec<&'static str> {
        self.backends.iter().map(|b| b.name()).collect()
    }
    pub fn backends(&self) -> &[Arc<dyn Discovery>] {
        &self.backends
    }

    /// Those of them that stay on the local network.
    pub(crate) fn nearby_only(mut self) -> Self {
        let mut near = self.backends.iter().map(|b| b.local_only());
        self.turns.retain(|_| near.next().unwrap());
        self.backends.retain(|b| b.local_only());
        self
    }

    /// Publish our `record` everywhere: the one for the local network
    /// (`record(true)`), with our display name, on local-only backends. Each
    /// asks for it as it gets to it, so that it's the latest.
    pub async fn publish(
        &self,
        record: impl Fn(bool) -> Result<SignedPeerRecord>,
    ) -> Vec<(&'static str, Result<()>)> {
        let all = self.backends.iter().zip(&self.turns);
        let all = all.map(|(b, turn)| async {
            let _turn = turn.now.lock().await;
            (b.name(), publish(&**b, &record).await)
        });
        futures::future::join_all(all).await
    }

    /// The same now and [`EVERY`] so often, or sooner where it fails, until
    /// someone else does: there's something new to say, or another network to
    /// say it in.
    pub async fn keep_publishing(&self, record: impl Fn(bool) -> Result<SignedPeerRecord>) {
        let all = self.backends.iter().zip(&self.turns);
        let all = all.map(|(b, turn)| async {
            let mine = turn.asked.fetch_add(1, SeqCst) + 1;
            let mut wait = Backoff::new(SOON, EVERY);
            loop {
                let now = turn.now.lock().await;
                if turn.asked.load(SeqCst) > mine {
                    return;
                }
                let done = publish(&**b, &record).await;
                drop(now);
                let pause = match done {
                    Ok(()) => {
                        wait.reset();
                        EVERY
                    }
                    Err(e) => {
                        tracing::debug!("{} doesn't work: {e}", b.name());
                        wait.next_delay()
                    }
                };
                tokio::time::sleep(pause).await;
            }
        });
        futures::future::join_all(all).await;
    }

    /// Query all backends; return the newest valid record per peer, merged
    /// with addresses from older records (address lists are hints).
    pub async fn lookup(&self, peer: &PeerId) -> Vec<PeerRecord> {
        let futs = self.backends.iter().map(|b| b.lookup(peer));
        merge(first_answers(futs, Some(*peer)).await, Some(*peer))
    }

    /// Every valid record of `peer` that a backend has, as they answer.
    pub fn lookups(self, peer: PeerId) -> impl Stream<Item = PeerRecord> {
        let backends = self.backends.into_iter();
        let asked = backends.map(|b| async move { b.lookup(&peer).await });
        let answers = asked.collect::<FuturesUnordered<_>>();
        answers.flat_map(move |found| {
            let records = found.unwrap_or_default().into_iter();
            let valid = records.filter_map(|r| r.verify(0).ok());
            stream::iter(valid.filter(move |r| r.peer == peer))
        })
    }

    pub async fn lookup_nameplate(&self, nameplate: &str) -> Vec<PeerRecord> {
        let futs = self.backends.iter().map(|b| b.lookup_nameplate(nameplate));
        merge(first_answers(futs, None).await, None)
    }

    pub async fn release_nameplate(&self, nameplate: &str) {
        futures::future::join_all(self.backends.iter().map(|b| b.release_nameplate(nameplate)))
            .await;
    }

    pub async fn resolve_handle(&self, handle: &str) -> Vec<PeerRecord> {
        let futs = self.backends.iter().map(|b| b.resolve_handle(handle));
        let all = futures::future::join_all(futs)
            .await
            .into_iter()
            .filter_map(|r| r.ok())
            .flatten()
            .collect();
        merge(all, None)
    }

    pub async fn nearby(&self) -> Vec<PeerRecord> {
        let futs = self.backends.iter().map(|b| b.nearby());
        let all = futures::future::join_all(futs)
            .await
            .into_iter()
            .filter_map(|r| r.ok())
            .flatten()
            .collect();
        merge(all, None)
    }
}

/// Run lookups at once, for `only` this device if given. Fast ones (LAN, the
/// rendezvous server) usually answer in milliseconds while DHTs take many
/// seconds, so once anything is found we give the rest only a short grace
/// period instead of waiting for the slowest.
pub async fn first_answers<F>(
    futs: impl Iterator<Item = F>,
    only: Option<PeerId>,
) -> Vec<SignedPeerRecord>
where
    F: std::future::Future<Output = Result<Vec<SignedPeerRecord>>>,
{
    const GRACE: std::time::Duration = std::time::Duration::from_millis(1500);
    let mut pending: FuturesUnordered<F> = futs.collect();
    let mut found = Vec::new();
    let mut deadline: Option<tokio::time::Instant> = None;
    loop {
        let next = match deadline {
            None => pending.next().await,
            Some(d) => match tokio::time::timeout_at(d, pending.next()).await {
                Ok(n) => n,
                Err(_) => break,
            },
        };
        let Some(res) = next else { break };
        if let Ok(mut recs) = res {
            // One that answers with something else has found nothing.
            let right = |r: PeerRecord| only.is_none_or(|p| p == r.peer);
            recs.retain(|r| r.verify(0).is_ok_and(right));
            if !recs.is_empty() && deadline.is_none() {
                deadline = Some(tokio::time::Instant::now() + GRACE);
            }
            found.extend(recs);
        }
    }
    found
}

/// Verify, filter to `only` (if given) and merge records per peer. What's too
/// old to be of use is for each way to know that found them.
pub fn merge(records: Vec<SignedPeerRecord>, only: Option<PeerId>) -> Vec<PeerRecord> {
    let valid = records.iter().filter_map(|r| r.verify(0).ok());
    join(valid.filter(|r| only.is_none_or(|p| p == r.peer)).collect())
}

/// The newest of each device, with what older ones know besides.
fn join(mut all: Vec<PeerRecord>) -> Vec<PeerRecord> {
    all.sort_by_key(|r| (r.peer, Reverse(r.seq)));
    let mut newest: Vec<PeerRecord> = Vec::new();
    for r in all {
        match newest.last_mut() {
            Some(last) if last.peer == r.peer => last.add_older(r),
            _ => newest.push(r),
        }
    }
    newest
}

/// In-memory discovery for tests and single-process setups.
#[derive(Clone, Default)]
pub struct MemDiscovery {
    inner: Arc<
        std::sync::Mutex<(
            HashMap<PeerId, SignedPeerRecord>,
            HashMap<String, SignedPeerRecord>,
        )>,
    >,
}

#[async_trait]
impl Discovery for MemDiscovery {
    fn name(&self) -> &'static str {
        "mem"
    }
    async fn publish(&self, record: &SignedPeerRecord) -> Result<()> {
        let r = record.verify(crate::store::now_secs())?;
        self.inner.lock().unwrap().0.insert(r.peer, record.clone());
        Ok(())
    }
    async fn lookup(&self, peer: &PeerId) -> Result<Vec<SignedPeerRecord>> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .0
            .get(peer)
            .cloned()
            .into_iter()
            .collect())
    }
    async fn publish_nameplate(&self, nameplate: &str, record: &SignedPeerRecord) -> Result<()> {
        self.inner
            .lock()
            .unwrap()
            .1
            .insert(nameplate.to_string(), record.clone());
        Ok(())
    }
    async fn lookup_nameplate(&self, nameplate: &str) -> Result<Vec<SignedPeerRecord>> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .1
            .get(nameplate)
            .cloned()
            .into_iter()
            .collect())
    }
    async fn release_nameplate(&self, nameplate: &str) {
        self.inner.lock().unwrap().1.remove(nameplate);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::now_secs;

    /// Whatever a device is called and however many addresses it has, it can
    /// say so, and the others take it: with all of it if there is room, and
    /// if not, with those addresses that are most use to them.
    #[test]
    fn what_is_sent_is_taken() {
        let id = Identity::generate();
        let lengths = [0, 1, 31, 32, 33, 42, 43, 44, 64, 127, 128, 129, 300];
        let names = ["a", "ß", "語", "🙂"].into_iter();
        let names = names.flat_map(|c| lengths.map(|n| Some(c.repeat(n))));
        let relay = Address::new(format!("relay+wss://relay.example/{}", id.peer_id())).unwrap();
        for name in names.chain([None]) {
            for (count, long) in [(0, 0), (1, 2000), (5, 2000), (63, 20), (64, 100), (300, 9)] {
                let direct = |i| format!("tcp://{i:03}{}", "x".repeat(long));
                let direct = (0..count).map(|i| Address::new(direct(i)).unwrap());
                let record = PeerRecord {
                    peer: id.peer_id(),
                    seq: 7,
                    expires_at: now_secs() + 600,
                    name: name.clone(),
                    handle: None,
                    addresses: direct.chain([relay.clone()]).collect(),
                };
                // What it would rather not take isn't signed to begin with.
                if let Ok(all) = record.sign(&id) {
                    assert_eq!(all.verify(0).unwrap().addresses, record.addresses);
                }
                for room in [500, 1000, MAX_RECORD_BYTES + 100] {
                    let encode = |signed: &SignedPeerRecord| {
                        let bytes = postcard::to_stdvec(signed)?;
                        let fits = Some(bytes).filter(|b| b.len() <= room);
                        fits.ok_or_else(|| Error::malformed("too long"))
                    };
                    let sent = record.sign_fitting(&id, encode).unwrap();
                    assert!(sent.len() <= room);
                    let sent: SignedPeerRecord = postcard::from_bytes(&sent).unwrap();
                    let taken = sent.verify(now_secs()).unwrap();
                    assert_eq!((taken.peer, taken.seq), (record.peer, record.seq));
                    assert!(taken.addresses.contains(&relay), "{count} {long} {room}");
                    let ours = |a: &Address| record.addresses.contains(a);
                    assert!(taken.addresses.iter().all(ours));
                    let all = record.addresses.len();
                    let most = all.min(MAX_ADDRESSES);
                    if most * (long + 12) + 400 < room.min(MAX_SENT_BYTES) {
                        assert_eq!(taken.addresses.len(), most);
                    }
                    if taken.addresses.len() == all {
                        assert_eq!(taken.addresses, record.addresses);
                    }
                    let shown = name.as_deref().map(|n| &n[..n.floor_char_boundary(128)]);
                    let shown = shown.and_then(crate::manifest::shown_name);
                    assert_eq!(taken.name, shown);
                }
            }
        }
    }

    /// In whatever order they come, what's newer comes first, and only what's oldest is left out.
    #[test]
    fn the_newest_wins() {
        let (id, other) = (Identity::generate(), Identity::generate());
        let record = |id: &Identity, seq: u64, addresses: std::ops::Range<u8>| {
            let address = |i| Address::new(format!("tcp://10.0.0.{i}:1")).unwrap();
            let record = PeerRecord {
                peer: id.peer_id(),
                seq,
                expires_at: 1000,
                name: Some(format!("{seq}")),
                handle: None,
                addresses: addresses.map(address).collect(),
            };
            record.sign(id).unwrap()
        };
        // Three of one with more addresses than there's room for, one of them doubled.
        let all = [
            record(&id, 3, 0..30),
            record(&id, 2, 20..60),
            record(&id, 1, 50..90),
            record(&other, 9, 0..1),
        ];
        let right = [record(&id, 3, 0..64).verify(0).unwrap()];
        for order in (0..256).map(|n| [n % 4, n / 4 % 4, n / 16 % 4, n / 64]) {
            if (0..4).all(|n| order.contains(&n)) {
                let mut some: Vec<_> = order.map(|n| all[n].clone()).to_vec();
                some.push(some[0].clone());
                assert_eq!(merge(some.clone(), Some(id.peer_id())), right);
                let both = merge(some, None);
                let of_other = both.iter().find(|r| r.peer == other.peer_id());
                assert!(both.len() == 2 && of_other.unwrap().addresses.len() == 1);
            }
        }
    }

    /// One that has no room keeps none out that has.
    #[test]
    fn as_much_is_sent_as_fits() {
        let id = Identity::generate();
        let lengths = [30, 400, 30, 300, 30, 200, 30, 100, 30, 30, 30, 30, 30];
        let address = |(i, len)| Address::new(format!("tcp://{i:02}{}", "x".repeat(len)));
        let record = PeerRecord {
            peer: id.peer_id(),
            seq: 7,
            expires_at: 1000,
            name: None,
            handle: None,
            addresses: (0..).zip(lengths).flat_map(address).collect(),
        };
        for room in 200..1500 {
            let encode = |signed: &SignedPeerRecord| match signed.bytes.len() <= room {
                true => Ok(signed.clone()),
                false => Err(Error::malformed("too long")),
            };
            let mut sent = record.sign_fitting(&id, encode).unwrap().verify(0).unwrap();
            let left = record.addresses.iter();
            let left: Vec<_> = left.filter(|a| !sent.addresses.contains(a)).collect();
            for more in left {
                sent.addresses.push(more.clone());
                assert!(encode(&sent.sign(&id).unwrap()).is_err(), "{room} {more}");
                sent.addresses.pop();
            }
        }
    }

    /// Nothing counts that the device itself didn't say, not even a bit, and
    /// nothing that it shouldn't have said.
    #[test]
    fn what_should_not_be_sent_is_not_taken() {
        let id = Identity::generate();
        let record = |name: usize, addresses| PeerRecord {
            peer: id.peer_id(),
            seq: 7,
            expires_at: 1000,
            name: Some("x".repeat(name)),
            handle: None,
            addresses: vec![Address::new("tcp://1.2.3.4:5").unwrap(); addresses],
        };
        // As someone would who doesn't check it first.
        let sign = |record: &PeerRecord| {
            let bytes = postcard::to_stdvec(record).unwrap();
            let sig = id.sign(Purpose::Record, &[&bytes]).to_vec();
            SignedPeerRecord { bytes, sig }
        };
        for (name, addresses, good) in [(128, 64, true), (129, 1, false), (1, 65, false)] {
            let taken = sign(&record(name, addresses)).verify(1000);
            assert_eq!(taken.is_ok(), good, "{name} {addresses}");
        }
        let signed = sign(&record(5, 2));
        let last = 1000 + CLOCK_SLACK_SECS;
        assert!(signed.verify(last).is_ok() && signed.verify(last + 1).is_err());
        for bit in 0..(signed.bytes.len() + 64) * 8 {
            let mut other = signed.clone();
            let mut all = other.bytes.iter_mut().chain(&mut other.sig);
            *all.nth(bit / 8).unwrap() ^= 1 << (bit % 8);
            assert!(other.verify(0).is_err(), "bit {bit}");
        }
        let long = "x".repeat(1000);
        let mut large = record(5, 0);
        large.addresses = (0..9)
            .map(|i| Address::new(format!("tcp://{i}{long}")).unwrap())
            .collect();
        assert!(sign(&large).verify(0).is_err());
    }

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Way {
        Finds,
        FindsLate,
        /// Its record, changed.
        Forges,
        FindsAnother,
        FindsNothing,
        Fails,
        NeverAnswers,
    }

    struct Backend(Way, SignedPeerRecord);

    #[async_trait]
    impl Discovery for Backend {
        fn name(&self) -> &'static str {
            "test"
        }
        async fn publish(&self, _: &SignedPeerRecord) -> Result<()> {
            Ok(())
        }
        async fn lookup(&self, _: &PeerId) -> Result<Vec<SignedPeerRecord>> {
            match self.0 {
                Way::FindsNothing => return Ok(Vec::new()),
                Way::Fails => return Err(Error::Closed),
                Way::NeverAnswers => std::future::pending().await,
                Way::FindsLate => tokio::time::sleep(Duration::from_secs(10)).await,
                _ => {}
            }
            Ok(vec![self.1.clone()])
        }
    }

    /// A way that can't be used for a while, and all that was said there.
    struct Fails(AtomicU64, std::sync::Mutex<Vec<u64>>);

    #[async_trait]
    impl Discovery for Fails {
        fn name(&self) -> &'static str {
            "fails"
        }
        async fn publish(&self, record: &SignedPeerRecord) -> Result<()> {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let left = self.0.load(SeqCst);
            if left > 0 {
                self.0.store(left - 1, SeqCst);
                return Err(Error::Closed);
            }
            self.1.lock().unwrap().push(record.verify(0)?.seq);
            Ok(())
        }
        async fn lookup(&self, _: &PeerId) -> Result<Vec<SignedPeerRecord>> {
            Ok(Vec::new())
        }
    }

    /// However often a way fails, and whenever there's more to say: the last
    /// that's said there is the latest, soon after it works, and only once.
    #[tokio::test(start_paused = true)]
    async fn what_fails_is_said_again() {
        let id = Identity::generate();
        let record = |seq| {
            let record = PeerRecord {
                peer: id.peer_id(),
                seq,
                expires_at: 1000,
                name: None,
                handle: None,
                addresses: Vec::new(),
            };
            record.sign(&id)
        };
        for (fails, more) in (0..5).flat_map(|f| (0..60).map(move |m| (f, m))) {
            let way = Arc::new(Fails(AtomicU64::new(fails), Default::default()));
            let mut set = DiscoverySet::default();
            set.add(way.clone());
            let later = async {
                tokio::time::sleep(Duration::from_millis(1500 * more)).await;
                set.keep_publishing(|_| record(2)).await
            };
            let both = async { tokio::join!(set.keep_publishing(|_| record(1)), later) };
            let _ = tokio::time::timeout(Duration::from_secs(200), both).await;
            let said = way.1.lock().unwrap().clone();
            assert!(said == [2] || said == [1, 2], "{fails} {more}: {said:?}");
        }
        // It failed for hours, but seldom. Once there's a reason to try again,
        // that's soon, also if the first time is too early.
        let way = Arc::new(Fails(AtomicU64::new(1000), Default::default()));
        let mut set = DiscoverySet::default();
        set.add(way.clone());
        let hours = Duration::from_secs(2 * 3600);
        let _ = tokio::time::timeout(hours, set.keep_publishing(|_| record(1))).await;
        let tried = 1000 - way.0.swap(1, SeqCst);
        assert!((10..=25).contains(&tried), "{tried}");
        let soon = Duration::from_secs(10);
        let _ = tokio::time::timeout(soon, set.keep_publishing(|_| record(2))).await;
        assert_eq!(*way.1.lock().unwrap(), [2]);
        // And then now and again, unless it isn't used any more.
        let _ = tokio::time::timeout(hours, set.keep_publishing(|_| record(3))).await;
        assert!((12..15).contains(&way.1.lock().unwrap().len()));
        let old = set.clone();
        set.remove(way.name());
        let over = Duration::from_secs(700);
        let kept = old.keep_publishing(|_| record(4));
        let (kept, ()) = tokio::join!(tokio::time::timeout(over, kept), async {
            tokio::time::sleep(Duration::from_secs(5)).await;
            old.turns[0].asked.fetch_add(1, SeqCst);
        });
        kept.expect("it goes on without anyone who wants it");
    }

    /// If any way to find a device finds it, it's found, whatever the others
    /// say, or don't. And nothing else ever passes for it.
    #[tokio::test(start_paused = true)]
    async fn nobody_keeps_a_device_from_being_found() {
        use Way::*;
        let (id, another) = (Identity::generate(), Identity::generate());
        let signed = |id: &Identity, expires_at| {
            let record = PeerRecord {
                peer: id.peer_id(),
                seq: 1,
                expires_at,
                name: Some("exe\u{202e}gpj".into()),
                handle: None,
                addresses: Vec::new(),
            };
            record.sign(id).unwrap()
        };
        // Its clock may be years behind: how old a record is, is for those to
        // know that have it.
        let good = signed(&id, 1);
        let mut forged = good.clone();
        *forged.bytes.last_mut().unwrap() ^= 1;
        let others = signed(&another, now_secs() + 600);
        let backend = |way| {
            let record = match way {
                Forges => &forged,
                FindsAnother => &others,
                _ => &good,
            };
            Arc::new(Backend(way, record.clone())) as Arc<dyn Discovery>
        };
        let ways = [
            Finds,
            FindsLate,
            Forges,
            FindsAnother,
            FindsNothing,
            Fails,
            NeverAnswers,
        ];
        for case in 0..ways.len().pow(3) {
            let three = [case % 7, case / 7 % 7, case / 49];
            // Their order makes no difference.
            if !three.is_sorted() {
                continue;
            }
            let three = three.map(|i| ways[i]);
            let backends = three.map(backend).to_vec();
            let should = three.contains(&Finds) || three.contains(&FindsLate);
            // Giving up is up to each of them.
            if !should && three.contains(&NeverAnswers) {
                continue;
            }
            let peer = id.peer_id();
            let mut set = DiscoverySet::default();
            for backend in backends {
                set.backends.push(backend);
            }
            let found = tokio::time::timeout(Duration::from_secs(12), set.lookup(&peer));
            let found = found.await.unwrap_or_else(|_| panic!("{three:?} hangs"));
            assert_eq!(found.len(), usize::from(should), "{three:?}");
            assert!(found.iter().all(|r| r.peer == peer), "{three:?}");
            assert!(found.iter().all(|r| r.name.as_deref() == Some("exegpj")));
        }
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;
    use std::{
        cmp::{Ordering, PartialEq as Same, PartialOrd as Less},
        mem::{forget, transmute},
    };

    fn same(a: &PeerId, b: &PeerId) -> bool {
        a.0[0] == b.0[0]
    }

    fn less(a: &PeerId, b: &PeerId) -> Option<Ordering> {
        a.0[0].partial_cmp(&b.0[0])
    }

    /// The one with that number, which is its length: nothing in here looks at what it says.
    fn address(number: usize) -> Address {
        static SAYS: [u8; 4] = [0; 4];
        unsafe { transmute(String::from_raw_parts(SAYS.as_ptr().cast_mut(), number, 0)) }
    }

    fn number(a: &Address) -> usize {
        a.as_str().len()
    }

    fn same_address(a: &Address, b: &Address) -> bool {
        number(a) == number(b)
    }

    fn record(peer: u8, seq: u64, addresses: Vec<Address>) -> PeerRecord {
        PeerRecord {
            peer: PeerId([peer; 32]),
            seq,
            expires_at: 0,
            name: None,
            handle: None,
            addresses,
        }
    }

    /// Any of four, also doubled.
    fn any_addresses<const N: usize>() -> ([usize; N], Vec<Address>) {
        let numbers = [(); N].map(|_| kani::any_where(|a| *a < 4));
        let mut all = Vec::with_capacity(MAX_ADDRESSES);
        for number in numbers {
            all.push(address(number));
        }
        (numbers, all)
    }

    fn adds_two_to<const N: usize>() {
        let (own, addresses) = any_addresses::<N>();
        let ([a, b], older) = any_addresses();
        let mut r = record(0, 1, addresses);
        r.add_older(record(0, 0, older));
        let at = |n: usize| r.addresses.get(n).map(number);
        for n in 0..N {
            assert!(at(n) == Some(own[n]));
        }
        let new = [a, b].map(|it| !own.contains(&it));
        let new = match new {
            [true, true] if a != b => [Some(a), Some(b)],
            [true, _] => [Some(a), None],
            [_, true] => [Some(b), None],
            _ => [None; 2],
        };
        assert!(at(N) == new[0]);
        assert!(at(N + 1) == new[1].filter(|_| N + 1 < MAX_ADDRESSES));
        kani::cover!(new[1].is_some());
        forget(r);
    }

    /// Its own stay first, as they were. Then those come that only the older one has, each once and
    /// in their order, until there's no room.
    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::stub(<Address as Same>::eq, same_address)]
    fn its_own_come_first() {
        match kani::any_where(|n| *n < 3) {
            0 => adds_two_to::<0>(),
            1 => adds_two_to::<1>(),
            _ => adds_two_to::<2>(),
        }
    }

    /// What was added to what, by their numbers.
    static mut ADDED: [Option<(u64, u64)>; 2] = [None; 2];

    fn note(r: &mut PeerRecord, older: PeerRecord) {
        let added = unsafe { &mut *std::ptr::addr_of_mut!(ADDED) };
        let free = usize::from(added[0].is_some());
        added[free] = Some((r.seq, older.seq));
        forget(older);
    }

    /// Of three records in any order the newest of each device is left, and gets what the others
    /// have from the newest to the oldest.
    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::stub(<PeerId as Same>::eq, same)]
    #[kani::stub(<PeerId as Less>::partial_cmp, less)]
    #[kani::stub(PeerRecord::add_older, note)]
    fn the_newest_wins() {
        let peers = [(); 3].map(|_| kani::any_where(|p: &u8| *p < 2));
        let seqs: [u64; 3] = kani::any();
        kani::assume(seqs[0] != seqs[1] && seqs[1] != seqs[2] && seqs[0] != seqs[2]);
        let mut all = Vec::with_capacity(3);
        for n in 0..3 {
            all.push(record(peers[n], seqs[n], Vec::new()));
        }
        let all = join(all);
        let two = peers[0] != peers[1] || peers[1] != peers[2];
        assert!(all.len() == 1 + usize::from(two));
        let [one, another] = [0, 1].map(|n| all.get(n).map(|r| r.seq));
        let left = |n: usize| one == Some(seqs[n]) || another == Some(seqs[n]);
        let [first, second] = unsafe { ADDED };
        assert!(first.is_some() && second.is_some() != two);
        // Any two of them.
        let [a, b] = [(); 2].map(|_| kani::any_where(|n: &usize| *n < 3));
        if peers[a] == peers[b] && seqs[a] > seqs[b] {
            let its = Some((seqs[a], seqs[b]));
            assert!(!left(b) && (!left(a) || first == its || second == its));
            kani::cover!(two && first == its);
            kani::cover!(second == its);
        }
        if let (Some((_, first)), Some((_, second))) = (first, second) {
            assert!(first > second);
        }
        forget(all);
    }
}
