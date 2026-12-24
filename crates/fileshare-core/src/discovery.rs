//! Discovery abstraction.
//!
//! Every discovery backend (our server, LAN mDNS, IPFS Kademlia, BitTorrent
//! mainline DHT, Nostr ...) publishes and resolves the same
//! self-signed [`PeerRecord`]. Records are signed by the device key, so a
//! backend can only withhold or delay them, never forge addresses for a peer.
//! (Addresses are hints anyway: connections are authenticated end to end.)

use crate::{id::PeerId, transport::Address, Error, Identity, Result};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, sync::Arc};

const RECORD_CONTEXT: &[u8] = b"fileshare v2 peer record\0";
pub const MAX_RECORD_BYTES: usize = 8 * 1024;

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
    pub fn sign(&self, id: &Identity) -> Result<SignedPeerRecord> {
        if id.peer_id() != self.peer {
            return Err(Error::Auth(
                "record peer is not the signing identity".into(),
            ));
        }
        let bytes = postcard::to_stdvec(self)?;
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(Error::malformed("peer record too large"));
        }
        let mut input = RECORD_CONTEXT.to_vec();
        input.extend_from_slice(&bytes);
        Ok(SignedPeerRecord {
            sig: id.sign(&input).to_vec(),
            bytes,
        })
    }
}

impl SignedPeerRecord {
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
        let mut input = RECORD_CONTEXT.to_vec();
        input.extend_from_slice(&self.bytes);
        r.peer.verify(&input, &sig)?;
        if r.expires_at < now {
            return Err(Error::Auth("peer record expired".into()));
        }
        if r.addresses.len() > 64 || r.name.as_ref().is_some_and(|n| n.len() > 128) {
            return Err(Error::malformed("peer record fields too large"));
        }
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
}

impl DiscoverySet {
    pub fn add(&mut self, d: Arc<dyn Discovery>) {
        self.backends.retain(|b| b.name() != d.name());
        self.backends.push(d);
    }
    pub fn remove(&mut self, name: &str) {
        self.backends.retain(|b| b.name() != name);
    }
    pub fn names(&self) -> Vec<&'static str> {
        self.backends.iter().map(|b| b.name()).collect()
    }
    pub fn backends(&self) -> &[Arc<dyn Discovery>] {
        &self.backends
    }

    /// Publish `public` everywhere except on local-only backends, which get
    /// `local` (the same record plus our display name).
    pub async fn publish(
        &self,
        public: &SignedPeerRecord,
        local: &SignedPeerRecord,
    ) -> Vec<(&'static str, Result<()>)> {
        let futs = self.backends.iter().map(|b| async move {
            let rec = if b.local_only() { local } else { public };
            (b.name(), b.publish(rec).await)
        });
        futures::future::join_all(futs).await
    }

    /// Query all backends; return the newest valid record per peer, merged
    /// with addresses from older records (address lists are hints).
    pub async fn lookup(&self, peer: &PeerId) -> Vec<PeerRecord> {
        let futs = self.backends.iter().map(|b| b.lookup(peer));
        merge(first_answers(futs, Some(*peer)).await, Some(*peer))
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
    use futures::StreamExt;
    const GRACE: std::time::Duration = std::time::Duration::from_millis(1500);
    let mut pending: futures::stream::FuturesUnordered<F> = futs.collect();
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
            let now = crate::store::now_secs();
            let right = |r: PeerRecord| only.is_none_or(|p| p == r.peer);
            recs.retain(|r| r.verify(now).is_ok_and(right));
            if !recs.is_empty() && deadline.is_none() {
                deadline = Some(tokio::time::Instant::now() + GRACE);
            }
            found.extend(recs);
        }
    }
    found
}

/// Verify, filter to `only` (if given) and merge records per peer.
pub fn merge(records: Vec<SignedPeerRecord>, only: Option<PeerId>) -> Vec<PeerRecord> {
    let now = crate::store::now_secs();
    let mut by_peer: HashMap<PeerId, PeerRecord> = HashMap::new();
    for s in records {
        let Ok(r) = s.verify(now) else { continue };
        if only.is_some_and(|p| p != r.peer) {
            continue;
        }
        match by_peer.get_mut(&r.peer) {
            None => {
                by_peer.insert(r.peer, r);
            }
            Some(cur) => {
                let (mut newer, older) = if r.seq > cur.seq {
                    (r, cur.clone())
                } else {
                    (cur.clone(), r)
                };
                for a in older.addresses {
                    if !newer.addresses.contains(&a) && newer.addresses.len() < 64 {
                        newer.addresses.push(a);
                    }
                }
                *cur = newer;
            }
        }
    }
    by_peer.into_values().collect()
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
    use std::time::Duration;

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Way {
        Finds,
        FindsLate,
        /// Its record, changed.
        Forges,
        FindsAnother,
        FindsAnOldOne,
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
        let good = signed(&id, now_secs() + 600);
        let mut forged = good.clone();
        *forged.bytes.last_mut().unwrap() ^= 1;
        let others = signed(&another, now_secs() + 600);
        let old = signed(&id, 1);
        let backend = |way| {
            let record = match way {
                Forges => &forged,
                FindsAnother => &others,
                FindsAnOldOne => &old,
                _ => &good,
            };
            Arc::new(Backend(way, record.clone())) as Arc<dyn Discovery>
        };
        let ways = [
            Finds,
            FindsLate,
            Forges,
            FindsAnother,
            FindsAnOldOne,
            FindsNothing,
            Fails,
            NeverAnswers,
        ];
        for case in 0..ways.len().pow(3) {
            let three = [case % 8, case / 8 % 8, case / 64];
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
            let set = DiscoverySet { backends };
            let found = tokio::time::timeout(Duration::from_secs(12), set.lookup(&peer));
            let found = found.await.unwrap_or_else(|_| panic!("{three:?} hangs"));
            assert_eq!(found.len(), usize::from(should), "{three:?}");
            assert!(found.iter().all(|r| r.peer == peer), "{three:?}");
            assert!(found.iter().all(|r| r.name.as_deref() == Some("exegpj")));
        }
    }
}
