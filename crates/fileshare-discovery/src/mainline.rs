//! BitTorrent Mainline DHT (BEP-44 mutable items) discovery backend.
//!
//! ## Key derivation & trade-offs
//!
//! * **Peer records** are stored as BEP-44 mutable items under salt
//!   `"fileshare/v2/peer"` (`PEER_SALT`). A separate DHT key derived from the
//!   device *seed* via a KDF would produce a public key unlinkable to the
//!   device's public [`PeerId`], preventing `lookup(peer)` from computing the
//!   BEP-44 target `SHA1(pubkey || salt)`. Because both FileShare identities
//!   and BEP-44 use Ed25519 (`PeerId` is the 32-byte Ed25519 public key), this
//!   backend uses the device Ed25519 key directly as the BEP-44 signing key.
//!   **Trade-off:** DHT observers see the peer's public `PeerId` in BEP-44
//!   queries, and the device key signs both FileShare payloads (prefixed with
//!   `"fileshare v2 ...\0"`) and BEP-44 bencoded headers (`"4:salt..."` /
//!   `"3:seq..."`), which remain domain-disjoint. The inner
//!   [`SignedPeerRecord`] is still verified via [`SignedPeerRecord::verify`].
//! * **Nameplates** are stored under salt `"fileshare/v2/nameplate/<nameplate>"`
//!   signed by a key derived deterministically from the nameplate and the
//!   public domain constant [`NAMEPLATE_KEY_CONTEXT`]. Any finder holding the
//!   nameplate computes the exact same target key, while record authenticity
//!   still rests solely on the inner [`SignedPeerRecord`] signature.

use crate::{
    common::{decode_and_verify_record, encode_signed_record, validate_nameplate, verify_now},
    config::MainlineConfig,
};
use async_trait::async_trait;
use fileshare_core::{
    discovery::{Discovery, SignedPeerRecord},
    store::{now_millis, now_secs},
    Error, Identity, PeerId, Result,
};
use futures::StreamExt;
use mainline::{
    async_dht::AsyncDht,
    errors::{ConcurrencyError, PutMutableError},
    Dht, MutableItem, SigningKey,
};
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant},
};
use tokio::sync::watch;

/// BEP-44 maximum mutable item value size in bytes.
pub const BEP44_MAX_VALUE_BYTES: usize = 1000;
/// BEP-44 salt used for peer record items.
pub const PEER_SALT: &[u8] = b"fileshare/v2/peer";
/// Public domain-separation context for deriving nameplate BEP-44 keys.
pub const NAMEPLATE_KEY_CONTEXT: &str = "fileshare v2 mainline nameplate key";
/// Maximum number of mutable items collected per DHT lookup stream.
const MAX_DHT_ITEMS: usize = 32;
/// Once there's an answer, how long the others get: some may have a newer
/// record. All would take as long as the nodes that are gone and never answer.
const GRACE: Duration = Duration::from_secs(1);
/// How many nodes are remembered for the next start.
const MAX_KNOWN_NODES: usize = 50;

/// Derive the deterministic BEP-44 signing key for a nameplate.
pub fn nameplate_signing_key(nameplate: &str) -> SigningKey {
    let seed = blake3::derive_key(NAMEPLATE_KEY_CONTEXT, nameplate.as_bytes());
    SigningKey::from_bytes(&seed)
}

/// Compute the BEP-44 salt for a nameplate.
pub fn nameplate_salt(nameplate: &str) -> Vec<u8> {
    format!("fileshare/v2/nameplate/{nameplate}").into_bytes()
}

/// Encode `record` into `<= 1000` bytes for BEP-44: unchanged if it fits,
/// and if not, and `signer` is the one who made it, signed again with those
/// addresses there is room for that are most use from elsewhere.
pub fn compact_record_for_bep44(
    record: &SignedPeerRecord,
    signer: Option<&Identity>,
) -> Result<Vec<u8>> {
    let parsed = verify_now(record, None)?;
    let encode = |record: &SignedPeerRecord| {
        let value = encode_signed_record(record)?;
        if value.len() > BEP44_MAX_VALUE_BYTES {
            return Err(Error::malformed(format!(
                "record is {} bytes, exceeding BEP-44 {BEP44_MAX_VALUE_BYTES} byte limit",
                value.len()
            )));
        }
        Ok(value)
    };
    match signer.filter(|id| id.peer_id() == parsed.peer) {
        Some(id) => encode(record).or_else(|_| parsed.sign_fitting(id, encode)),
        None => encode(record),
    }
}

/// Our node of the DHT.
pub(crate) struct Node {
    config: MainlineConfig,
    dht: tokio::sync::Mutex<Joined>,
}

#[derive(Default)]
struct Joined {
    dht: Option<AsyncDht>,
    failed: Option<Instant>,
}

impl Node {
    /// The DHT, which we join first if we haven't yet: a put or get before
    /// that finds no nodes. Without a network it fails, and is tried again the
    /// next time.
    pub(crate) async fn joined(self: &Arc<Self>) -> Result<AsyncDht> {
        let (node, asked) = (self.clone(), Instant::now());
        // Goes on if whoever asked gives up, as others may want it too.
        let join = tokio::spawn(async move {
            let mut joined = node.dht.lock().await;
            if let Some(dht) = &joined.dht {
                return Ok(dht.clone());
            }
            if joined.failed.is_some_and(|at| at > asked) {
                return Err(Error::Timeout);
            }
            let dht = node.join().await;
            match &dht {
                Ok(dht) => joined.dht = Some(dht.clone()),
                Err(_) => joined.failed = Some(Instant::now()),
            }
            dht
        });
        join.await.map_err(|e| Error::Other(e.to_string()))?
    }

    async fn join(&self) -> Result<AsyncDht> {
        let config = self.config.clone();
        // Looking up the names of the first nodes blocks.
        let dht = tokio::task::spawn_blocking(move || start(&config))
            .await
            .map_err(|e| Error::Other(e.to_string()))??;
        let first = self.config.bootstrap.is_empty();
        let joined = tokio::time::timeout(Duration::from_secs(30), dht.bootstrapped()).await;
        if !first && !joined.unwrap_or(false) {
            return Err(Error::Other("couldn't join the BitTorrent DHT".into()));
        }
        if let Some(file) = &self.config.known_nodes {
            let mut nodes = dht.to_bootstrap().await;
            nodes.truncate(MAX_KNOWN_NODES);
            if let Err(e) = tokio::fs::write(file, nodes.join("\n")).await {
                tracing::debug!("can't save the DHT's nodes: {e}");
            }
        }
        Ok(dht)
    }
}

fn start(config: &MainlineConfig) -> Result<AsyncDht> {
    let mut builder = Dht::builder();
    let known = config.known_nodes.as_ref();
    let known = known.and_then(|file| std::fs::read_to_string(file).ok());
    let known = known.as_deref().unwrap_or_default().lines();
    let known: Vec<SocketAddr> = known.filter_map(|node| node.parse().ok()).collect();
    builder.bootstrap(&config.bootstrap).extra_bootstrap(&known);
    if let Some(ref addr_str) = config.bind_address {
        let ip: Ipv4Addr = addr_str
            .parse()
            .map_err(|e| Error::malformed(format!("invalid mainline bind_address: {e}")))?;
        builder.bind_address(ip);
    }
    if let Some(port) = config.port {
        builder.port(port);
    }
    if config.request_timeout_secs > 0 {
        builder.request_timeout(Duration::from_secs(config.request_timeout_secs));
    }
    Ok(builder.build()?.as_async())
}

/// The node for `config`, one for all that need it.
pub(crate) fn node(config: &MainlineConfig) -> Arc<Node> {
    static NODES: Mutex<Vec<Weak<Node>>> = Mutex::new(Vec::new());
    // What only the callers go by.
    let config = MainlineConfig {
        lookup_timeout_secs: 0,
        publish_timeout_secs: 0,
        refresh_interval_secs: 0,
        enabled: true,
        ..config.clone()
    };
    let mut nodes = NODES.lock().unwrap();
    nodes.retain(|n| n.strong_count() > 0);
    let known = nodes.iter().filter_map(Weak::upgrade);
    if let Some(node) = known.into_iter().find(|n| n.config == config) {
        return node;
    }
    let node = Arc::new(Node {
        config,
        dht: Default::default(),
    });
    nodes.push(Arc::downgrade(&node));
    node
}

/// BitTorrent Mainline DHT discovery backend using BEP-44 mutable items.
pub struct MainlineDiscovery {
    config: MainlineConfig,
    identity: Identity,
    dht: Arc<Node>,
    last_peer_seq: Mutex<i64>,
    latest_record: Arc<Mutex<Option<SignedPeerRecord>>>,
    shutdown_tx: watch::Sender<bool>,
}

impl MainlineDiscovery {
    /// Start a Mainline DHT node according to `config` for `identity`.
    pub fn new(config: MainlineConfig, identity: &Identity) -> Result<Self> {
        let dht = node(&config);
        let latest_record = Arc::new(Mutex::new(None::<SignedPeerRecord>));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        if config.refresh_interval_secs > 0 {
            let dht_bg = dht.clone();
            let id_bg = identity.clone();
            let latest_bg = latest_record.clone();
            let timeout = Duration::from_secs(config.publish_timeout_secs.max(1));
            let interval_secs = config.refresh_interval_secs.max(10);
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(interval_secs));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                tick.tick().await;
                loop {
                    tokio::select! {
                        _ = shutdown_rx.changed() => break,
                        _ = tick.tick() => {
                            let rec = latest_bg.lock().unwrap().clone();
                            if let Some(record) = rec {
                                if verify_now(&record, Some(&id_bg.peer_id())).is_ok() {
                                    if let Ok(value) = compact_record_for_bep44(&record, Some(&id_bg)) {
                                        let key = SigningKey::from_bytes(&id_bg.seed());
                                        let seq = (now_millis() as i64).max(1);
                                        let _ = put_mutable_with_retry(
                                            &dht_bg,
                                            key,
                                            &value,
                                            seq,
                                            PEER_SALT,
                                            timeout,
                                        ).await;
                                    }
                                }
                            }
                        }
                    }
                }
            });
        }

        Ok(Self {
            config,
            identity: identity.clone(),
            dht,
            last_peer_seq: Mutex::new(0),
            latest_record,
            shutdown_tx,
        })
    }

    fn lookup_timeout(&self) -> Duration {
        Duration::from_secs(self.config.lookup_timeout_secs.max(1))
    }

    fn publish_timeout(&self) -> Duration {
        Duration::from_secs(self.config.publish_timeout_secs.max(1))
    }

    fn next_peer_seq(&self, record_seq: u64) -> i64 {
        let candidate = i64::try_from(record_seq).unwrap_or(i64::MAX).max(1);
        let mut g = self.last_peer_seq.lock().unwrap();
        let next = if candidate > *g {
            candidate
        } else {
            g.saturating_add(1)
        };
        *g = next;
        next
    }
}

impl Drop for MainlineDiscovery {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

#[async_trait]
impl Discovery for MainlineDiscovery {
    fn name(&self) -> &'static str {
        "mainline"
    }

    async fn publish(&self, record: &SignedPeerRecord) -> Result<()> {
        let parsed = verify_now(record, Some(&self.identity.peer_id()))?;
        let value = compact_record_for_bep44(record, Some(&self.identity))?;
        let seq = self.next_peer_seq(parsed.seq);
        let signer = SigningKey::from_bytes(&self.identity.seed());

        put_mutable_with_retry(
            &self.dht,
            signer,
            &value,
            seq,
            PEER_SALT,
            self.publish_timeout(),
        )
        .await?;

        *self.latest_record.lock().unwrap() = Some(record.clone());
        Ok(())
    }

    async fn lookup(&self, peer: &PeerId) -> Result<Vec<SignedPeerRecord>> {
        get_mutable_records(
            &self.dht,
            peer.as_bytes(),
            PEER_SALT,
            Some(peer),
            self.lookup_timeout(),
        )
        .await
    }

    async fn publish_nameplate(&self, nameplate: &str, record: &SignedPeerRecord) -> Result<()> {
        validate_nameplate(nameplate)?;
        let _ = verify_now(record, Some(&self.identity.peer_id()))?;
        let value = compact_record_for_bep44(record, Some(&self.identity))?;
        let signer = nameplate_signing_key(nameplate);
        let salt = nameplate_salt(nameplate);
        let seq = i64::try_from(now_millis()).unwrap_or(i64::MAX).max(1);

        put_mutable_with_retry(
            &self.dht,
            signer,
            &value,
            seq,
            &salt,
            self.publish_timeout(),
        )
        .await
    }

    async fn lookup_nameplate(&self, nameplate: &str) -> Result<Vec<SignedPeerRecord>> {
        validate_nameplate(nameplate)?;
        let key = nameplate_signing_key(nameplate).verifying_key().to_bytes();
        let salt = nameplate_salt(nameplate);
        get_mutable_records(&self.dht, &key, &salt, None, self.lookup_timeout()).await
    }
}

async fn put_mutable_with_retry(
    dht: &Arc<Node>,
    signer: SigningKey,
    value: &[u8],
    seq: i64,
    salt: &[u8],
    timeout: Duration,
) -> Result<()> {
    let dht = dht.joined().await?;
    let pubkey = signer.verifying_key().to_bytes();
    let mut res = None;
    // The routing table can still be thin just after bootstrap.
    for attempt in 0..3 {
        let item = MutableItem::new(signer.clone(), value, seq, Some(salt));
        let r = tokio::time::timeout(timeout, dht.put_mutable(item, None))
            .await
            .map_err(|_| Error::Timeout)?;
        let no_nodes = matches!(r, Err(PutMutableError::Query(_)));
        res = Some(r);
        if !no_nodes || attempt == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    let res = res.expect("at least one attempt");

    match res {
        Ok(_) => Ok(()),
        Err(PutMutableError::Concurrency(
            ConcurrencyError::NotMostRecent | ConcurrencyError::ConflictRisk,
        )) => {
            let existing =
                tokio::time::timeout(timeout, dht.get_mutable_most_recent(&pubkey, Some(salt)))
                    .await
                    .ok()
                    .flatten();
            let bumped = existing
                .as_ref()
                .map(|m| m.seq().saturating_add(1))
                .unwrap_or(seq.saturating_add(1))
                .max(seq.saturating_add(1));
            let cas = existing.map(|m| m.seq());
            let retry_item = MutableItem::new(signer, value, bumped, Some(salt));
            tokio::time::timeout(timeout, dht.put_mutable(retry_item, cas))
                .await
                .map_err(|_| Error::Timeout)?
                .map(|_| ())
                .map_err(|e| Error::Other(format!("mainline put_mutable failed: {e}")))
        }
        Err(e) => Err(Error::Other(format!("mainline put_mutable failed: {e}"))),
    }
}

async fn get_mutable_records(
    dht: &Arc<Node>,
    public_key: &[u8; 32],
    salt: &[u8],
    expected_peer: Option<&PeerId>,
    timeout: Duration,
) -> Result<Vec<SignedPeerRecord>> {
    let dht = dht.joined().await?;
    let mut stream = dht.get_mutable(public_key, Some(salt), None);
    let mut out = Vec::new();
    let mut deadline = tokio::time::Instant::now() + timeout;
    let now = now_secs();

    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() || out.len() >= MAX_DHT_ITEMS {
            break;
        }
        match tokio::time::timeout(rem, stream.next()).await {
            Ok(Some(item)) => {
                if item.value().len() > BEP44_MAX_VALUE_BYTES {
                    continue;
                }
                if let Ok((signed, _)) = decode_and_verify_record(item.value(), now, expected_peer)
                {
                    if out.is_empty() {
                        deadline = deadline.min(tokio::time::Instant::now() + GRACE);
                    }
                    if !out.contains(&signed) {
                        out.push(signed);
                    }
                }
            }
            Ok(None) | Err(_) => break,
        }
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fileshare_core::{discovery::PeerRecord, transport::Address};

    #[test]
    fn nameplate_key_derivation_and_salt_deterministic() {
        let k1 = nameplate_signing_key("482913");
        let k2 = nameplate_signing_key("482913");
        let k3 = nameplate_signing_key("482914");
        assert_eq!(k1.verifying_key().to_bytes(), k2.verifying_key().to_bytes());
        assert_ne!(k1.verifying_key().to_bytes(), k3.verifying_key().to_bytes());
        assert_eq!(nameplate_salt("482913"), b"fileshare/v2/nameplate/482913");
    }

    #[test]
    fn bep44_compaction_preserves_small_and_truncates_oversized_validly() {
        let id = Identity::generate();
        let now = now_secs();

        // Small record fits unchanged.
        let small = PeerRecord {
            peer: id.peer_id(),
            seq: 1,
            expires_at: now + 3600,
            name: Some("small".to_string()),
            handle: None,
            addresses: vec![Address::new("quic://1.2.3.4:4433").unwrap()],
        }
        .sign(&id)
        .unwrap();
        let raw_small = compact_record_for_bep44(&small, Some(&id)).unwrap();
        assert_eq!(raw_small, encode_signed_record(&small).unwrap());
        assert!(raw_small.len() <= BEP44_MAX_VALUE_BYTES);

        // Oversized record (60 long relay addresses > 1000 bytes) gets compacted and re-signed.
        let many_addrs: Vec<Address> = (0..60)
            .map(|i| {
                Address::new(format!(
                    "relay+wss://relay{i:02}.fileshare.example.org:8443/{}",
                    id.peer_id()
                ))
                .unwrap()
            })
            .collect();
        let large = PeerRecord {
            peer: id.peer_id(),
            seq: 42,
            expires_at: now + 3600,
            name: Some("large-peer".to_string()),
            handle: None,
            addresses: many_addrs,
        }
        .sign(&id)
        .unwrap();
        assert!(encode_signed_record(&large).unwrap().len() > BEP44_MAX_VALUE_BYTES);

        // Without matching signer, oversized record is rejected.
        let other = Identity::generate();
        assert!(compact_record_for_bep44(&large, Some(&other)).is_err());
        assert!(compact_record_for_bep44(&large, None).is_err());

        // With matching signer, compacted bytes fit <= 1000 and verify cleanly.
        let compacted = compact_record_for_bep44(&large, Some(&id)).unwrap();
        assert!(compacted.len() <= BEP44_MAX_VALUE_BYTES);
        let (signed, verified) =
            decode_and_verify_record(&compacted, now, Some(&id.peer_id())).unwrap();
        assert_eq!(verified.peer, id.peer_id());
        assert!(!verified.addresses.is_empty());
        assert!(verified.addresses.len() < 60);
        assert!(signed.verify(now).is_ok());

        // Forged bytes rejected on decode.
        let mut forged = compacted.clone();
        let last = forged.len() - 1;
        forged[last] ^= 0xff;
        assert!(decode_and_verify_record(&forged, now, Some(&id.peer_id())).is_err());

        // Expired record rejected on decode.
        assert!(decode_and_verify_record(&compacted, now + 4000, Some(&id.peer_id())).is_err());
    }
}
