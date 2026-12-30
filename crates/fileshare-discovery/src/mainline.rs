//! BitTorrent Mainline DHT (BEP-44 mutable items) discovery backend.
//!
//! ## Key derivation & trade-offs
//!
//! * **Peer records** are stored as BEP-44 mutable items under salt
//!   `"fileshare/v5/peer"` (`PEER_SALT`), under the name the device goes by that
//!   week, signed with the key to it, and encrypted
//!   ([`fileshare_core::hidden`]). Others see that there's some device, but only
//!   who knows its ID finds it or can read where it is.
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
    hidden::{weeks, Disguise, Hidden, SEALED_BYTES},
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

/// BEP-44 maximum mutable item value size in bytes.
pub const BEP44_MAX_VALUE_BYTES: usize = 1000;
/// BEP-44 salt used for peer record items.
pub const PEER_SALT: &[u8] = b"fileshare/v5/peer";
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

/// Encode `record` into `<= 1000` bytes for BEP-44, once it's encrypted: unchanged if it fits,
/// and if not, and `signer` is the one who made it, signed again with those
/// addresses there is room for that are most use from elsewhere.
pub fn compact_record_for_bep44(
    record: &SignedPeerRecord,
    signer: Option<&Identity>,
) -> Result<Vec<u8>> {
    let parsed = verify_now(record, None)?;
    let encode = |record: &SignedPeerRecord| {
        let value = encode_signed_record(record)?;
        if value.len() + SEALED_BYTES > BEP44_MAX_VALUE_BYTES {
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
}

impl MainlineDiscovery {
    /// Start a Mainline DHT node according to `config` for `identity`.
    pub fn new(config: MainlineConfig, identity: &Identity) -> Result<Self> {
        let dht = node(&config);
        Ok(Self {
            config,
            identity: identity.clone(),
            dht,
            last_peer_seq: Mutex::new(0),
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

#[async_trait]
impl Discovery for MainlineDiscovery {
    fn name(&self) -> &'static str {
        "mainline"
    }

    async fn publish(&self, record: &SignedPeerRecord) -> Result<()> {
        let parsed = verify_now(record, Some(&self.identity.peer_id()))?;
        let value = compact_record_for_bep44(record, Some(&self.identity))?;
        let seq = self.next_peer_seq(parsed.seq);
        for week in weeks(now_secs()) {
            let me = Disguise::new(&self.identity, week)?;
            let value = me.hidden.seal(&value)?;
            let name = me.hidden.name.0;
            let item = |seq| {
                let signature = me.sign(&bep44_signable(seq, &value, PEER_SALT))?;
                let salt = Some(PEER_SALT);
                Ok(MutableItem::new_signed_unchecked(
                    name, signature, &value, seq, salt,
                ))
            };
            put(&self.dht, item, seq, self.publish_timeout()).await?;
        }
        Ok(())
    }

    async fn lookup(&self, peer: &PeerId) -> Result<Vec<SignedPeerRecord>> {
        let hidden = Hidden::at(peer, now_secs())?;
        let read = |value: &[u8]| {
            let value = hidden.open(value)?;
            let found = decode_and_verify_record(&value, now_secs(), Some(peer));
            found.ok().map(|(signed, _)| signed)
        };
        let (name, within) = (hidden.name.as_bytes(), self.lookup_timeout());
        get(&self.dht, name, PEER_SALT, read, within).await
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

/// What the signature of an item is made for.
fn bep44_signable(seq: i64, value: &[u8], salt: &[u8]) -> Vec<u8> {
    let salt = [format!("4:salt{}:", salt.len()).as_bytes(), salt].concat();
    let value = [format!("3:seqi{seq}e1:v{}:", value.len()).as_bytes(), value].concat();
    [salt, value].concat()
}

async fn put_mutable_with_retry(
    dht: &Arc<Node>,
    signer: SigningKey,
    value: &[u8],
    seq: i64,
    salt: &[u8],
    timeout: Duration,
) -> Result<()> {
    let item = |seq| Ok(MutableItem::new(signer.clone(), value, seq, Some(salt)));
    put(dht, item, seq, timeout).await
}

/// Store what `item` makes, with the number `seq` or one that's higher than
/// what's there.
async fn put(
    dht: &Arc<Node>,
    item: impl Fn(i64) -> Result<MutableItem>,
    seq: i64,
    timeout: Duration,
) -> Result<()> {
    let dht = dht.joined().await?;
    let first = item(seq)?;
    let mut res = None;
    // The routing table can still be thin just after bootstrap.
    for attempt in 0..3 {
        let r = tokio::time::timeout(timeout, dht.put_mutable(first.clone(), None))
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
            let existing = tokio::time::timeout(
                timeout,
                dht.get_mutable_most_recent(first.key(), first.salt()),
            )
            .await
            .ok()
            .flatten();
            let bumped = existing
                .as_ref()
                .map(|m| m.seq().saturating_add(1))
                .unwrap_or(seq.saturating_add(1))
                .max(seq.saturating_add(1));
            let cas = existing.map(|m| m.seq());
            tokio::time::timeout(timeout, dht.put_mutable(item(bumped)?, cas))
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
    let now = now_secs();
    let read = |value: &[u8]| {
        let found = decode_and_verify_record(value, now, expected_peer);
        found.ok().map(|(signed, _)| signed)
    };
    get(dht, public_key, salt, read, timeout).await
}

/// What's stored there that `read` finds a record in.
async fn get(
    dht: &Arc<Node>,
    public_key: &[u8; 32],
    salt: &[u8],
    read: impl Fn(&[u8]) -> Option<SignedPeerRecord>,
    timeout: Duration,
) -> Result<Vec<SignedPeerRecord>> {
    let dht = dht.joined().await?;
    let mut stream = dht.get_mutable(public_key, Some(salt), None);
    let mut out = Vec::new();
    let mut deadline = tokio::time::Instant::now() + timeout;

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
                if let Some(signed) = read(item.value()) {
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
    use ed25519_dalek::Signer;
    use fileshare_core::{
        discovery::{PeerRecord, CLOCK_SLACK_SECS},
        transport::Address,
    };

    #[test]
    fn nameplate_key_derivation_and_salt_deterministic() {
        let k1 = nameplate_signing_key("482913");
        let k2 = nameplate_signing_key("482913");
        let k3 = nameplate_signing_key("482914");
        assert_eq!(k1.verifying_key().to_bytes(), k2.verifying_key().to_bytes());
        assert_ne!(k1.verifying_key().to_bytes(), k3.verifying_key().to_bytes());
        assert_eq!(nameplate_salt("482913"), b"fileshare/v2/nameplate/482913");
    }

    /// What we sign counts for others.
    #[test]
    fn signed_as_others_do() {
        let id = Identity::generate();
        let signer = SigningKey::from_bytes(&id.seed());
        let mine = ed25519_dalek::SigningKey::from_bytes(&id.seed());
        let signature = mine.sign(&bep44_signable(7, b"value", PEER_SALT));
        let item = MutableItem::new(signer, b"value", 7, Some(PEER_SALT));
        assert_eq!(item.signature(), &signature.to_bytes());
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
        assert!(compacted.len() + SEALED_BYTES <= BEP44_MAX_VALUE_BYTES);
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
        let late = now + 3601 + CLOCK_SLACK_SECS;
        assert!(decode_and_verify_record(&compacted, late, Some(&id.peer_id())).is_err());
    }
}
