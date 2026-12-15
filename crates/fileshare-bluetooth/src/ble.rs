//! Finding FileShare devices nearby over Bluetooth LE.
//!
//! Each device advertises FileShare's service and serves its signed peer
//! record from one readable characteristic. A device that sees the service
//! connects, reads the record, checks its signature and lists the peer as
//! nearby; files then go over the LAN or a relay as usual. Records are
//! signed by the device key, so Bluetooth can hide devices but never forge
//! them. The record is trimmed to fit one attribute (512 bytes), keeping
//! the addresses most likely to work from elsewhere.

use crate::Listening;
use async_trait::async_trait;
use fileshare_core::{
    discovery::{Discovery, PeerRecord, SignedPeerRecord},
    store::now_secs,
    Identity, PeerId, Result,
};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};
use tokio::sync::watch;

/// FileShare's GATT service, advertised by every device that can be found.
pub const SERVICE_UUID: &str = "625bd8b3-5bcd-4551-8eae-e6c071fe214b";
/// Its one characteristic: the device's signed peer record (postcard).
pub const RECORD_UUID: &str = "625bd8b4-5bcd-4551-8eae-e6c071fe214b";
/// An attribute value can't be longer.
pub const MAX_VALUE: usize = 512;
/// A device not seen again for this long is no longer nearby.
const NEARBY_FOR: Duration = Duration::from_secs(150);
/// Read a device's record again at most this often.
pub const REREAD_AFTER: Duration = Duration::from_secs(60);
const MAX_SEEN: usize = 256;

/// What the platform code and the discovery backend share.
#[derive(Default)]
pub struct Shared {
    served: RwLock<Option<Vec<u8>>>,
    seen: Mutex<HashMap<PeerId, (SignedPeerRecord, Instant)>>,
    /// When each Bluetooth address was last read, so it isn't read again.
    read_at: Mutex<HashMap<String, Instant>>,
}

impl Shared {
    /// The value to serve from the record characteristic.
    pub fn served(&self) -> Option<Vec<u8>> {
        self.served.read().unwrap().clone()
    }

    /// Whether the device at `address` is due a read.
    pub fn should_read(&self, address: &str) -> bool {
        let mut map = self.read_at.lock().unwrap();
        let now = Instant::now();
        map.retain(|_, t| now.duration_since(*t) < REREAD_AFTER);
        if map.contains_key(address) {
            return false;
        }
        map.insert(address.to_string(), now);
        true
    }

    /// A value read from another device. Returns the peer when it was a
    /// valid record.
    pub fn found(&self, value: &[u8]) -> Option<PeerId> {
        let signed: SignedPeerRecord = postcard::from_bytes(value).ok()?;
        let record = signed.verify(now_secs()).ok()?;
        let mut seen = self.seen.lock().unwrap();
        let now = Instant::now();
        seen.retain(|_, (_, t)| now.duration_since(*t) < NEARBY_FOR);
        if seen.len() >= MAX_SEEN && !seen.contains_key(&record.peer) {
            return None;
        }
        let newer = seen
            .get(&record.peer)
            .and_then(|(s, _)| s.verify(now_secs()).ok())
            .is_none_or(|old| record.seq >= old.seq);
        if newer {
            seen.insert(record.peer, (signed, now));
        } else if let Some(e) = seen.get_mut(&record.peer) {
            e.1 = now;
        }
        Some(record.peer)
    }

    fn nearby(&self) -> Vec<SignedPeerRecord> {
        let now = Instant::now();
        self.seen
            .lock()
            .unwrap()
            .values()
            .filter(|(_, t)| now.duration_since(*t) < NEARBY_FOR)
            .map(|(s, _)| s.clone())
            .collect()
    }
}

/// The platform's Bluetooth LE: advertise and serve the record, and look
/// for others, until the returned guard is dropped.
#[async_trait]
pub trait Beacon: Send + Sync + 'static {
    async fn start(&self, shared: Arc<Shared>) -> std::io::Result<Listening>;
}

pub struct BleDiscovery {
    identity: Identity,
    shared: Arc<Shared>,
    beacon: Arc<dyn Beacon>,
    state: Mutex<(bool, Option<String>)>,
}

impl BleDiscovery {
    pub fn new(identity: Identity, beacon: Arc<dyn Beacon>) -> Arc<Self> {
        Arc::new(Self {
            identity,
            shared: Arc::default(),
            beacon,
            state: Mutex::new((false, None)),
        })
    }

    /// Whether it is advertising and looking now, and if it should be but
    /// can't, why.
    pub fn state(&self) -> (bool, Option<String>) {
        self.state.lock().unwrap().clone()
    }

    /// Advertise and look while `enabled()` says so, until `shut`.
    pub async fn run(
        self: Arc<Self>,
        enabled: impl Fn() -> bool + Send + 'static,
        mut shut: watch::Receiver<bool>,
    ) {
        let mut running: Option<Listening> = None;
        let mut tick = tokio::time::interval(Duration::from_secs(3));
        loop {
            tokio::select! {
                _ = shut.changed() => break,
                _ = tick.tick() => {}
            }
            let want = enabled();
            if want && running.is_none() {
                match self.beacon.start(self.shared.clone()).await {
                    Ok(guard) => {
                        running = Some(guard);
                        *self.state.lock().unwrap() = (true, None);
                        tracing::info!(
                            "visible to and looking for FileShare devices over Bluetooth"
                        );
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        let mut state = self.state.lock().unwrap();
                        if state.1.as_deref() != Some(&msg) {
                            tracing::warn!(error = %msg, "Bluetooth discovery can't start");
                        }
                        *state = (false, Some(msg));
                    }
                }
            } else if !want && running.is_some() {
                running = None;
                *self.state.lock().unwrap() = (false, None);
            } else if !want {
                *self.state.lock().unwrap() = (false, None);
            }
        }
        drop(running);
        *self.state.lock().unwrap() = (false, None);
    }
}

/// `record`, re-signed with as many of its addresses as fit one attribute,
/// those most likely to work from elsewhere first (relays, then the
/// hole-punched and direct ones).
pub fn trimmed(record: &PeerRecord, identity: &Identity) -> Result<Vec<u8>> {
    fn rank(scheme: &str) -> u8 {
        match scheme {
            "relay" | "ws" | "wss" => 0,
            "ice" => 1,
            "quic" => 2,
            "tcp" => 3,
            _ => 4,
        }
    }
    let mut addresses = record.addresses.clone();
    addresses.sort_by_key(|a| rank(a.scheme()));
    let mut out = PeerRecord {
        addresses: Vec::new(),
        name: record
            .name
            .as_ref()
            .map(|n| n.chars().take(40).collect::<String>()),
        // Handles are for servers; nearby devices go by name.
        handle: None,
        ..record.clone()
    };
    let encode =
        |r: &PeerRecord| -> Result<Vec<u8>> { Ok(postcard::to_stdvec(&r.sign(identity)?)?) };
    let mut best = encode(&out)?;
    for a in addresses {
        out.addresses.push(a);
        match encode(&out)? {
            v if v.len() <= MAX_VALUE => best = v,
            _ => {
                out.addresses.pop();
            }
        }
    }
    Ok(best)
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
        let record = record.verify(now_secs())?;
        let value = trimmed(&record, &self.identity)?;
        *self.shared.served.write().unwrap() = Some(value);
        Ok(())
    }

    async fn lookup(&self, peer: &PeerId) -> Result<Vec<SignedPeerRecord>> {
        Ok(self
            .shared
            .seen
            .lock()
            .unwrap()
            .get(peer)
            .map(|(s, _)| vec![s.clone()])
            .unwrap_or_default())
    }

    async fn nearby(&self) -> Result<Vec<SignedPeerRecord>> {
        Ok(self.shared.nearby())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fileshare_core::transport::Address;

    fn record(id: &Identity, addresses: usize) -> PeerRecord {
        PeerRecord {
            peer: id.peer_id(),
            seq: 7,
            expires_at: now_secs() + 600,
            name: Some("A rather long device name that goes on and on and on".into()),
            handle: Some("alice@example.org".into()),
            addresses: (0..addresses)
                .map(|i| Address::new(format!("tcp://192.168.1.{i}:53317")).unwrap())
                .chain([Address::new("relay://relay.example.org/abcdefabcdef").unwrap()])
                .collect(),
        }
    }

    #[test]
    fn a_trimmed_record_fits_and_keeps_relays_first() {
        let id = Identity::generate();
        let value = trimmed(&record(&id, 40), &id).unwrap();
        assert!(value.len() <= MAX_VALUE, "{}", value.len());
        let back: SignedPeerRecord = postcard::from_bytes(&value).unwrap();
        let r = back.verify(now_secs()).unwrap();
        assert_eq!(r.peer, id.peer_id());
        assert!(r.addresses[0].as_str().starts_with("relay://"));
        assert!(r.addresses.len() > 3);
        assert!(r.handle.is_none());
        assert_eq!(r.name.as_ref().unwrap().chars().count(), 40);
    }

    #[test]
    fn found_records_are_verified_and_listed() {
        let shared = Shared::default();
        let id = Identity::generate();
        let value = trimmed(&record(&id, 2), &id).unwrap();
        assert_eq!(shared.found(&value), Some(id.peer_id()));
        assert_eq!(shared.nearby().len(), 1);
        // Tampering breaks the signature.
        let mut bad = value.clone();
        let n = bad.len();
        bad[n / 2] ^= 1;
        assert_eq!(shared.found(&bad), None);
        assert_eq!(shared.found(b"junk"), None);
        assert_eq!(shared.nearby().len(), 1);
    }

    #[test]
    fn a_device_is_read_once_a_minute() {
        let shared = Shared::default();
        assert!(shared.should_read("AA"));
        assert!(!shared.should_read("AA"));
        assert!(shared.should_read("BB"));
    }
}
