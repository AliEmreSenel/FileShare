//! A public directory of peer relays on the BitTorrent mainline DHT.
//!
//! Relays announce their WebSocket port (BEP 5 `announce_peer`) under one
//! well-known infohash, and anyone can list them with `get_peers`. The DHT
//! only carries `ip:port`. Each relay describes itself in its rendezvous
//! challenge (key, access mode, trusted pass issuers, limits), so a client
//! probes candidates before using them and then pins the key it saw.

use crate::{
    config::MainlineConfig,
    mainline::{join, joined},
};
use fileshare_core::{Error, Result};
use futures::StreamExt;
use mainline::{async_dht::AsyncDht, Id};
use sha1::{Digest, Sha1};
use std::{
    collections::HashSet,
    net::{SocketAddr, SocketAddrV4},
    time::Duration,
};

/// SHA-1 of `"fileshare v2 relay directory"`.
pub const DIRECTORY_INFOHASH: [u8; 20] = [
    0xd6, 0x5d, 0x07, 0xa9, 0x58, 0x53, 0x09, 0x39, 0x6b, 0x27, 0x5f, 0xc5, 0x7a, 0x2a, 0x2f, 0x74,
    0xb1, 0x32, 0x03, 0xcf,
];

/// Compute deterministic BEP-5 DHT infohash for an operator relay group.
pub fn group_infohash(group: &str) -> [u8; 20] {
    let mut h = Sha1::new();
    h.update(b"fileshare-relay-group/1:");
    h.update(group.trim().as_bytes());
    h.finalize().into()
}

fn directory_id() -> Id {
    Id::from_bytes(DIRECTORY_INFOHASH).expect("20-byte id")
}

fn group_id(group: &str) -> Id {
    Id::from_bytes(group_infohash(group)).expect("20-byte id")
}

#[derive(Clone)]
pub struct RelayDirectory {
    dht: AsyncDht,
}

impl RelayDirectory {
    /// A DHT client of its own (not a routing node).
    pub fn new(config: &MainlineConfig) -> Result<Self> {
        // The other one may have this port.
        let config = MainlineConfig {
            port: None,
            ..config.clone()
        };
        Ok(Self {
            dht: join(&config)?,
        })
    }

    pub fn with_dht(dht: AsyncDht) -> Self {
        Self { dht }
    }

    /// Announce a relay listening on `port` at our public IPv4 address.
    /// Announcements expire after about 30 minutes; repeat them.
    pub async fn announce(&self, port: u16) -> Result<()> {
        joined(&self.dht).await;
        self.dht
            .announce_peer(directory_id(), Some(port))
            .await
            .map(|_| ())
            .map_err(|e| Error::Other(format!("relay directory announce: {e}")))
    }

    /// Up to `limit` relay endpoints in the global directory, waiting at most `wait`.
    pub async fn find(&self, limit: usize, wait: Duration) -> Vec<SocketAddr> {
        self.find_by_id(directory_id(), limit, wait).await
    }

    /// Announce a relay port under a specific operator `group` infohash.
    pub async fn announce_group(&self, group: &str, port: u16) -> Result<()> {
        self.dht
            .announce_peer(group_id(group), Some(port))
            .await
            .map(|_| ())
            .map_err(|e| Error::Other(format!("relay group announce: {e}")))
    }

    /// Up to `limit` relay endpoints for `group`, waiting at most `wait`.
    pub async fn find_group(&self, group: &str, limit: usize, wait: Duration) -> Vec<SocketAddr> {
        self.find_by_id(group_id(group), limit, wait).await
    }

    async fn find_by_id(&self, id: Id, limit: usize, wait: Duration) -> Vec<SocketAddr> {
        joined(&self.dht).await;
        let mut seen: HashSet<SocketAddrV4> = HashSet::new();
        let mut stream = self.dht.get_peers(id);
        let _ = tokio::time::timeout(wait, async {
            while let Some(batch) = stream.next().await {
                seen.extend(batch);
                if seen.len() >= limit {
                    break;
                }
            }
        })
        .await;
        seen.into_iter().take(limit).map(SocketAddr::V4).collect()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn infohash_is_sha1_of_the_label() {
        // python3 -c "import hashlib;print(hashlib.sha1(b'fileshare v2 relay directory').hexdigest())"
        let hex = "d65d07a9585309396b275fc57a2a2f74b13203cf";
        let got: String = super::DIRECTORY_INFOHASH
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(got, hex);
    }

    #[test]
    fn group_infohash_is_deterministic_and_distinct() {
        let a = super::group_infohash("friends");
        let b = super::group_infohash("friends");
        let c = super::group_infohash("work");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, super::DIRECTORY_INFOHASH);
    }
}
