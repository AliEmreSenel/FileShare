//! A public directory of peer relays on the BitTorrent mainline DHT.
//!
//! Relays announce their WebSocket port (BEP 5 `announce_peer`) under one
//! well-known infohash, and anyone can list them with `get_peers`. The DHT
//! only carries `ip:port`. Each relay describes itself in its rendezvous
//! challenge (key, access mode, trusted pass issuers, limits), so a client
//! probes candidates before using them and then pins the key it saw.

use fileshare_core::{Error, Result};
use futures::StreamExt;
use mainline::{async_dht::AsyncDht, Dht, Id};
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

fn directory_id() -> Id {
    Id::from_bytes(DIRECTORY_INFOHASH).expect("20-byte id")
}

#[derive(Clone)]
pub struct RelayDirectory {
    dht: AsyncDht,
}

impl RelayDirectory {
    /// A DHT client of its own (not a routing node).
    pub fn new() -> Result<Self> {
        let dht = Dht::client().map_err(|e| Error::Other(format!("mainline DHT: {e}")))?;
        Ok(Self { dht: dht.as_async() })
    }

    pub fn with_dht(dht: AsyncDht) -> Self {
        Self { dht }
    }

    /// Announce a relay listening on `port` at our public IPv4 address.
    /// Announcements expire after about 30 minutes; repeat them.
    pub async fn announce(&self, port: u16) -> Result<()> {
        self.dht
            .announce_peer(directory_id(), Some(port))
            .await
            .map(|_| ())
            .map_err(|e| Error::Other(format!("relay directory announce: {e}")))
    }

    /// Up to `limit` relay endpoints, waiting at most `wait`.
    pub async fn find(&self, limit: usize, wait: Duration) -> Vec<SocketAddr> {
        let mut seen: HashSet<SocketAddrV4> = HashSet::new();
        let mut stream = self.dht.get_peers(directory_id());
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
        let got: String = super::DIRECTORY_INFOHASH.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(got, hex);
    }
}
