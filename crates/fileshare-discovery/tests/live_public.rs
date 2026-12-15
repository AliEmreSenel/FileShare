//! Live checks against the public networks. One node publishes its signed
//! record; a separate node with a fresh identity and its own connections
//! finds it. Run with `cargo test -p fileshare-discovery --test live_public
//! -- --ignored --nocapture` (needs internet access).

#![allow(unused)]

use fileshare_core::{
    discovery::{Discovery, PeerRecord, SignedPeerRecord},
    store::now_secs,
    transport::Address,
    Identity,
};
use std::time::{Duration, Instant};

fn record(id: &Identity) -> SignedPeerRecord {
    let now = now_secs();
    PeerRecord {
        peer: id.peer_id(),
        seq: now.saturating_mul(1000).max(1),
        expires_at: now + 900,
        name: Some("live-test".into()),
        handle: None,
        addresses: vec![Address::new("quic://192.0.2.1:4433").unwrap()],
    }
    .sign(id)
    .unwrap()
}

/// Look up the record's peer from `finder` until a valid record with the
/// same addresses appears (backends may re-encode it) or `limit` passes.
async fn find(finder: &dyn Discovery, rec: &SignedPeerRecord, limit: Duration) -> Duration {
    let want = rec.verify(now_secs()).unwrap();
    let started = Instant::now();
    loop {
        match finder.lookup(&want.peer).await {
            Ok(found)
                if found
                    .iter()
                    .filter_map(|r| r.verify(now_secs()).ok())
                    .any(|r| r.peer == want.peer && r.addresses == want.addresses) =>
            {
                return started.elapsed()
            }
            Ok(found) => eprintln!("  lookup: {} record(s), not ours yet", found.len()),
            Err(e) => eprintln!("  lookup error: {e}"),
        }
        assert!(
            started.elapsed() < limit,
            "record not found within {limit:?}"
        );
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}

#[cfg(feature = "mainline")]
#[ignore = "public mainline DHT"]
#[tokio::test(flavor = "multi_thread")]
async fn mainline_publish_then_lookup_from_another_node() {
    use fileshare_discovery::{MainlineConfig, MainlineDiscovery};
    let a = Identity::generate();
    let rec = record(&a);
    let publisher = MainlineDiscovery::new(MainlineConfig::default(), &a).unwrap();
    let t = Instant::now();
    publisher.publish(&rec).await.unwrap();
    eprintln!("mainline: published in {:?}", t.elapsed());
    let finder = MainlineDiscovery::new(MainlineConfig::default(), &Identity::generate()).unwrap();
    let took = find(&finder, &rec, Duration::from_secs(120)).await;
    eprintln!("mainline: found by a second node in {took:?}");
}

#[cfg(feature = "nostr")]
#[ignore = "public Nostr relays"]
#[tokio::test(flavor = "multi_thread")]
async fn nostr_publish_then_lookup_from_another_node() {
    use fileshare_discovery::{NostrConfig, NostrDiscovery};
    let a = Identity::generate();
    let rec = record(&a);
    let publisher = NostrDiscovery::new(NostrConfig::default(), &a).unwrap();
    let t = Instant::now();
    publisher.publish(&rec).await.unwrap();
    eprintln!("nostr: published in {:?}", t.elapsed());
    let finder = NostrDiscovery::new(NostrConfig::default(), &Identity::generate()).unwrap();
    let took = find(&finder, &rec, Duration::from_secs(60)).await;
    eprintln!("nostr: found by a second node in {took:?}");
}

#[cfg(feature = "kad")]
#[ignore = "public IPFS DHT"]
#[tokio::test(flavor = "multi_thread")]
async fn ipfs_kad_publish_then_lookup_from_another_node() {
    if std::env::var_os("RUST_LOG").is_some() {
        let _ = tracing_subscriber::fmt()
            .with_test_writer()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .try_init();
    }
    use fileshare_discovery::{KadConfig, KadDiscovery};
    let a = Identity::generate();
    let rec = record(&a);
    let publisher = KadDiscovery::new(KadConfig::default(), &a).unwrap();
    tokio::time::sleep(Duration::from_secs(5)).await; // bootstrap
    let t = Instant::now();
    let mut published = false;
    for attempt in 1..=5 {
        match publisher.publish(&rec).await {
            Ok(()) => {
                published = true;
                break;
            }
            Err(e) => eprintln!("ipfs: publish attempt {attempt}: {e}"),
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    assert!(published, "could not store the record on the IPFS DHT");
    eprintln!("ipfs: published in {:?}", t.elapsed());
    let finder = KadDiscovery::new(KadConfig::default(), &Identity::generate()).unwrap();
    tokio::time::sleep(Duration::from_secs(5)).await;
    let took = find(&finder, &rec, Duration::from_secs(180)).await;
    eprintln!("ipfs: found by a second node in {took:?}");
}
