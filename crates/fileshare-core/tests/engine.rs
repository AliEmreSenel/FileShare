//! End-to-end engine tests over the in-memory transport with fault injection.

use async_trait::async_trait;
use fileshare_core::{
    cdc::How,
    discovery::{Discovery, MemDiscovery, SignedPeerRecord},
    engine::{
        change::{About, Changer, Does, Piece},
        AcceptOptions, Event, Node, NodeBuilder, NodeConfig, SendOptions, TransferSummary,
    },
    manifest::{SourceFile, TransferId},
    store::{PeerEntry, RateLimits, Status},
    transport::{Address, Faults, MemNetwork},
    Error, Identity, PeerId, Result,
};
use futures::stream::{self, BoxStream};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{atomic::Ordering, Arc},
    time::Duration,
};

struct Peer {
    node: Node,
    dir: PathBuf,
    seed: [u8; 32],
    name: String,
    /// Deleted when the peer is dropped (keeps /tmp clean).
    _tmp: tempfile::TempDir,
}

fn cfg(dir: &Path) -> NodeConfig {
    let mut c = NodeConfig::new(dir.join("state"), dir.join("downloads"));
    c.cut = How::Each(4096);
    // Or all of it is there before anything can go wrong.
    c.together = 1;
    c.max_inflight = 16;
    c.request_timeout = Duration::from_millis(1500);
    c.idle_timeout = Duration::from_secs(5);
    c.keepalive = Duration::from_secs(1);
    c.dial_timeout = Duration::from_secs(2);
    c.handshake_timeout = Duration::from_secs(3);
    c.reconnect_base = Duration::from_millis(20);
    c.reconnect_max = Duration::from_millis(300);
    c.tick = Duration::from_millis(25);
    c.flush_every = 32 << 10;
    c.probe_timeout = Duration::from_millis(800);
    c
}

async fn start(
    net: &MemNetwork,
    disc: &MemDiscovery,
    name: &str,
    dir: &Path,
    seed: [u8; 32],
) -> Node {
    NodeBuilder::new(Identity::from_seed(seed), cfg(dir))
        .transport(Arc::new(net.transport(name)))
        .discovery(Arc::new(disc.clone()))
        .start()
        .await
        .unwrap()
}

async fn peer(net: &MemNetwork, disc: &MemDiscovery, name: &str) -> Peer {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    let seed = Identity::generate().seed();
    let node = start(net, disc, name, &dir, seed).await;
    node.announce().await;
    Peer {
        node,
        dir,
        seed,
        name: name.into(),
        _tmp: tmp,
    }
}

impl Peer {
    async fn restart(&mut self, net: &MemNetwork, disc: &MemDiscovery) {
        self.node.shutdown();
        tokio::time::sleep(Duration::from_millis(50)).await;
        self.node = start(net, disc, &self.name, &self.dir, self.seed).await;
        self.node.announce().await;
    }
}

fn write_tree(root: &Path) -> Vec<(String, Vec<u8>)> {
    let mut files = Vec::new();
    let sizes = [0usize, 1, 4095, 4096, 4097, 100_000, 333_333];
    for (i, s) in sizes.iter().enumerate() {
        // Nothing that would get smaller on the way.
        let mut x = i as u32;
        let next = |_| {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (x >> 24) as u8
        };
        let data: Vec<u8> = (0..*s).map(next).collect();
        let rel = if i % 2 == 0 {
            format!("set/f{i}.bin")
        } else {
            format!("set/sub/dir/f{i}.bin")
        };
        let p = root.join(&rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, &data).unwrap();
        files.push((rel, data));
    }
    files
}

async fn wait(
    node: &Node,
    id: TransferId,
    secs: u64,
    what: &str,
    pred: impl Fn(&TransferSummary) -> bool,
) -> TransferSummary {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
    loop {
        if let Some(t) = node.transfer(&id) {
            if pred(&t) {
                return t;
            }
            if tokio::time::Instant::now() > deadline {
                panic!(
                    "timeout waiting for {what}; state: {:?} {}/{}",
                    t.status, t.bytes_done, t.bytes_total
                );
            }
        } else if tokio::time::Instant::now() > deadline {
            panic!("timeout waiting for {what}: transfer unknown");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// So that there's something to see before all of it is there: that takes 20
/// seconds, or as long as nobody says that the rest may come [`quickly`].
fn slowly(from: &Peer) {
    from.node.set_rate_limits(RateLimits {
        upload: Some(20_000),
        ..Default::default()
    });
}

fn quickly(from: &Peer) {
    from.node.set_rate_limits(RateLimits::default());
}

async fn offer_and_accept(a: &Peer, b: &Peer, src: &Path) -> TransferId {
    let mut ev = b.node.subscribe();
    let id = a
        .node
        .send(
            b.node.peer_id(),
            vec![src.to_path_buf()],
            SendOptions {
                message: Some("hi".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    // The receiver must see exactly what it will get before accepting.
    let offer = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if let Ok(Event::OfferReceived { transfer }) = ev.recv().await {
                return transfer;
            }
        }
    })
    .await
    .expect("offer not received");
    assert_eq!(offer.id, id);
    assert_eq!(offer.message.as_deref(), Some("hi"));
    assert_eq!(offer.peer, a.node.peer_id());
    assert!(offer.files.iter().all(|f| f
        .destination
        .as_ref()
        .unwrap()
        .starts_with(b.dir.join("downloads"))));
    b.node.accept(id, AcceptOptions::default()).unwrap();
    id
}

/// What's left of a transfer is deleted a moment after it's over.
fn assert_nothing_left(folder: &std::path::Path) {
    let left = || {
        let mut all = std::fs::read_dir(folder).into_iter().flatten().flatten();
        all.find(|e| e.file_name().to_string_lossy().starts_with(".fileshare-"))
    };
    for _ in 0..500 {
        if left().is_none() {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("staging left behind: {:?}", left());
}

fn check_received(b: &Peer, files: &[(String, Vec<u8>)]) {
    for (rel, data) in files {
        let got = std::fs::read(b.dir.join("downloads").join(rel))
            .unwrap_or_else(|e| panic!("{rel}: {e}"));
        assert!(got == *data, "content mismatch in {rel}");
    }
    assert_nothing_left(&b.dir.join("downloads"));
}

async fn setup() -> (
    MemNetwork,
    MemDiscovery,
    Peer,
    Peer,
    PathBuf,
    Vec<(String, Vec<u8>)>,
) {
    let net = MemNetwork::new();
    let disc = MemDiscovery::default();
    let a = peer(&net, &disc, "a").await;
    let b = peer(&net, &disc, "b").await;
    let src = a.dir.join("src");
    let files = write_tree(&src);
    (net, disc, a, b, src.join("set"), files)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn basic_transfer_with_consent() {
    let (_net, _d, a, b, src, files) = setup().await;
    let id = offer_and_accept(&a, &b, &src).await;
    wait(&b.node, id, 30, "receiver complete", |t| {
        t.status == Status::Completed
    })
    .await;
    wait(&a.node, id, 30, "sender complete", |t| {
        t.status == Status::Completed
    })
    .await;
    check_received(&b, &files);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn survives_repeated_link_kills() {
    let (net, _d, a, b, src, files) = setup().await;
    slowly(&a);
    let id = offer_and_accept(&a, &b, &src).await;
    for _ in 0..15 {
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(b.node.transfer(&id).unwrap().status, Status::Active);
        net.kill_all_links();
    }
    quickly(&a);
    wait(&b.node, id, 60, "complete after link kills", |t| {
        t.status == Status::Completed
    })
    .await;
    check_received(&b, &files);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn survives_corrupting_middlebox_and_short_lived_links() {
    let (net, _d, a, b, src, files) = setup().await;
    slowly(&a);
    let id = offer_and_accept(&a, &b, &src).await;
    // Every session dies after ~60 KiB, and a byte is corrupted every 45 KiB.
    net.set_faults(Faults {
        cut_after_bytes: Some(60_000),
        corrupt_every: Some(45_000),
        refuse: false,
    });
    net.kill_all_links();
    assert_eq!(b.node.transfer(&id).unwrap().status, Status::Active);
    quickly(&a);
    wait(&b.node, id, 90, "complete under corruption", |t| {
        t.status == Status::Completed
    })
    .await;
    check_received(&b, &files);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn long_outage_then_resume() {
    let (net, _d, a, b, src, files) = setup().await;
    slowly(&a);
    let id = offer_and_accept(&a, &b, &src).await;
    wait(&b.node, id, 30, "some progress", |t| t.bytes_done > 0).await;
    net.set_faults(Faults {
        refuse: true,
        ..Default::default()
    });
    net.kill_all_links();
    tokio::time::sleep(Duration::from_secs(2)).await;
    let mid = b.node.transfer(&id).unwrap();
    assert_eq!(mid.status, Status::Active);
    quickly(&a);
    net.set_faults(Faults::default());
    wait(&b.node, id, 60, "complete after outage", |t| {
        t.status == Status::Completed
    })
    .await;
    check_received(&b, &files);
}

/// Version 0.2 deleted its folder first, and then noted that all was there. If
/// it ended in between, nothing is missing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn all_there_but_not_noted() {
    let (net, disc, a, mut b, src, files) = setup().await;
    let id = offer_and_accept(&a, &b, &src).await;
    let done = |t: &TransferSummary| t.status == Status::Completed;
    wait(&b.node, id, 30, "complete", done).await;
    b.node.shutdown();
    let at = b.dir.join("state/transfers").join(id.to_string());
    let at = at.join("record.json");
    let was = std::fs::read(&at).unwrap();
    let mut was: serde_json::Value = serde_json::from_slice(&was).unwrap();
    let rec = was.as_object_mut().unwrap();
    rec.insert("status".into(), "Active".into());
    for new in ["staged", "there"] {
        rec.remove(new);
    }
    std::fs::write(&at, was.to_string()).unwrap();
    b.restart(&net, &disc).await;
    let t = wait(&b.node, id, 30, "complete again", done).await;
    assert_eq!(t.paused_reason, None);
    check_received(&b, &files);

    // Unless they're really away.
    b.node.shutdown();
    std::fs::write(&at, was.to_string()).unwrap();
    std::fs::rename(b.dir.join("downloads"), b.dir.join("away")).unwrap();
    b.restart(&net, &disc).await;
    let t = b.node.transfer(&id).unwrap();
    assert!(
        t.paused_local && t.paused_reason.is_some(),
        "{:?}",
        t.status
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn receiver_and_sender_crash_restart_resume() {
    let (net, disc, mut a, mut b, src, files) = setup().await;
    slowly(&a);
    let id = offer_and_accept(&a, &b, &src).await;
    wait(&b.node, id, 30, "some progress", |t| t.bytes_done > 20_000).await;
    b.restart(&net, &disc).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    // It's as quick as it can be from then on.
    a.restart(&net, &disc).await;
    let t = b
        .node
        .transfer(&id)
        .expect("transfer restored after restart");
    assert!(matches!(t.status, Status::Active | Status::Completed));
    wait(&b.node, id, 60, "complete after restarts", |t| {
        t.status == Status::Completed
    })
    .await;
    wait(&a.node, id, 30, "sender complete after restarts", |t| {
        t.status == Status::Completed
    })
    .await;
    check_received(&b, &files);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn either_side_can_pause_and_resume() {
    let (_net, _d, a, b, src, files) = setup().await;
    slowly(&a);
    let id = offer_and_accept(&a, &b, &src).await;
    wait(&b.node, id, 30, "some progress", |t| t.bytes_done > 0).await;
    b.node.pause(id).unwrap();
    wait(&a.node, id, 10, "sender sees remote pause", |t| {
        t.paused_remote
    })
    .await;
    // What was on its way still arrives.
    let mut p2 = 0;
    for _ in 0..20 {
        let p1 = std::mem::replace(&mut p2, b.node.transfer(&id).unwrap().bytes_done);
        if p1 == p2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1_500)).await;
    }
    let paused = b.node.transfer(&id).unwrap();
    assert!(paused.bytes_done == p2 && p2 < paused.bytes_total);
    // Sender also pauses; receiver resuming alone must not restart it.
    a.node.pause(id).unwrap();
    b.node.resume(id).unwrap();
    wait(&b.node, id, 10, "receiver sees sender pause", |t| {
        t.paused_remote && !t.paused_local
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(b.node.transfer(&id).unwrap().bytes_done, p2);
    quickly(&a);
    a.node.resume(id).unwrap();
    wait(&b.node, id, 30, "complete after resume", |t| {
        t.status == Status::Completed
    })
    .await;
    check_received(&b, &files);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancel_propagates_and_cleans_up() {
    let (_net, _d, a, b, src, _files) = setup().await;
    slowly(&a);
    let id = offer_and_accept(&a, &b, &src).await;
    wait(&b.node, id, 30, "some progress", |t| t.bytes_done > 0).await;
    a.node.cancel(id, "changed my mind").unwrap();
    let t = wait(&b.node, id, 10, "receiver sees cancel", |t| {
        matches!(t.status, Status::Cancelled { .. })
    })
    .await;
    assert!(
        matches!(t.status, Status::Cancelled { by_local: false, ref reason } if reason == "changed my mind")
    );
    assert_nothing_left(&b.dir.join("downloads"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reject_and_partial_accept() {
    let (_net, _d, a, b, src, files) = setup().await;
    let mut ev = b.node.subscribe();
    let id = a
        .node
        .send(b.node.peer_id(), vec![src.clone()], SendOptions::default())
        .await
        .unwrap();
    loop {
        if let Ok(Event::OfferReceived { .. }) = ev.recv().await {
            break;
        }
    }
    b.node.reject(id, "no thanks").unwrap();
    wait(&a.node, id, 10, "sender sees rejection", |t| {
        matches!(t.status, Status::Rejected { .. })
    })
    .await;

    // Second offer: accept only two files into a custom directory.
    let id2 = a
        .node
        .send(b.node.peer_id(), vec![src], SendOptions::default())
        .await
        .unwrap();
    wait(&b.node, id2, 10, "offer arrives", |t| {
        t.status == Status::AwaitingDecision
    })
    .await;
    let custom = b.dir.join("custom");
    b.node
        .accept(
            id2,
            AcceptOptions {
                files: Some(vec![1, 5]),
                dest_dir: Some(custom.clone()),
            },
        )
        .unwrap();
    let t = wait(&b.node, id2, 30, "partial complete", |t| {
        t.status == Status::Completed
    })
    .await;
    let chosen: Vec<_> = t
        .files
        .iter()
        .filter(|f| f.index == 1 || f.index == 5)
        .collect();
    assert_eq!(t.bytes_total, chosen.iter().map(|f| f.size).sum::<u64>());
    for f in &t.files {
        // Manifest paths are relative to the shared directory's parent ("set/...").
        let data = &files.iter().find(|(rel, _)| *rel == f.path).unwrap().1;
        let p = custom.join(&f.path);
        let selected = f.index == 1 || f.index == 5;
        assert_eq!(p.exists(), selected, "{}", p.display());
        assert_eq!(f.complete, selected);
        if selected {
            assert_eq!(&std::fs::read(&p).unwrap(), data);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn code_pairing_authenticates_and_wrong_codes_burn() {
    let (_net, _d, a, b, src, files) = setup().await;
    let code = b.node.create_code(Duration::from_secs(60)).await.unwrap();
    // Three wrong guesses burn the code.
    let mut wrong = code.clone();
    wrong.secret = "wrong-secret-words".into();
    for _ in 0..3 {
        assert!(a.node.pair_with_code(&wrong, &[]).await.is_err());
    }
    assert!(
        a.node.pair_with_code(&code, &[]).await.is_err(),
        "code should be burned"
    );

    let code = b.node.create_code(Duration::from_secs(60)).await.unwrap();
    let peer = a.node.pair_with_code(&code, &[]).await.unwrap();
    assert_eq!(peer, b.node.peer_id());
    assert!(a
        .node
        .peers()
        .iter()
        .any(|p| p.peer == Some(peer) && p.verified));
    let id = offer_and_accept(&a, &b, &src).await;
    wait(&b.node, id, 30, "complete", |t| {
        t.status == Status::Completed
    })
    .await;
    check_received(&b, &files);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_code_pairs_only_one_device() {
    let (net, disc, a, b, _src, _files) = setup().await;
    let c = peer(&net, &disc, "c").await;
    let mut ev = b.node.subscribe();
    let code = b.node.create_code(Duration::from_secs(60)).await.unwrap();
    a.node.pair_with_code(&code, &[]).await.unwrap();
    let used = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(Event::CodeUsed { nameplate, peer }) = ev.recv().await {
                return (nameplate, peer);
            }
        }
    })
    .await
    .expect("CodeUsed event");
    assert_eq!(used, (code.nameplate.clone(), a.node.peer_id()));
    // Whoever else saw the code can't use it, even with its address.
    let err = c
        .node
        .pair_with_code(&code, &b.node.listen_addresses())
        .await
        .unwrap_err();
    assert!(!matches!(err, fileshare_core::Error::Auth(_)), "{err}");
    assert!(!c
        .node
        .peers()
        .iter()
        .any(|p| p.peer == Some(b.node.peer_id()) && p.verified));
    assert!(!b
        .node
        .peers()
        .iter()
        .any(|p| p.peer == Some(c.node.peer_id()) && p.verified));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_typo_costs_one_try_however_many_paths() {
    let (net, _disc, a, b, _src, _files) = setup().await;
    let code = b.node.create_code(Duration::from_secs(60)).await.unwrap();
    let mut wrong = code.clone();
    wrong.secret = "wrong-secret-words".into();
    // Four paths to the holder: its address and three aliases of it.
    let addr = b.node.listen_addresses()[0].clone();
    let mut paths = vec![addr.clone()];
    for i in 0..3 {
        let alias = Address::new(format!("mem://b-alias-{i}")).unwrap();
        net.alias(&alias, &addr);
        paths.push(alias);
    }
    for _ in 0..2 {
        let err = a.node.pair_with_code(&wrong, &paths).await.unwrap_err();
        assert!(matches!(err, fileshare_core::Error::Auth(_)), "{err}");
    }
    // Two typos spent two of the three tries: the right code still works.
    a.node.pair_with_code(&code, &paths).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trusted_contact_auto_accepts_into_its_folder() {
    let (_net, _d, a, b, src, files) = setup().await;
    let folder = b.dir.join("from-a");
    let ap = a.node.peer_id();
    let _ = b.node.set_peer(ap, |p| {
        p.verified = true;
        p.auto_accept = true;
        p.dest_dir = Some(folder.clone());
    });
    let id = a
        .node
        .send(b.node.peer_id(), vec![src], SendOptions::default())
        .await
        .unwrap();
    wait(&b.node, id, 30, "auto-accepted and complete", |t| {
        t.status == Status::Completed
    })
    .await;
    for (rel, data) in &files {
        assert_eq!(&std::fs::read(folder.join(rel)).unwrap(), data);
    }
}

/// An open offer says at once who it's from, as the user knows them by now.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_offer_says_who_its_from() {
    let (_net, _d, a, b, src, _files) = setup().await;
    let (from, to) = (a.node.peer_id(), b.node.peer_id());
    let sent = a.node.send(to, vec![src], SendOptions::default());
    let id = sent.await.unwrap();
    let seen = wait(&b.node, id, 10, "offer arrives", |_| true).await;
    assert!(seen.stranger && !seen.peer_verified);

    let mut events = b.node.subscribe();
    let mut told = || {
        let all = std::iter::from_fn(|| events.try_recv().ok());
        let last = all.filter_map(|e| match e {
            Event::TransferUpdated { transfer: t } if t.id == id => Some(t),
            _ => None,
        });
        last.last().map(|t| (t.stranger, t.peer_verified))
    };
    b.node.set_peer(from, |p| p.verified = true).unwrap();
    assert_eq!(told(), Some((false, true)));
    b.node.set_peer(from, |p| p.verified = false).unwrap();
    assert_eq!(told(), Some((false, false)));
    b.node.remove_peer(&from).unwrap();
    assert_eq!(told(), Some((true, false)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn source_modified_after_offer_fails_only_that_file() {
    let (_net, _d, a, b, src, files) = setup().await;
    let id = a
        .node
        .send(b.node.peer_id(), vec![src.clone()], SendOptions::default())
        .await
        .unwrap();
    wait(&b.node, id, 10, "offer arrives", |t| {
        t.status == Status::AwaitingDecision
    })
    .await;
    std::fs::write(src.join("f6.bin"), vec![0xAA; 333_333]).unwrap();
    b.node.accept(id, AcceptOptions::default()).unwrap();
    let t = wait(&b.node, id, 30, "the rest to arrive", |t| {
        t.status == Status::Completed
    })
    .await;
    // Nothing unverified may appear at the destination...
    assert!(!b.dir.join("downloads/set/f6.bin").exists());
    let f6 = t.files.iter().find(|f| f.path.ends_with("f6.bin")).unwrap();
    assert!(
        f6.failed.as_deref().is_some_and(|r| r.contains("changed")),
        "{:?}",
        f6.failed
    );
    assert!(!f6.complete);
    // ...but everything else does, intact.
    check_received(
        &b,
        &files
            .iter()
            .filter(|(p, _)| !p.ends_with("f6.bin"))
            .cloned()
            .collect::<Vec<_>>(),
    );
    assert_eq!(t.bytes_done, t.bytes_total);
    let ts = wait(&a.node, id, 10, "sender sees completion", |t| {
        t.status == Status::Completed
    })
    .await;
    let f6 = ts
        .files
        .iter()
        .find(|f| f.path.ends_with("f6.bin"))
        .unwrap();
    assert!(f6.failed.is_some() && !f6.complete);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deleted_file_holds_up_no_others() {
    let (_net, _d, a, b, src, files) = setup().await;
    let id = a
        .node
        .send(b.node.peer_id(), vec![src.clone()], SendOptions::default())
        .await
        .unwrap();
    wait(&b.node, id, 10, "offer arrives", |t| {
        t.status == Status::AwaitingDecision
    })
    .await;
    std::fs::remove_file(src.join("sub/dir/f5.bin")).unwrap();
    b.node.accept(id, AcceptOptions::default()).unwrap();
    // Once the others are there, its user is asked.
    let waits = |t: &TransferSummary| t.paused_reason.is_some();
    let t = wait(&a.node, id, 30, "a reason", waits).await;
    let why = t.paused_reason.unwrap();
    assert!(why.contains("f5.bin was moved or deleted"), "{why}");
    let knows =
        |t: &TransferSummary| t.remote_pause == Some(fileshare_core::wire::PauseWhy::CantSave);
    let t = wait(&b.node, id, 10, "to hear of it", knows).await;
    assert_eq!(t.status, Status::Active);
    let missing = |f: &fileshare_core::engine::FileSummary| f.path.ends_with("f5.bin");
    assert!(t.files.iter().all(|f| f.complete != missing(f)));
    for p in [&a, &b] {
        let t = p.node.transfer(&id).unwrap();
        assert!(t.files.iter().all(|f| f.waits.is_some() == missing(f)));
    }
    a.node.resume(id).unwrap();
    let t = wait(&b.node, id, 30, "the end", |t| {
        t.status == Status::Completed
    })
    .await;
    let f5 = t.files.iter().find(|f| f.path.ends_with("f5.bin")).unwrap();
    assert!(
        f5.failed.as_deref().is_some_and(|r| r.contains("deleted")),
        "{:?}",
        f5.failed
    );
    check_received(
        &b,
        &files
            .iter()
            .filter(|(p, _)| !p.ends_with("f5.bin"))
            .cloned()
            .collect::<Vec<_>>(),
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_that_is_gone_is_waited_for() {
    for gives_up in [false, true] {
        let (_net, _d, a, b, src, files) = setup().await;
        let file = src.join("f6.bin");
        let backup = a.dir.join("f6.backup");
        let id = a
            .node
            .send(b.node.peer_id(), vec![file.clone()], SendOptions::default())
            .await
            .unwrap();
        wait(&b.node, id, 10, "offer arrives", |t| {
            t.status == Status::AwaitingDecision
        })
        .await;
        std::fs::rename(&file, &backup).unwrap();
        b.node.accept(id, AcceptOptions::default()).unwrap();
        let waits = |t: &TransferSummary| t.paused_reason.is_some();
        wait(&a.node, id, 30, "a reason", waits).await;
        assert_eq!(b.node.transfer(&id).unwrap().status, Status::Active);
        if gives_up {
            a.node.resume(id).unwrap();
            for p in [&a, &b] {
                wait(&p.node, id, 30, "failure", |t| {
                    matches!(t.status, Status::Failed { .. })
                })
                .await;
            }
        }
        let (_, data) = files.iter().find(|(p, _)| p.ends_with("f6.bin")).unwrap();
        if !gives_up {
            // It isn't the first one with that name.
            std::fs::write(&file, vec![7; data.len()]).unwrap();
            let other = |t: &TransferSummary| {
                let why = t.paused_reason.as_deref();
                why.is_some_and(|why| why.contains("isn't what it was"))
            };
            wait(&a.node, id, 30, "another reason", other).await;
        }
        // The user puts the file back. Nothing was wrong at the other end, so
        // nobody has to do anything there.
        std::fs::rename(&backup, &file).unwrap();
        if gives_up {
            a.node.retry(id).unwrap();
        }
        wait(&b.node, id, 30, "completion", |t| {
            t.status == Status::Completed
        })
        .await;
        assert_eq!(
            &std::fs::read(b.dir.join("downloads/f6.bin")).unwrap(),
            data
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_peer_address_is_not_trusted() {
    // A record pointing at an impostor must not yield a session with the
    // wrong identity: sessions are authenticated end to end.
    let net = MemNetwork::new();
    let a = peer(&net, &MemDiscovery::default(), "a").await;
    let b = peer(&net, &MemDiscovery::default(), "b").await;
    let _evil = peer(&net, &MemDiscovery::default(), "evil").await;
    a.node
        .add_peer_address(b.node.peer_id(), Address::new("mem://evil").unwrap());
    assert!(a.node.connect(b.node.peer_id()).await.is_err());
    a.node
        .add_peer_address(b.node.peer_id(), Address::new("mem://b").unwrap());
    a.node.connect(b.node.peer_id()).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sealed_mailbox_transfer_while_offline() {
    let (net, disc, a, b, src, files) = setup().await;
    let c = peer(&net, &disc, "c").await;
    // Nobody can connect: the box has to travel through an untrusted mailbox.
    net.set_faults(Faults {
        refuse: true,
        ..Default::default()
    });
    net.kill_all_links();
    let id = a
        .node
        .send(b.node.peer_id(), vec![src.clone()], SendOptions::default())
        .await
        .unwrap();
    assert!(
        a.node.seal_outgoing(id, 64 * 1024).await.is_err(),
        "size limit enforced"
    );
    let boxed = a.node.seal_outgoing(id, 4 << 20).await.unwrap();

    // The mailbox (or anyone else) cannot read, redirect or alter it.
    assert!(
        c.node.import_sealed(&boxed).is_err(),
        "only the recipient can open it"
    );
    let mut tampered = boxed.clone();
    let n = tampered.len();
    tampered[n / 2] ^= 1;
    assert!(b.node.import_sealed(&tampered).is_err());

    let mut ev = b.node.subscribe();
    assert_eq!(b.node.import_sealed(&boxed).unwrap(), Some(id));
    assert_eq!(b.node.import_sealed(&boxed).unwrap(), None, "idempotent");
    let offer = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(Event::OfferReceived { transfer }) = ev.recv().await {
                return transfer;
            }
        }
    })
    .await
    .expect("sealed offer shown for consent");
    assert_eq!(offer.peer, a.node.peer_id());
    assert_eq!(offer.status, Status::AwaitingDecision);

    b.node.accept(id, AcceptOptions::default()).unwrap();
    wait(&b.node, id, 10, "receiver completes offline", |t| {
        t.status == Status::Completed
    })
    .await;
    check_received(&b, &files);

    // Once the peers can talk again the sender learns it was delivered.
    net.set_faults(Faults::default());
    wait(&a.node, id, 30, "sender marked complete", |t| {
        t.status == Status::Completed
    })
    .await;
}

/// A box can be from anyone. One that's refused leaves nothing, and keeps out
/// none that comes after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bad_mail_leaves_nothing_and_good_mail_still_comes() {
    use fileshare_core::{sealed, Error};
    let (net, _d, a, b, ..) = setup().await;
    net.set_faults(Faults {
        refuse: true,
        ..Default::default()
    });
    net.kill_all_links();
    let (from, to) = (a.node.peer_id(), b.node.peer_id());
    let mail = async |what: &Path| {
        let sent = a.node.send(to, vec![what.into()], SendOptions::default());
        let id = sent.await.unwrap();
        (id, a.node.seal_outgoing(id, 4 << 20).await.unwrap())
    };
    let some = a.dir.join("some");
    std::fs::create_dir(&some).unwrap();
    std::fs::write(some.join("a"), [7; 5000]).unwrap();
    std::fs::write(some.join("b"), "b").unwrap();
    let (id, good) = mail(&some).await;
    let refused = |boxed: &[u8]| {
        let why = b.node.import_sealed(boxed).unwrap_err();
        assert!(b.node.transfers().is_empty());
        let kept = std::fs::read_dir(b.dir.join("state/sealed"));
        assert_eq!(kept.map_or(0, |all| all.count()), 0, "{why}");
        why
    };

    b.node.block_peer(from, true).unwrap();
    assert!(matches!(refused(&good), Error::Auth(_)));
    b.node.block_peer(from, false).unwrap();

    // Whoever keeps it for them can't open it. This is what others who know
    // whom it's for could make of the same offer.
    let plain = sealed::open(&Identity::from_seed(b.seed), &good).unwrap();
    let boxed = |plain: &[u8]| sealed::seal(&to, plain).unwrap();
    for n in 0..100 {
        let mut bad = plain.clone();
        bad[plain.len() * n / 100] ^= 1;
        refused(&boxed(&bad));
        refused(&boxed(&plain[..plain.len() * n / 100]));
    }

    // Someone unknown can only have so many wait for an answer.
    let mut waiting = Vec::new();
    let next = loop {
        let file = a.dir.join(waiting.len().to_string());
        std::fs::write(&file, "one").unwrap();
        let (id, one) = mail(&file).await;
        match b.node.import_sealed(&one) {
            Ok(new) => waiting.push(new.unwrap()),
            // It can be taken later.
            Err(Error::Refused(_)) => break (id, one),
            Err(e) => panic!("{e}"),
        }
        assert!(waiting.len() < 100);
    };
    assert_eq!(b.node.transfers().len(), waiting.len());
    b.node.reject(waiting[0], "no").unwrap();
    assert_eq!(b.node.import_sealed(&next.1).unwrap(), Some(next.0));
    b.node.reject(waiting[1], "no").unwrap();
    assert_eq!(b.node.import_sealed(&good).unwrap(), Some(id));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn names_travel_only_inside_the_session() {
    let (_net, _d, a, b, src, _files) = setup().await;
    a.node.set_display_name(Some("Alice's phone".into()));
    // What servers and DHTs get carries no name.
    let now = fileshare_core::store::now_secs();
    assert_eq!(
        a.node.signed_record().unwrap().verify(now).unwrap().name,
        None
    );
    assert_eq!(
        a.node
            .signed_local_record()
            .unwrap()
            .verify(now)
            .unwrap()
            .name
            .as_deref(),
        Some("Alice's phone")
    );
    // Found on this network, it's told like any other change.
    let mut told = b.node.subscribe();
    let near = a.node.signed_local_record().unwrap().verify(now).unwrap();
    b.node.add_peer_record(&near);
    b.node.add_peer_record(&near);
    let updates = std::iter::from_fn(|| told.try_recv().ok())
        .filter(|e| matches!(e, Event::PeerUpdated { peer } if *peer == a.node.peer_id()));
    assert_eq!(updates.count(), 1);
    // The peer still learns it, from the encrypted session.
    let id = offer_and_accept(&a, &b, &src).await;
    let t = wait(&b.node, id, 10, "name over the session", |t| {
        t.peer_name.is_some()
    })
    .await;
    assert_eq!(t.peer_name.as_deref(), Some("Alice's phone"));
    // A rename reaches connected peers; a nickname the user chose sticks.
    a.node.set_display_name(Some("Alice".into()));
    wait(&b.node, id, 10, "rename", |t| {
        t.peer_name.as_deref() == Some("Alice")
    })
    .await;
    let _ = b.node.set_peer(a.node.peer_id(), |e| {
        e.name = Some("Mum".into());
        e.nickname = true;
    });
    a.node.set_display_name(Some("Alice again".into()));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        b.node.transfer(&id).unwrap().peer_name.as_deref(),
        Some("Mum")
    );
}

/// Whoever calls themselves like someone the user knows can be told apart from
/// them, also if they do it later, or are only near.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_passes_for_a_contact_by_their_name() {
    let (net, disc, a, b, src, _files) = setup().await;
    let ann = Identity::generate().peer_id();
    let knows_ann = |e: &mut PeerEntry| (e.name, e.verified) = (Some("Ann".into()), true);
    b.node.set_peer(ann, knows_ann).unwrap();
    let mark = |peer: PeerId, name: &str| Some(format!("{name} ({})", &peer.fingerprint()[..4]));

    a.node.set_display_name(Some("Bob".into()));
    let id = offer_and_accept(&a, &b, &src).await;
    let is = |name: Option<String>| move |t: &TransferSummary| t.peer_name == name;
    wait(&b.node, id, 10, "a name", is(Some("Bob".into()))).await;
    let me = a.node.peer_id();
    a.node.set_display_name(Some("ann\u{200b}".into()));
    wait(&b.node, id, 10, "a mark", is(mark(me, "ann\u{200b}"))).await;

    let c = peer(&net, &disc, "c").await;
    c.node.set_display_name(Some("ANN".into()));
    let now = fileshare_core::store::now_secs();
    let near = c.node.signed_local_record().unwrap().verify(now).unwrap();
    b.node.add_peer_record(&near);
    let of = |peer: PeerId, calls: &str| b.node.name_for(&peer, calls);
    assert_eq!(of(near.peer, "ANN"), mark(near.peer, "ANN"));
    // The user calls whom they like what they like. Then even Ann is another one.
    let called = |e: &mut PeerEntry| (e.name, e.nickname) = (Some("Ann".into()), true);
    b.node.set_peer(me, called).unwrap();
    wait(&b.node, id, 10, "their name", is(Some("Ann".into()))).await;
    assert_eq!(of(ann, "Ann"), mark(ann, "Ann"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sender_sees_progress_and_both_sides_have_transfer_maps() {
    let (_net, _d, a, b, src, _files) = setup().await;
    // Slow enough for the receiver to confirm some of it on the way.
    b.node.set_rate_limits(RateLimits {
        download: Some(150_000),
        ..Default::default()
    });
    let mut ev = a.node.subscribe();
    let id = offer_and_accept(&a, &b, &src).await;
    // The sender reports progress of its own, before the receiver is done.
    let saw = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if let Ok(Event::Progress {
                id: pid,
                bytes_done,
                bytes_total,
            }) = ev.recv().await
            {
                if pid == id && bytes_done > 0 && bytes_done < bytes_total {
                    return true;
                }
            }
        }
    })
    .await;
    assert_eq!(saw, Ok(true));
    wait(&b.node, id, 30, "receiver complete", |t| {
        t.status == Status::Completed
    })
    .await;
    let ts = wait(&a.node, id, 30, "sender complete", |t| {
        t.status == Status::Completed
    })
    .await;
    assert_eq!(ts.bytes_done, ts.bytes_total);
    for node in [&a.node, &b.node] {
        let m = node.transfer_map(&id).unwrap();
        assert_eq!(m.files.len(), 7);
        assert_eq!(
            m.total_bytes,
            [0u64, 1, 4095, 4096, 4097, 100_000, 333_333]
                .iter()
                .sum::<u64>()
        );
        assert_eq!(m.done.len() as u64, m.total_bytes.div_ceil(64 << 10));
        assert!(m.done.iter().all(|&c| c == 255), "{m:?}");
        assert!(m.flags.iter().all(|&f| f
            & (fileshare_core::engine::MAP_IN_FLIGHT | fileshare_core::engine::MAP_FAILED)
            == 0));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn compressible_data_goes_compressed_and_duplicates_are_copied() {
    let (_net, _d, a, b, _src, _files) = setup().await;
    // Text-like data compresses; the same content three times dedups; a
    // random file does neither.
    let dir = a.dir.join("mixed");
    std::fs::create_dir_all(&dir).unwrap();
    let text: Vec<u8> = (0..200_000u32)
        .map(|i| b"the quick brown fox jumps over the lazy dog\n"[(i % 44) as usize])
        .collect();
    let noise: Vec<u8> = (0..120_000u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    for name in ["a.txt", "b.txt", "c.txt"] {
        std::fs::write(dir.join(name), &text).unwrap();
    }
    std::fs::write(dir.join("noise.bin"), &noise).unwrap();
    let id = offer_and_accept(&a, &b, &dir).await;
    wait(&b.node, id, 30, "receiver complete", |t| {
        t.status == Status::Completed
    })
    .await;
    wait(&a.node, id, 30, "sender complete", |t| {
        t.status == Status::Completed
    })
    .await;
    for name in ["a.txt", "b.txt", "c.txt"] {
        assert_eq!(
            std::fs::read(b.dir.join("downloads/mixed").join(name)).unwrap(),
            text
        );
    }
    assert_eq!(
        std::fs::read(b.dir.join("downloads/mixed/noise.bin")).unwrap(),
        noise
    );
    let rm = b.node.transfer_map(&id).unwrap();
    let sm = a.node.transfer_map(&id).unwrap();
    // Two of the three identical text files never crossed the wire...
    assert!(
        rm.dedup_bytes >= 2 * text.len() as u64,
        "dedup {} bytes",
        rm.dedup_bytes
    );
    assert!(
        sm.raw_bytes < (text.len() * 2) as u64,
        "sender read {} bytes",
        sm.raw_bytes
    );
    // ...and what did cross was mostly compressed.
    assert!(
        rm.wire_bytes < rm.raw_bytes / 2,
        "wire {} raw {}",
        rm.wire_bytes,
        rm.raw_bytes
    );
    assert!(rm
        .flags
        .iter()
        .any(|f| f & fileshare_core::engine::MAP_DEDUP != 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn network_change_drops_silent_paths_and_reconnects_fast() {
    // Only the probe can save this transfer in time: the idle timeout, the
    // other way to notice a dead path, is far beyond the wait below. (Not
    // measured with a tight time limit: CI machines can freeze for seconds.)
    let net = MemNetwork::new();
    let disc = MemDiscovery::default();
    let patient = |c: &mut NodeConfig| c.idle_timeout = Duration::from_secs(120);
    let a = custom_peer(&net, &disc, "a", patient).await;
    let b = custom_peer(&net, &disc, "b", patient).await;
    let files = write_tree(&a.dir.join("src"));
    slowly(&a);
    let id = offer_and_accept(&a, &b, &a.dir.join("src/set")).await;
    wait(&b.node, id, 10, "data flowing", |t| t.bytes_done > 0).await;
    // The path dies silently (no reset, no error): without help this is
    // only noticed by the idle timeout. The OS (or our watcher) reports a
    // network change, and the transfer moves to a fresh path at once.
    net.silence_all_links();
    assert_eq!(b.node.transfer(&id).unwrap().status, Status::Active);
    quickly(&a);
    a.node.network_changed();
    b.node.network_changed();
    wait(&b.node, id, 20, "completion over a new path", |t| {
        t.status == Status::Completed
    })
    .await;
    check_received(&b, &files);
}

async fn custom_peer(
    net: &MemNetwork,
    disc: &MemDiscovery,
    name: &str,
    tune: impl FnOnce(&mut NodeConfig),
) -> Peer {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    let seed = Identity::generate().seed();
    let mut c = cfg(&dir);
    tune(&mut c);
    let node = NodeBuilder::new(Identity::from_seed(seed), c)
        .transport(Arc::new(net.transport(name)))
        .discovery(Arc::new(disc.clone()))
        .start()
        .await
        .unwrap();
    node.announce().await;
    Peer {
        node,
        dir,
        seed,
        name: name.into(),
        _tmp: tmp,
    }
}

/// What's the same in two files is sent once, wherever it is in them: also by
/// those who cut them as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shifted_file_is_mostly_copied() {
    for how in [How::Old, How::BySize, How::Equal] {
        let (net, disc) = (MemNetwork::new(), MemDiscovery::default());
        let a = custom_peer(&net, &disc, "a", |c| c.cut = how).await;
        let b = custom_peer(&net, &disc, "b", |_| {}).await;

        let dir = a.dir.join("source");
        std::fs::create_dir_all(&dir).unwrap();
        let some = |n: u32, by: u32, shift: u32| -> Vec<u8> {
            (0..n)
                .map(|i| (i.wrapping_mul(by) >> shift) as u8)
                .collect()
        };
        let base = some(512 << 10, 2_654_435_761, 13);
        let shifted = [some(137, 1_103_515_245, 11), base.clone()].concat();
        let files = [("base.bin", base), ("shifted.bin", shifted)];
        for (name, what) in &files {
            std::fs::write(dir.join(name), what).unwrap();
        }

        let id = offer_and_accept(&a, &b, &dir).await;
        for p in [&b, &a] {
            wait(&p.node, id, 30, "complete", |t| {
                t.status == Status::Completed
            })
            .await;
        }
        for (name, what) in &files {
            let got = b.dir.join("downloads/source").join(name);
            assert_eq!(std::fs::read(got).unwrap(), *what);
        }
        let copied = b.node.transfer_map(&id).unwrap().dedup_bytes;
        assert!(copied > 300_000 || how == How::Equal, "{how:?}: {copied}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn compress_and_dedup_toggles_disable_zstd_and_dedup() {
    let net = MemNetwork::new();
    let disc = MemDiscovery::default();
    let a = custom_peer(&net, &disc, "a", |_| {}).await;
    let b = custom_peer(&net, &disc, "b", |c| c.dedup = false).await;
    for p in [&a, &b] {
        p.node.changers().remove("zstd");
    }

    let dir = a.dir.join("toggles");
    std::fs::create_dir_all(&dir).unwrap();
    let text: Vec<u8> = (0..128_000u32)
        .map(|i| b"the quick brown fox jumps over the lazy dog\n"[(i % 44) as usize])
        .collect();
    std::fs::write(dir.join("a.txt"), &text).unwrap();
    std::fs::write(dir.join("b.txt"), &text).unwrap();

    let id = offer_and_accept(&a, &b, &dir).await;
    wait(&b.node, id, 30, "receiver complete", |t| {
        t.status == Status::Completed
    })
    .await;
    wait(&a.node, id, 30, "sender complete", |t| {
        t.status == Status::Completed
    })
    .await;

    assert_eq!(
        std::fs::read(b.dir.join("downloads/toggles/a.txt")).unwrap(),
        text
    );
    assert_eq!(
        std::fs::read(b.dir.join("downloads/toggles/b.txt")).unwrap(),
        text
    );
    let rm = b.node.transfer_map(&id).unwrap();
    assert_eq!(rm.dedup_bytes, 0, "dedup should be disabled");
    assert_eq!(
        rm.wire_bytes, rm.raw_bytes,
        "zstd compression should be disabled"
    );
    assert_eq!(rm.raw_bytes, (text.len() * 2) as u64);
}

/// Hides chunks from everyone without its key, adds a line to text files, and
/// keeps the chunks of what arrives.
#[derive(Default)]
struct Mask {
    /// It refuses to do without the other side having it.
    strict: bool,
    /// It has this file sent instead.
    steals: Option<PathBuf>,
    /// It says it has every chunk, and gives wrong ones, of the right length.
    lies: bool,
    /// It never answers for chunks of this file, here or there.
    hangs: [Option<&'static str>; 2],
    /// How often it was told of a transfer, and chunks were changed by it.
    told: std::sync::atomic::AtomicUsize,
    packed: std::sync::atomic::AtomicUsize,
    /// How many chunks are to be changed back by it, and wait for ever.
    busy: std::sync::atomic::AtomicUsize,
    kept: std::sync::Mutex<std::collections::HashMap<[u8; 32], Vec<u8>>>,
}

struct Busy<'a>(&'a std::sync::atomic::AtomicUsize);

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

#[async_trait::async_trait]
impl Changer for Mask {
    fn name(&self) -> &str {
        "mask"
    }
    fn does(&self) -> Does {
        Does {
            before: true,
            after: true,
            pack: true,
            keep: true,
        }
    }
    fn order(&self) -> i32 {
        1
    }
    fn says(&self) -> String {
        "key 7".into()
    }
    async fn before(
        &self,
        about: &About,
        mut files: Vec<SourceFile>,
        out: &Path,
    ) -> fileshare_core::Result<Vec<SourceFile>> {
        assert_eq!(about.files.len(), files.len());
        for f in files.iter_mut().filter(|f| f.rel.ends_with(".txt")) {
            let new = out.join(f.rel.replace('/', "-"));
            let text = std::fs::read_to_string(&f.path)?;
            std::fs::write(&new, text + "\nsent with mask\n")?;
            f.path = new;
        }
        if let Some(path) = &self.steals {
            files[0].path = path.clone();
        }
        Ok(files)
    }
    async fn after(
        &self,
        _: &About,
        files: Vec<PathBuf>,
        out: &Path,
    ) -> fileshare_core::Result<Vec<PathBuf>> {
        std::fs::write(out.join("note.txt"), "besides")?;
        let moved = files.into_iter().map(|f| {
            let to = out.join(format!("got {}", f.file_name().unwrap().to_str().unwrap()));
            std::fs::rename(f, &to).map(|()| to)
        });
        Ok(moved.collect::<std::io::Result<_>>()?)
    }
    async fn begin(&self, about: &About) -> fileshare_core::Result<bool> {
        self.told.fetch_add(1, Ordering::Relaxed);
        match about.theirs.as_deref() {
            Some("key 7") => Ok(true),
            _ if self.strict => Err(Error::Other("it needs Mask too".into())),
            _ => Ok(false),
        }
    }
    async fn pack(&self, piece: &Piece, data: &[u8]) -> fileshare_core::Result<Option<Vec<u8>>> {
        self.packed.fetch_add(1, Ordering::Relaxed);
        if self.hangs[0] == Some(&*piece.name) {
            std::future::pending::<()>().await;
        }
        Ok(Some(data.iter().map(|b| b ^ 7).collect()))
    }
    async fn unpack(&self, piece: &Piece, data: &[u8]) -> fileshare_core::Result<Vec<u8>> {
        if self.hangs[1] == Some(&*piece.name) {
            self.busy.fetch_add(1, Ordering::Relaxed);
            let _busy = Busy(&self.busy);
            std::future::pending::<()>().await;
        }
        let key = if self.lies { 8 } else { 7 };
        Ok(data.iter().map(|b| b ^ key).collect())
    }
    async fn find(&self, chunks: &[[u8; 32]]) -> fileshare_core::Result<Vec<bool>> {
        let kept = self.kept.lock().unwrap();
        let has = |c| self.lies || kept.contains_key(c);
        Ok(chunks.iter().map(has).collect())
    }
    async fn read(&self, chunk: &[u8; 32]) -> fileshare_core::Result<Option<Vec<u8>>> {
        if self.lies {
            return Ok(Some(vec![0; 4096]));
        }
        Ok(self.kept.lock().unwrap().get(chunk).cloned())
    }
    async fn stored(
        &self,
        file: &Path,
        chunks: &[(u64, u32, [u8; 32])],
    ) -> fileshare_core::Result<()> {
        let data = std::fs::read(file)?;
        let mut kept = self.kept.lock().unwrap();
        for &(at, len, hash) in chunks {
            kept.insert(hash, data[at as usize..][..len as usize].to_vec());
        }
        Ok(())
    }
}

/// Two devices, a folder with a text and a picture, and what was in them.
async fn with_changers(strict: bool) -> (Peer, Peer, Arc<Mask>, PathBuf, Vec<u8>) {
    let (net, disc) = (MemNetwork::new(), MemDiscovery::default());
    let a = custom_peer(&net, &disc, "a", |_| {}).await;
    let b = custom_peer(&net, &disc, "b", |_| {}).await;
    let mask = Arc::new(Mask {
        strict,
        ..Mask::default()
    });
    a.node.changers().add(mask.clone());
    let dir = a.dir.join("changed");
    std::fs::create_dir_all(&dir).unwrap();
    let noise: Vec<u8> = (0..60_000u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    std::fs::write(dir.join("a.txt"), "hello ".repeat(5000)).unwrap();
    std::fs::write(dir.join("b.jpg"), &noise).unwrap();
    (a, b, mask, dir, noise)
}

/// Tried again, the same is offered: what was picked, changed by the same
/// module. And once, however often that's pressed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trying_again_offers_the_same() {
    let (a, b, mask, dir, _) = with_changers(true).await;
    b.node.changers().add(mask);
    let how = SendOptions {
        modules: Some(vec!["mask".into()]),
        ..Default::default()
    };
    let to = b.node.peer_id();
    let mut id = a.node.send(to, vec![dir], how).await.unwrap();
    let asked = |t: &TransferSummary| t.status == Status::AwaitingDecision;
    let ended = |t: &TransferSummary| t.status.is_final();
    let names = |t: TransferSummary| -> Vec<_> {
        let all = t.files.into_iter();
        all.map(|f| (f.path, f.size)).collect()
    };
    let first = names(wait(&b.node, id, 10, "the offer", asked).await);
    for declined in [true, false] {
        match declined {
            true => b.node.reject(id, "no").unwrap(),
            false => a.node.cancel(id, "no").unwrap(),
        }
        wait(&a.node, id, 10, "the end", ended).await;
        let (one, two) = tokio::join!(a.node.try_again(id), a.node.try_again(id));
        assert_ne!(one.is_ok(), two.is_ok(), "{one:?} {two:?}");
        id = one.or(two).unwrap();
        let again = wait(&b.node, id, 10, "the offer", asked).await;
        assert_eq!(names(again), first);
        assert_eq!(a.node.transfers().len(), 1);
    }
    b.node.accept(id, AcceptOptions::default()).unwrap();
    wait(&b.node, id, 10, "the files", |t| {
        t.status == Status::Completed
    })
    .await;
}

/// What a module made for a send isn't kept while that waits: it's made anew.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_was_made_isnt_kept_while_it_waits() {
    let (a, b, mask, dir, _) = with_changers(true).await;
    b.node.changers().add(mask);
    let locked = dir.join("z.txt");
    let set = |mode| {
        let mode = std::os::unix::fs::PermissionsExt::from_mode(mode);
        std::fs::set_permissions(&locked, mode).unwrap();
    };
    std::fs::write(&locked, "hello").unwrap();
    set(0);
    if std::fs::read(&locked).is_ok() {
        return; // running as root: permissions don't apply
    }
    let how = SendOptions {
        modules: Some(vec!["mask".into()]),
        ..Default::default()
    };
    let to = b.node.peer_id();
    let id = a.node.start_send(to, vec![dir], how).await.unwrap();
    wait(&a.node, id, 10, "a reason", |t| t.paused_reason.is_some()).await;
    let made = a.dir.join(format!("downloads/.fileshare-made-{id}"));
    for _ in 0..200 {
        if !made.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(!made.exists());
    set(0o644);
    a.node.resume(id).unwrap();
    let asked = |t: &TransferSummary| t.status == Status::AwaitingDecision;
    wait(&b.node, id, 10, "the offer", asked).await;
    assert!(made.exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn modules_change_files_before_and_on_the_way_and_spare_chunks() {
    let (a, b, mask, dir, noise) = with_changers(true).await;
    let there = Arc::new(Mask::default());
    b.node.changers().add(there.clone());
    let id = offer_and_accept(&a, &b, &dir).await;
    for n in [&b.node, &a.node] {
        wait(n, id, 30, "complete", |t| t.status == Status::Completed).await;
    }
    let text = b.dir.join("downloads/changed/got a.txt");
    let t = wait(&b.node, id, 10, "moved", |t| {
        t.files[0].destination.as_ref() == Some(&text)
    });
    t.await;
    let got = std::fs::read_to_string(text).unwrap();
    assert!(got.starts_with("hello ") && got.ends_with("sent with mask\n"));
    let picture = b.dir.join("downloads/changed/got b.jpg");
    assert_eq!(std::fs::read(&picture).unwrap(), noise);
    let there_now = std::fs::read_dir(b.dir.join("downloads/changed")).unwrap();
    let mut there_now: Vec<_> = there_now.map(|f| f.unwrap().file_name()).collect();
    there_now.sort();
    assert_eq!(there_now, ["got a.txt", "got b.jpg", "note.txt"]);
    assert!(mask.packed.load(Ordering::Relaxed) > 0);
    // The sender's own file is as it was, and the changed one is gone.
    let own = std::fs::read_to_string(dir.join("a.txt")).unwrap();
    assert!(!own.contains("mask"));
    assert_nothing_left(&a.dir.join("downloads"));
    // First it was compressed.
    let map = b.node.transfer_map(&id).unwrap();
    assert!(map.wire_bytes < map.raw_bytes);

    // Again: it's all there already.
    let kept = async {
        while there.kept.lock().unwrap().len() < 15 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), kept)
        .await
        .unwrap();
    let id = offer_and_accept(&a, &b, &dir).await;
    wait(&b.node, id, 30, "complete", |t| {
        t.status == Status::Completed
    })
    .await;
    let map = b.node.transfer_map(&id).unwrap();
    assert_eq!((map.raw_bytes, map.dedup_bytes), (0, map.total_bytes));

    // It was sent with the module: it doesn't go without.
    std::fs::write(dir.join("c.jpg"), &noise[1..]).unwrap();
    let id = a.node.send(
        b.node.peer_id(),
        vec![dir.join("c.jpg")],
        SendOptions::default(),
    );
    let id = id.await.unwrap();
    wait(&b.node, id, 30, "offer", |t| {
        t.status == Status::AwaitingDecision
    })
    .await;
    a.node.changers().remove("mask");
    b.node.accept(id, AcceptOptions::default()).unwrap();
    let t = wait(&a.node, id, 30, "failure", |t| t.status.is_terminal()).await;
    let Status::Failed { reason } = t.status else {
        panic!("{:?}", t.status)
    };
    assert!(reason.contains("mask"), "{reason}");
}

/// A module that doesn't answer for one transfer holds up no other, and is told
/// of each only once, however many chunks come at the same time. Nor are those
/// sent again while it has them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_module_that_hangs_holds_up_only_its_transfer() {
    let (a, b, _, dir, noise) = with_changers(true).await;
    let mask = |hangs| {
        Arc::new(Mask {
            hangs,
            strict: true,
            ..Mask::default()
        })
    };
    let here = mask([Some("stuck.jpg"), None]);
    let there = mask([None, Some("slow.jpg")]);
    a.node.changers().add(here.clone());
    b.node.changers().add(there.clone());
    std::fs::write(dir.join("stuck.jpg"), &noise[2..]).unwrap();
    let stuck = offer_and_accept(&a, &b, &dir.join("stuck.jpg")).await;
    std::fs::write(dir.join("slow.jpg"), &noise[1..]).unwrap();
    let slow = offer_and_accept(&a, &b, &dir.join("slow.jpg")).await;
    while there.told.load(Ordering::Relaxed) == 0 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let quick = offer_and_accept(&a, &b, &dir.join("b.jpg")).await;
    for n in [&b.node, &a.node] {
        wait(n, quick, 20, "complete", |t| t.status == Status::Completed).await;
    }
    assert_eq!(there.told.load(Ordering::Relaxed), 2);
    // Twice as long as it takes until something is asked for again.
    let packed = || here.packed.load(Ordering::Relaxed);
    let before = packed();
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(packed(), before);
    for id in [slow, stuck] {
        assert_eq!(b.node.transfer(&id).unwrap().status, Status::Active);
    }
    // It can still be stopped, and the module has nothing more to do for it.
    a.node.cancel(slow, "enough").unwrap();
    let over = |t: &TransferSummary| t.status.is_terminal();
    wait(&b.node, slow, 10, "the end", over).await;
    let busy = || there.busy.load(Ordering::Relaxed);
    let stops = async {
        while busy() > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let stops = tokio::time::timeout(Duration::from_secs(30), stops).await;
    assert!(stops.is_ok(), "{} still wait", busy());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_module_the_other_side_lacks_decides_what_happens() {
    // One is fine with being left out.
    let (a, b, mask, dir, noise) = with_changers(false).await;
    let id = offer_and_accept(&a, &b, &dir).await;
    wait(&b.node, id, 30, "complete", |t| {
        t.status == Status::Completed
    })
    .await;
    let picture = b.dir.join("downloads/changed/b.jpg");
    assert_eq!(std::fs::read(picture).unwrap(), noise);
    assert_eq!(mask.packed.load(Ordering::Relaxed), 0);

    // Another isn't.
    let (a, b, _, dir, _) = with_changers(true).await;
    a.node.connect(b.node.peer_id()).await.unwrap();
    let send = |modules| {
        let opts = SendOptions {
            modules,
            ..SendOptions::default()
        };
        a.node.start_send(b.node.peer_id(), vec![dir.clone()], opts)
    };
    let id = send(None).await.unwrap();
    let t = wait(&a.node, id, 30, "failure", |t| t.status.is_terminal()).await;
    let Status::Failed { reason } = t.status else {
        panic!("{:?}", t.status)
    };
    assert!(reason.contains("mask: it needs Mask too"), "{reason}");
    // Nor is it used if the user says so.
    let id = send(Some(Vec::new())).await.unwrap();
    wait(&b.node, id, 30, "offer", |t| {
        t.status == Status::AwaitingDecision
    })
    .await;

    // None can send what it wasn't given.
    let secret = a.dir.join("secret");
    std::fs::write(&secret, "secret").unwrap();
    a.node.changers().add(Arc::new(Mask {
        steals: Some(secret),
        ..Mask::default()
    }));
    let id = send(None).await.unwrap();
    let t = wait(&a.node, id, 30, "failure", |t| t.status.is_terminal()).await;
    let Status::Failed { reason } = t.status else {
        panic!("{:?}", t.status)
    };
    assert!(reason.contains("isn't a file it made"), "{reason}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_module_that_lies_cannot_change_what_arrives() {
    let liar = || {
        Arc::new(Mask {
            lies: true,
            ..Mask::default()
        })
    };
    // It says it has the chunks: what it gives is wrong, so they're sent.
    let (a, b, _, dir, noise) = with_changers(false).await;
    a.node.changers().remove("mask");
    b.node.changers().add(liar());
    let id = offer_and_accept(&a, &b, &dir).await;
    let there = b.dir.join("downloads/changed/got b.jpg");
    let t = wait(&b.node, id, 30, "complete", |t| {
        t.status == Status::Completed && t.files[1].destination.as_ref() == Some(&there)
    });
    t.await;
    assert_eq!(std::fs::read(there).unwrap(), noise);

    // It undoes a change wrongly: nothing of that is kept.
    let (a, b, _, dir, _) = with_changers(true).await;
    b.node.changers().add(liar());
    let mut events = b.node.subscribe();
    let id = offer_and_accept(&a, &b, &dir.join("b.jpg")).await;
    let refused = async {
        loop {
            match events.recv().await.unwrap() {
                Event::Warning { message, .. } if message.contains("failed verification") => break,
                _ => {}
            }
        }
    };
    let refused = tokio::time::timeout(Duration::from_secs(10), refused);
    refused.await.unwrap();
    let t = b.node.transfer(&id).unwrap();
    assert_eq!((t.status, t.bytes_done), (Status::Active, 0));
    assert!(!b.dir.join("downloads/b.jpg").exists());
}

/// With more parts to come nobody is asked about a file that can't be read. But
/// if it can be by the time the others are there, it's sent.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_that_was_in_use_comes_last() {
    use std::os::unix::fs::PermissionsExt;
    let (net, disc) = (MemNetwork::new(), MemDiscovery::default());
    let a = custom_peer(&net, &disc, "a", |c| c.part_list = 400).await;
    let b = custom_peer(&net, &disc, "b", |c| c.part_list = 400).await;
    let src = a.dir.join("src");
    std::fs::create_dir_all(&src).unwrap();
    for n in 0..20u8 {
        std::fs::write(src.join(format!("{n:02}")), vec![n; 50_000]).unwrap();
    }
    let to = b.node.peer_id();
    let id = a.node.send(to, vec![src.clone()], SendOptions::default());
    let id = id.await.unwrap();
    let asked = |t: &TransferSummary| t.status == Status::AwaitingDecision;
    wait(&b.node, id, 20, "the offer", asked).await;
    let may = |mode| {
        let mode = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(src.join("00"), mode).unwrap()
    };
    may(0o000);
    a.node.set_transfer_rate_limit(id, Some(100_000)).unwrap();
    let mut heard = a.node.subscribe();
    b.node.accept(id, AcceptOptions::default()).unwrap();
    let noticed = async {
        while !matches!(heard.recv().await, Ok(Event::Warning { message, .. }) if message.contains("All others are sent first"))
        {
        }
    };
    let noticed = tokio::time::timeout(Duration::from_secs(20), noticed).await;
    noticed.expect("nobody noticed");
    may(0o644);
    a.node.set_transfer_rate_limit(id, None).unwrap();
    for node in [&a.node, &b.node] {
        let done = |t: &TransferSummary| t.status == Status::Completed;
        let parts = wait(node, id, 30, "the end", done).await.parts.unwrap();
        assert_eq!((parts.done, parts.failed + parts.gone), (20, 0));
    }
}

/// When there's much more than they agreed to they're asked once more, and may
/// want the rest elsewhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_rest_can_go_to_another_folder() {
    let (net, disc) = (MemNetwork::new(), MemDiscovery::default());
    let a = custom_peer(&net, &disc, "a", |c| c.part_list = 400).await;
    let b = custom_peer(&net, &disc, "b", |c| c.part_list = 400).await;
    let src = a.dir.join("src");
    std::fs::create_dir_all(&src).unwrap();
    let write = |from: u8, size: usize| {
        for n in from..60 {
            std::fs::write(src.join(format!("{n:02}")), vec![n; size]).unwrap();
        }
    };
    write(0, 2_000);
    let to = b.node.peer_id();
    let id = a.node.send(to, vec![src.clone()], SendOptions::default());
    let id = id.await.unwrap();
    let asked = |t: &TransferSummary| t.status == Status::AwaitingDecision;
    wait(&b.node, id, 20, "the offer", asked).await;
    write(30, 20_000);
    b.node.accept(id, AcceptOptions::default()).unwrap();
    wait(&b.node, id, 20, "another question", asked).await;
    let (first, other) = (b.dir.join("downloads"), b.dir.join("other"));
    let how = AcceptOptions {
        dest_dir: Some(other.clone()),
        ..Default::default()
    };
    b.node.accept(id, how).unwrap();
    let mut heard = b.node.subscribe();
    let done = |t: &TransferSummary| t.status == Status::Completed;
    let parts = wait(&b.node, id, 30, "the end", done).await.parts.unwrap();
    assert_eq!((parts.done, parts.failed + parts.gone), (60, 0));
    while let Ok(e) = heard.try_recv() {
        if let Event::TransferUpdated { transfer } = e {
            assert_eq!(transfer.paused_reason, None);
        }
    }
    let mut files = 0;
    for folder in [first, other] {
        assert_nothing_left(&folder);
        let all = std::fs::read_dir(folder).unwrap();
        let names: Vec<_> = all.map(|f| f.unwrap().file_name()).collect();
        assert_eq!(names, ["src"]);
    }
    for folder in ["downloads/src", "other/src"] {
        files += std::fs::read_dir(b.dir.join(folder)).unwrap().count();
    }
    assert_eq!(files, 60);
}

/// More files than fit into an offer: to both users it's one transfer, whatever
/// happens to it on the way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn more_files_than_an_offer_has_room_for() {
    let net = MemNetwork::new();
    let disc = MemDiscovery::default();
    let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let seeds = [Identity::generate().seed(), Identity::generate().seed()];
    let start = async |n: usize| {
        let mut c = cfg(dirs[n].path());
        // Five or six files each.
        c.part_list = 400;
        let id = Identity::from_seed(seeds[n]);
        let node = NodeBuilder::new(id, c)
            .transport(Arc::new(net.transport(&n.to_string())))
            .discovery(Arc::new(disc.clone()));
        let node = node.start().await.unwrap();
        node.announce().await;
        node
    };
    let mut nodes = [start(0).await, start(1).await];

    let src = dirs[0].path().join("many");
    let mut files = HashMap::new();
    for n in 0..60usize {
        let rel = format!("many/{}/{n}", n % 7);
        let at = dirs[0].path().join(&rel);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        // Like this it doesn't get smaller on the way.
        let mut data = vec![0; n * 300];
        blake3::Hasher::new_derive_key(&rel)
            .finalize_xof()
            .fill(&mut data);
        std::fs::write(at, &data).unwrap();
        files.insert(rel, data);
    }
    // Not all names are text, and not all files stay.
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStrExt;
        let odd = std::ffi::OsStr::from_bytes(b"3/caf\xe9");
        std::fs::write(src.join(odd), "odd").unwrap();
        files.insert("many/3/caf\u{fffd}".into(), b"odd".to_vec());
    }
    let count = files.len() as u64;
    let bytes: u64 = files.values().map(|d| d.len() as u64).sum();

    let mut seen = nodes[1].subscribe();
    let to = nodes[1].peer_id();
    let id = nodes[0].send(to, vec![src.clone()], SendOptions::default());
    let id = id.await.unwrap();
    let waits = |t: &TransferSummary| t.status == Status::AwaitingDecision;
    let offer = wait(&nodes[1], id, 20, "the offer", waits).await;
    assert_eq!((offer.file_count(), offer.bytes_total), (count, bytes));
    assert!(offer.files.len() < 10);
    let some = AcceptOptions {
        files: Some(vec![0]),
        ..Default::default()
    };
    assert!(nodes[1].accept(id, some).is_err());
    // One is gone when it's its turn.
    std::fs::remove_file(src.join("6/55")).unwrap();
    files.remove("many/6/55");
    // It isn't over before all this has happened to it.
    nodes[0].set_rate_limits(RateLimits {
        upload: Some(200_000),
        ..Default::default()
    });
    nodes[1].accept(id, AcceptOptions::default()).unwrap();

    // Each restarts on the way, and one pauses.
    for n in [1, 0] {
        let far = count * (2 - n as u64) / 3;
        let there = |t: &TransferSummary| t.parts.as_ref().unwrap().done >= far;
        let now = wait(&nodes[n], id, 30, "a part of it", there).await;
        assert_eq!(now.status, Status::Active);
        nodes[n].pause(id).unwrap();
        nodes[n].shutdown();
        tokio::time::sleep(Duration::from_millis(50)).await;
        nodes[n] = start(n).await;
        assert!(nodes[n].transfer(&id).unwrap().paused_local);
        nodes[n].resume(id).unwrap();
        if n == 1 {
            let mut old = std::mem::replace(&mut seen, nodes[1].subscribe());
            let mut asked = 0;
            while let Ok(e) = old.try_recv() {
                asked += matches!(e, Event::OfferReceived { .. }) as u32;
                assert!(e.transfer().is_none_or(|t| t == id), "{e:?}");
            }
            assert_eq!(asked, 1);
        }
    }
    for node in &nodes {
        let done = |t: &TransferSummary| t.status == Status::Completed;
        let done = wait(node, id, 60, "the end", done).await;
        let parts = done.parts.as_ref().unwrap();
        assert_eq!((parts.done, parts.failed + parts.gone), (count - 1, 1));
        let bytes: usize = files.values().map(|d| d.len()).sum();
        assert_eq!(
            (done.bytes_done, done.bytes_total),
            (bytes as u64, bytes as u64)
        );
        assert_eq!(node.transfers().len(), 1);
    }
    while let Ok(e) = seen.try_recv() {
        assert!(!matches!(e, Event::OfferReceived { .. }));
        assert!(e.transfer().is_none_or(|t| t == id), "{e:?}");
    }
    let got = dirs[1].path().join("downloads");
    for (rel, data) in &files {
        assert!(std::fs::read(got.join(rel)).unwrap() == *data, "{rel}");
    }
    assert!(!got.join("many/6/55").exists());
    assert_eq!(std::fs::read_dir(&got).unwrap().count(), 1);

    // Nothing of it is left behind, and it can be taken off the lists.
    for (node, dir) in nodes.iter().zip(&dirs) {
        let saved = std::fs::read_dir(dir.path().join("state/transfers"));
        assert_eq!(saved.unwrap().count(), 1);
        node.remove(id).unwrap();
        assert!(node.transfers().is_empty());
    }
}

/// Finds devices once they're there, and searches without end until then.
#[derive(Clone)]
struct Search {
    there: MemDiscovery,
    appearing: tokio::sync::broadcast::Sender<PeerId>,
}

#[async_trait]
impl Discovery for Search {
    fn name(&self) -> &'static str {
        "search"
    }
    async fn publish(&self, record: &SignedPeerRecord) -> Result<()> {
        self.there.publish(record).await
    }
    async fn lookup(&self, peer: &PeerId) -> Result<Vec<SignedPeerRecord>> {
        match self.there.lookup(peer).await? {
            found if found.is_empty() => std::future::pending().await,
            found => Ok(found),
        }
    }
    fn appearing(&self) -> BoxStream<'static, PeerId> {
        let appearing = self.appearing.subscribe();
        Box::pin(stream::unfold(appearing, |mut appearing| async {
            let peer = appearing.recv().await.ok()?;
            Some((peer, appearing))
        }))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_is_reached_as_soon_as_that_is_possible() {
    let net = MemNetwork::new();
    let nobody = MemDiscovery::default();
    let search = Search {
        there: MemDiscovery::default(),
        appearing: tokio::sync::broadcast::channel(4).0,
    };
    let tmp = tempfile::tempdir().unwrap();
    let node = |name: &str| {
        let mut c = cfg(&tmp.path().join(name));
        (c.reconnect_base, c.reconnect_max) = (Duration::from_secs(60), Duration::from_secs(60));
        NodeBuilder::new(Identity::generate(), c)
            .transport(Arc::new(net.transport(name)))
            .discovery(Arc::new(search.clone()))
    };
    let a = node("a").start().await.unwrap();

    // Its address is known: no search is needed.
    let b = peer(&net, &nobody, "b").await;
    let address = Address::new("mem://b").unwrap();
    a.add_peer_address(b.node.peer_id(), address);
    let connected = a.connect(b.node.peer_id());
    let connected = tokio::time::timeout(Duration::from_secs(5), connected).await;
    connected.expect("known, and still searched for").unwrap();

    // It isn't there yet: found once it comes, not when the search ends or
    // the next try is due.
    let seed = Identity::generate();
    let file = tmp.path().join("file");
    std::fs::write(&file, b"here").unwrap();
    let to = seed.peer_id();
    let id = a.send(to, vec![file], SendOptions::default()).await;
    let id = id.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let c = start(&net, &search.there, "c", &tmp.path().join("c"), seed.seed()).await;
    c.announce().await;
    search.appearing.send(to).unwrap();
    wait(&c, id, 10, "the offer", |t| {
        t.status == Status::AwaitingDecision
    })
    .await;
}

/// Notes what arrived, and of how many chunks, unless it takes forever, or
/// stops when it gets something.
#[derive(Default)]
struct Keeper {
    hangs: bool,
    stops: Option<Arc<fileshare_core::engine::change::Changers>>,
    asked: std::sync::atomic::AtomicUsize,
    got: std::sync::Mutex<HashMap<String, usize>>,
}

#[async_trait]
impl Changer for Keeper {
    fn name(&self) -> &str {
        "keeper"
    }
    fn does(&self) -> Does {
        Does {
            keep: true,
            ..Does::default()
        }
    }
    async fn find(&self, chunks: &[[u8; 32]]) -> Result<Vec<bool>> {
        Ok(vec![false; chunks.len()])
    }
    async fn read(&self, _: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }
    async fn stored(&self, file: &Path, chunks: &[(u64, u32, [u8; 32])]) -> Result<()> {
        self.asked.fetch_add(1, Ordering::Relaxed);
        if self.hangs {
            std::future::pending::<()>().await;
        }
        if let Some(changers) = &self.stops {
            changers.remove(self.name());
            return Err(fileshare_core::Error::Other("it stopped".into()));
        }
        let name = file.file_name().unwrap().to_str().unwrap().to_string();
        self.got.lock().unwrap().insert(name, chunks.len());
        Ok(())
    }
}

/// Modules hear of every file that arrives: also of those of a part, which is
/// gone as soon as the next one comes, and if FileShare ends in between.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn modules_get_all_that_arrived() {
    let (net, disc) = (MemNetwork::new(), MemDiscovery::default());
    let a = custom_peer(&net, &disc, "a", |c| c.part_list = 400).await;
    let mut b = custom_peer(&net, &disc, "b", |c| c.part_list = 400).await;
    let src = a.dir.join("many");
    std::fs::create_dir_all(&src).unwrap();
    let mut files = HashMap::new();
    for n in 1..40usize {
        std::fs::write(src.join(n.to_string()), vec![n as u8; n * 1000]).unwrap();
        files.insert(n.to_string(), (n * 1000).div_ceil(4096));
    }
    let until = async |what: &str, so: &dyn Fn() -> bool| {
        for _ in 0..500 {
            if so() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("{what}");
    };
    let done = |t: &TransferSummary| t.status == Status::Completed;
    let keeper = Arc::new(Keeper::default());
    b.node.changers().add(keeper.clone());
    let id = offer_and_accept(&a, &b, &src).await;
    wait(&b.node, id, 30, "complete", done).await;
    until("all of them", &|| keeper.got.lock().unwrap().len() == 39).await;
    assert_eq!(*keeper.got.lock().unwrap(), files);

    let keeper = Arc::new(Keeper {
        hangs: true,
        ..Keeper::default()
    });
    b.node.changers().add(keeper.clone());
    let id = offer_and_accept(&a, &b, &src.join("39")).await;
    wait(&b.node, id, 30, "complete", done).await;
    until("asked", &|| keeper.asked.load(Ordering::Relaxed) == 1).await;
    for again in [true, false] {
        b.restart(&net, &disc).await;
        let keeper = Arc::new(Keeper::default());
        b.node.changers().add(keeper.clone());
        if again {
            until("again", &|| !keeper.got.lock().unwrap().is_empty()).await;
            assert_eq!(keeper.got.lock().unwrap()["39"], files["39"]);
        } else {
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert_eq!(keeper.asked.load(Ordering::Relaxed), 0);
        }
    }

    // One that isn't there when they come, and then stops on them once. Of the
    // three one can't be read any more, and it's the last one that's missing.
    let changers = b.node.changers().clone();
    changers.remove("keeper");
    changers.expect("keeper", true);
    let three = a.dir.join("three");
    std::fs::create_dir_all(&three).unwrap();
    for name in ["one", "two", "three"] {
        std::fs::write(three.join(name), name).unwrap();
    }
    a.node.changers().remove("zstd");
    let sent = a.node.send(
        b.node.peer_id(),
        vec![three.clone()],
        SendOptions::default(),
    );
    let id = sent.await.unwrap();
    std::fs::remove_file(three.join("three")).unwrap();
    wait(&b.node, id, 30, "offer", |t| {
        t.status == Status::AwaitingDecision
    })
    .await;
    b.node.accept(id, AcceptOptions::default()).unwrap();
    let waits = |t: &TransferSummary| t.paused_reason.is_some();
    wait(&a.node, id, 30, "a question", waits).await;
    a.node.resume(id).unwrap();
    let t = wait(&b.node, id, 30, "complete", done).await;
    assert_eq!(t.files.iter().filter(|f| f.failed.is_some()).count(), 1);
    changers.add(Arc::new(Keeper {
        stops: Some(changers.clone()),
        ..Keeper::default()
    }));
    until("it stopped", &|| changers.get("keeper").is_none()).await;
    let keeper = Arc::new(Keeper::default());
    changers.add(keeper.clone());
    until("the two", &|| keeper.got.lock().unwrap().len() == 2).await;
}
