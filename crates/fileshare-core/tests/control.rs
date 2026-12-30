//! Speed limits, metered networks, file priorities, and resuming after
//! crashes that hit at awkward moments.

use fileshare_core::{
    cdc::How,
    discovery::MemDiscovery,
    engine::{
        AcceptOptions, Event, Node, NodeBuilder, NodeConfig, Ranges, Reason, SendOptions, Status,
        TransferSummary,
    },
    manifest::TransferId,
    store::{FilePriority, FsStore, PeerEntry, RateLimits},
    transport::MemNetwork,
    Identity,
};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

struct Peer {
    node: Node,
    dir: PathBuf,
    seed: [u8; 32],
    name: String,
    _tmp: tempfile::TempDir,
}

fn cfg(dir: &Path) -> NodeConfig {
    let mut c = NodeConfig::new(dir.join("state"), dir.join("downloads"));
    c.cut = How::Each(4096);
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
    c.picked = Some(dir.join("picked"));
    c
}

async fn start(
    net: &MemNetwork,
    disc: &MemDiscovery,
    name: &str,
    dir: &Path,
    seed: [u8; 32],
) -> Node {
    start_as(net, disc, name, cfg(dir), seed).await
}

async fn start_as(
    net: &MemNetwork,
    disc: &MemDiscovery,
    name: &str,
    cfg: NodeConfig,
    seed: [u8; 32],
) -> Node {
    NodeBuilder::new(Identity::from_seed(seed), cfg)
        // Random test data doesn't compress; skip trying.
        .changers(Arc::default())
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

/// Incompressible bytes, different for each `seed`.
fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// `names` with sizes under `root/set`; returns the folder and contents.
fn write_files(root: &Path, files: &[(&str, usize)]) -> (PathBuf, Vec<(String, Vec<u8>)>) {
    let dir = root.join("set");
    std::fs::create_dir_all(&dir).unwrap();
    let mut out = Vec::new();
    for (i, (name, len)) in files.iter().enumerate() {
        let data = noise(*len, i as u64 + 1);
        let at = dir.join(name);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(at, &data).unwrap();
        out.push((format!("set/{name}"), data));
    }
    (dir, out)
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
                    "timeout waiting for {what}; state: {:?} {}/{} {:?}",
                    t.status, t.bytes_done, t.bytes_total, t.waits
                );
            }
        } else if tokio::time::Instant::now() > deadline {
            panic!("timeout waiting for {what}: transfer unknown");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// What this one waits for, in words, if it's `reason`.
fn why(t: &TransferSummary, reason: Reason) -> Option<&str> {
    let mut all = t.waits.iter().filter(|w| w.mine && w.reason == reason);
    all.next().map(|w| w.text.as_str())
}

/// The same for the other side.
fn they_wait(t: &TransferSummary, reason: Reason) -> bool {
    t.waits.iter().any(|w| !w.mine && w.reason == reason)
}

fn updated(event: &Event) -> Option<&TransferSummary> {
    match event {
        Event::TransferUpdated { transfer } => Some(transfer),
        _ => None,
    }
}

fn one(file: u64) -> Ranges {
    let mut one = Ranges::default();
    one.insert(file..file + 1);
    one
}

/// Offer `src` from `a` to `b` and wait until `b` has it to decide on.
async fn offer(a: &Peer, b: &Peer, src: &Path) -> TransferId {
    let mut ev = b.node.subscribe();
    let id = a
        .node
        .send(
            b.node.peer_id(),
            vec![src.to_path_buf()],
            SendOptions::default(),
        )
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if let Ok(Event::OfferReceived { transfer }) = ev.recv().await {
                if transfer.id == id {
                    return;
                }
            }
        }
    })
    .await
    .expect("offer not received");
    id
}

fn received(b: &Peer, rel: &str) -> Option<Vec<u8>> {
    std::fs::read(b.dir.join("downloads").join(rel)).ok()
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
        let got = received(b, rel).unwrap_or_else(|| panic!("{rel} missing"));
        assert!(got == *data, "content mismatch in {rel}");
    }
}

/// Nothing named `name (1).ext` and the like: no file was fetched twice.
fn assert_no_duplicates(b: &Peer) {
    let dir = b.dir.join("downloads").join("set");
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        assert!(!n.contains(" ("), "duplicate download {n}");
    }
}

async fn setup(
    files: &[(&str, usize)],
) -> (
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
    let (src, data) = write_files(&a.dir.join("src"), files);
    (net, disc, a, b, src, data)
}

async fn timed_transfer(
    a: &Peer,
    b: &Peer,
    src: &Path,
    before_accept: impl FnOnce(TransferId),
) -> Duration {
    let id = offer(a, b, src).await;
    before_accept(id);
    let started = Instant::now();
    b.node.accept(id, AcceptOptions::default()).unwrap();
    wait(&b.node, id, 60, "receiver complete", |t| {
        t.status == Status::Completed
    })
    .await;
    started.elapsed()
}

// -- Speed limits -----------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transfer_upload_limit_paces_the_sender() {
    let (_n, _d, a, b, src, files) = setup(&[("big.bin", 450_000)]).await;
    let a_node = a.node.clone();
    // 150 kB/s with a one second burst: about 2 s for 450 kB.
    let took = timed_transfer(&a, &b, &src, move |id| {
        a_node.set_transfer_rate_limit(id, Some(150_000)).unwrap()
    })
    .await;
    check_received(&b, &files);
    assert!(
        took >= Duration::from_millis(1500),
        "limit not applied: {took:?}"
    );
    assert!(
        took <= Duration::from_secs(8),
        "far slower than the limit: {took:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_smallest_of_node_device_and_transfer_limits_wins() {
    let (_n, _d, a, b, src, files) = setup(&[("big.bin", 450_000)]).await;
    // Receiver: node 2 MB/s, this device 150 kB/s, this transfer 1 MB/s.
    b.node.set_rate_limits(RateLimits {
        upload: None,
        download: Some(2_000_000),
    });
    let _ = b.node.set_peer_rate_limits(
        a.node.peer_id(),
        RateLimits {
            upload: None,
            download: Some(150_000),
        },
    );
    let b_node = b.node.clone();
    let took = timed_transfer(&a, &b, &src, move |id| {
        b_node.set_transfer_rate_limit(id, Some(1_000_000)).unwrap()
    })
    .await;
    check_received(&b, &files);
    assert!(
        took >= Duration::from_millis(1700),
        "device limit not applied: {took:?}"
    );
    assert!(
        took <= Duration::from_secs(8),
        "far slower than the limit: {took:?}"
    );
    assert_eq!(
        b.node
            .peers()
            .iter()
            .find(|p| p.peer == Some(a.node.peer_id()))
            .unwrap()
            .limits
            .download,
        Some(150_000)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_upload_limit_applies_and_lifting_it_speeds_up() {
    let (_n, _d, a, b, src, files) = setup(&[("big.bin", 600_000)]).await;
    a.node.set_rate_limits(RateLimits {
        upload: Some(20_000),
        download: None,
    });
    let id = offer(&a, &b, &src).await;
    b.node.accept(id, AcceptOptions::default()).unwrap();
    let since = Instant::now();
    tokio::time::sleep(Duration::from_secs(2)).await;
    let came = b.node.transfer(&id).unwrap().bytes_done as f64;
    // What may go at once, and one chunk more.
    let most = (since.elapsed().as_secs_f64() + 2.0) * 20_000.0;
    assert!(came < most, "upload limit ignored: {came} bytes");
    a.node.set_rate_limits(RateLimits::default());
    wait(&b.node, id, 20, "complete once unlimited", |t| {
        t.status == Status::Completed
    })
    .await;
    check_received(&b, &files);
}

// -- Metered networks -------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn metered_network_holds_downloads_until_allowed_or_unmetered() {
    let (_n, _d, a, b, src, files) = setup(&[("one.bin", 200_000), ("two.bin", 200_000)]).await;
    b.node.set_pause_on_metered(true);
    b.node.set_metered(true);
    // So it isn't over before it's held again.
    a.node.set_rate_limits(RateLimits {
        upload: Some(20_000),
        download: None,
    });
    let id = offer(&a, &b, &src).await;
    b.node.accept(id, AcceptOptions::default()).unwrap();
    let held = wait(&b.node, id, 10, "held", |t| t.waits_for(Reason::Metered)).await;
    assert!(!held.is_paused(), "a hold is not a user pause");
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(
        b.node.transfer(&id).unwrap().bytes_done,
        0,
        "downloaded on a metered network"
    );
    // The sender is told why it stopped.
    wait(&a.node, id, 10, "sender sees why", |t| {
        they_wait(t, Reason::Metered)
    })
    .await;

    // The user lets this one transfer use mobile data.
    b.node.set_allow_metered(id, true).unwrap();
    wait(&b.node, id, 10, "progress once allowed", |t| {
        t.bytes_done > 0 && t.waits.is_empty()
    })
    .await;
    // Taking that back holds it again; Wi-Fi coming back releases it.
    b.node.set_allow_metered(id, false).unwrap();
    wait(&b.node, id, 10, "held again", |t| {
        t.waits_for(Reason::Metered)
    })
    .await;
    a.node.set_rate_limits(RateLimits::default());
    b.node.set_metered(false);
    wait(&b.node, id, 30, "complete when unmetered", |t| {
        t.status == Status::Completed
    })
    .await;
    check_received(&b, &files);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn metered_sender_stops_sending_and_a_user_pause_survives_the_release() {
    let (_n, _d, a, b, src, files) = setup(&[("big.bin", 600_000)]).await;
    a.node.set_rate_limits(RateLimits {
        upload: Some(100_000),
        download: None,
    });
    a.node.set_pause_on_metered(true);
    let id = offer(&a, &b, &src).await;
    b.node.accept(id, AcceptOptions::default()).unwrap();
    wait(&b.node, id, 10, "some progress", |t| t.bytes_done > 0).await;
    a.node.set_metered(true);
    wait(&b.node, id, 10, "receiver sees the hold", |t| {
        they_wait(t, Reason::Metered)
    })
    .await;
    let sent = || a.node.transfer_map(&id).unwrap().raw_bytes;
    let at = sent();
    tokio::time::sleep(Duration::from_millis(2500)).await;
    // What was being read just then may still go: at most what may be sent in a second.
    let more = sent() - at;
    assert!(more <= 100_000, "{more} more were sent while metered");

    // The user pauses too: leaving the metered network must not resume it.
    a.node.pause(id).unwrap();
    a.node.set_rate_limits(RateLimits::default());
    a.node.set_metered(false);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let t = a.node.transfer(&id).unwrap();
    assert!(t.is_paused() && t.waits.len() == 1);
    // ...and the other side now hears it's a user pause, not the network.
    wait(&b.node, id, 10, "receiver sees a user pause", |t| {
        they_wait(t, Reason::Paused) && !they_wait(t, Reason::Metered)
    })
    .await;
    a.node.resume(id).unwrap();
    wait(&b.node, id, 30, "complete", |t| {
        t.status == Status::Completed
    })
    .await;
    check_received(&b, &files);
}

// -- Priorities -------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn high_priority_files_finish_first_and_skipped_ones_are_not_fetched() {
    // What's known first is asked for at once, up to 4 MiB: only of more the order is visible.
    let (_n, _d, a, b, src, files) =
        setup(&[("a.bin", 150_000), ("b.bin", 5_000_000), ("c.bin", 150_000)]).await;
    a.node.set_rate_limits(RateLimits {
        upload: Some(250_000),
        download: None,
    });
    let id = offer(&a, &b, &src).await;
    let t = b.node.transfer(&id).unwrap();
    let index = |name: &str| {
        t.files
            .iter()
            .find(|f| f.path.ends_with(name))
            .unwrap()
            .index
    };
    let (ia, ib, ic) = (index("a.bin"), index("b.bin"), index("c.bin"));
    // Before anything comes.
    a.node.pause(id).unwrap();
    b.node.accept(id, AcceptOptions::default()).unwrap();
    for (file, priority) in [(ic, FilePriority::High), (ia, FilePriority::Skip)] {
        b.node.set_file_priority(id, &one(file), priority).unwrap();
    }
    a.node.resume(id).unwrap();
    let done = |t: &TransferSummary, file: u64| t.files[file as usize].bytes_done;
    let t = wait(&b.node, id, 30, "the first one", |t| done(t, ic) == 150_000);
    let other = done(&t.await, ib);
    assert!(other < 5_000_000, "high priority file must come first");
    a.node.set_rate_limits(RateLimits::default());
    let done = |t: &TransferSummary| t.status == Status::Completed;
    let done = wait(&b.node, id, 30, "the other one", done).await;
    assert!(
        received(&b, "set/a.bin").is_none(),
        "skipped file was downloaded"
    );
    check_received(&b, &files[1..]);
    let skipped = &done.files[ia as usize];
    assert_eq!(skipped.priority, FilePriority::Skip);
    assert!(!skipped.complete && skipped.failed.is_none());
    // Progress counts only what was wanted.
    assert_eq!(done.bytes_total, 5_150_000);
}

/// It waits for a file that can't be read, and that's no reason not to get another one that its user
/// wants now.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_wanted_later_comes_although_another_is_missing() {
    let sizes = [("a.bin", 9_000), ("b.bin", 9_000), ("c.bin", 9_000)];
    let (_n, _d, a, b, src, files) = setup(&sizes).await;
    let id = offer(&a, &b, &src).await;
    std::fs::remove_file(src.join("a.bin")).unwrap();
    let mut some = one(0);
    some.insert(2..3);
    let options = AcceptOptions {
        files: Some(some),
        ..AcceptOptions::default()
    };
    b.node.accept(id, options).unwrap();
    let missing = |t: &TransferSummary| why(t, Reason::Files).is_some();
    wait(&b.node, id, 20, "a.bin is missing", missing).await;
    b.node
        .set_file_priority(id, &one(1), FilePriority::Normal)
        .unwrap();
    let comes = |t: &TransferSummary| t.files[1].complete && missing(t);
    wait(&b.node, id, 20, "b.bin", comes).await;
    check_received(&b, &files[1..]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn skipping_the_last_open_file_completes_the_transfer() {
    let (_n, _d, a, b, src, files) = setup(&[("a.bin", 20_000), ("b.bin", 400_000)]).await;
    a.node.set_rate_limits(RateLimits {
        upload: Some(60_000),
        download: None,
    });
    let id = offer(&a, &b, &src).await;
    let t = b.node.transfer(&id).unwrap();
    let ib = t
        .files
        .iter()
        .find(|f| f.path.ends_with("b.bin"))
        .unwrap()
        .index;
    let ia = t
        .files
        .iter()
        .find(|f| f.path.ends_with("a.bin"))
        .unwrap()
        .index;
    b.node.accept(id, AcceptOptions::default()).unwrap();
    b.node
        .set_file_priority(id, &one(ia), FilePriority::High)
        .unwrap();
    wait(&b.node, id, 20, "a.bin done", |t| {
        t.files[ia as usize].complete
    })
    .await;
    b.node
        .set_file_priority(id, &one(ib), FilePriority::Skip)
        .unwrap();
    wait(&b.node, id, 10, "completed", |t| {
        t.status == Status::Completed
    })
    .await;
    wait(&a.node, id, 10, "sender completed", |t| {
        t.status == Status::Completed
    })
    .await;
    check_received(&b, &files[..1]);
    // Only the sender decides nothing; the receiver can't be overruled.
    assert!(a
        .node
        .set_file_priority(id, &one(ia), FilePriority::High)
        .is_err());
}

/// It ends at any time while a file is put in its place: it's noted where that is, and then it's
/// moved, and then that's noted. In no case does it come again, or twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_on_its_way_to_its_place_gets_there_after_a_restart() {
    for (noted, moved) in [(false, false), (true, false), (true, true)] {
        let sizes = [("a.bin", 30_000), ("b.bin", 600_000)];
        let (net, disc, a, mut b, src, files) = setup(&sizes).await;
        a.node.set_rate_limits(RateLimits {
            upload: Some(20_000),
            download: None,
        });
        let id = offer(&a, &b, &src).await;
        b.node.accept(id, AcceptOptions::default()).unwrap();
        let done = |t: &TransferSummary| t.files[0].complete;
        let t = wait(&b.node, id, 20, "a.bin done", done).await;
        assert_eq!((&*t.files[0].path, t.status), ("set/a.bin", Status::Active));
        let dest = t.files[0].destination.clone().unwrap();
        b.node.shutdown();
        tokio::time::sleep(Duration::from_millis(100)).await;
        // Now it's as it was then.
        let state = FsStore::open(b.dir.join("state")).unwrap();
        let mut got = state.load_got(&id).unwrap();
        got.placed.remove(0..1);
        if noted {
            got.moving
                .insert(0, fileshare_core::store::path::One(dest.clone()));
        }
        state.save_got(&id, &got).unwrap();
        drop(state);
        if !moved {
            let staged = b.dir.join(format!("downloads/.fileshare-{id}/0.part"));
            std::fs::rename(&dest, &staged).unwrap();
        }
        a.node.pause(id).unwrap();
        b.restart(&net, &disc).await;
        wait(&b.node, id, 30, "it's in its place", done).await;
        assert_eq!(received(&b, "set/a.bin").as_ref(), Some(&files[0].1));
        a.node.set_rate_limits(RateLimits::default());
        a.node.resume(id).unwrap();
        let done = |t: &TransferSummary| t.status == Status::Completed;
        wait(&b.node, id, 30, "complete after restart", done).await;
        check_received(&b, &files);
        assert_no_duplicates(&b);
    }
}

// -- Clear reasons ----------------------------------------------------------

/// If a folder can't be written it waits (nothing is lost) and says why. Once that's
/// possible, it goes on by itself, or at once if it's told to.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unwritable_folder_pauses_with_a_clear_reason() {
    use std::os::unix::fs::PermissionsExt;
    let (_n, _d, a, b, src, files) = setup(&[("big.bin", 100_000)]).await;
    let downloads = b.dir.join("downloads");
    std::fs::create_dir_all(&downloads).unwrap();
    std::fs::set_permissions(&downloads, std::fs::Permissions::from_mode(0o555)).unwrap();
    if std::fs::write(downloads.join("probe"), b"x").is_ok() {
        // Running as root: permissions aren't enforced, nothing to test.
        std::fs::set_permissions(&downloads, std::fs::Permissions::from_mode(0o755)).unwrap();
        return;
    }
    let id = offer(&a, &b, &src).await;
    b.node.accept(id, AcceptOptions::default()).unwrap();
    let mut events = b.node.subscribe();
    let waits = |t: &TransferSummary| t.waits_for(Reason::Place);
    let t = wait(&b.node, id, 5, "a reason", waits).await;
    let reason = why(&t, Reason::Place).unwrap();
    assert!(
        reason.contains("isn't allowed to save") && reason.contains(downloads.to_str().unwrap()),
        "{reason}"
    );
    assert_eq!(t.status, Status::Active);
    // The sender learns it's a problem on the receiving side, not a pause.
    wait(&a.node, id, 10, "sender told why", |t| {
        they_wait(t, Reason::Place)
    })
    .await;
    // It's said once, whatever else was on its way.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut said = Vec::new();
    while let Ok(event) = events.try_recv() {
        if let Event::TransferUpdated { transfer } = event {
            said.push(transfer.waits_for(Reason::Place));
        }
    }
    said.dedup();
    assert!(said.ends_with(&[true]) && said.len() < 3, "{said:?}");
    std::fs::set_permissions(&downloads, std::fs::Permissions::from_mode(0o755)).unwrap();
    b.node.resume(id).unwrap();
    let t = wait(&b.node, id, 20, "complete", |t| {
        t.status == Status::Completed
    })
    .await;
    assert!(t.waits.is_empty());
    check_received(&b, &files);
}

/// The list of what's to come can't be read any more: both sides say so, and it goes on once it can be.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_list_that_cannot_be_read_is_waited_for() {
    let (net, disc, a, mut b, ..) = setup(&[]).await;
    let many = a.dir.join("many");
    std::fs::create_dir_all(&many).unwrap();
    for n in 0..2000 {
        std::fs::write(many.join(format!("{n:0200}")), noise(500, n)).unwrap();
    }
    // The list of who isn't known is only asked for after a yes.
    let first = accepted(&a, &b, "first", 9).await;
    let done = |t: &TransferSummary| t.status == Status::Completed;
    wait(&b.node, first, 10, "complete", done).await;
    let id = offer(&a, &b, &many).await;
    let list = |p: &Peer| p.dir.join(format!("state/transfers/{id}/list"));
    let len = |p: &Peer| std::fs::metadata(list(p)).unwrap().len();
    wait(&b.node, id, 10, "all of the list", |_| len(&b) == len(&a)).await;
    let list = list(&b);
    // None of it is remembered.
    b.restart(&net, &disc).await;
    wait(&a.node, id, 10, "a connection", |t| !t.paths.is_empty()).await;
    let away = b.dir.join("away");
    std::fs::rename(&list, &away).unwrap();
    let (mut here, mut there) = (b.node.subscribe(), a.node.subscribe());
    b.node.accept(id, AcceptOptions::default()).unwrap();
    // Before it's looked at again.
    let told = async {
        let waits = |t: &TransferSummary| t.waits_for(Reason::Place);
        while !updated(&here.recv().await.unwrap()).is_some_and(waits) {}
        let waits = |t: &TransferSummary| they_wait(t, Reason::Place);
        while !updated(&there.recv().await.unwrap()).is_some_and(waits) {}
    };
    let told = tokio::time::timeout(Duration::from_secs(1), told).await;
    told.expect("nobody is told that it waits");
    std::fs::rename(&away, &list).unwrap();
    wait(&b.node, id, 30, "complete", done).await;
}

/// One file that can't be read, or not be saved, holds up none of the others.
/// Whose it is gets asked, and then both users learn which it is.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_bad_file_holds_up_no_others() {
    use std::os::unix::fs::PermissionsExt;
    let failed = |p: &Peer, id: &TransferId| -> Vec<_> {
        let files = p.node.transfer(id).unwrap().files;
        files.into_iter().filter_map(|f| f.failed).collect()
    };
    for (saved, helped) in [(false, false), (false, true), (true, false), (true, true)] {
        let (_n, _d, a, b, src, mut files) = setup(&[("a", 9000), ("z", 100_000)]).await;
        let (from, to) = (src.join("zz/b"), b.dir.join("downloads/set/zz"));
        std::fs::create_dir(src.join("zz")).unwrap();
        // One that's asked about in several parts, too.
        let bad = noise(if saved { 17 << 20 } else { 70_000 }, 7);
        std::fs::write(&from, &bad).unwrap();
        a.node.set_rate_limits(RateLimits {
            upload: Some(20_000),
            download: None,
        });
        let id = offer(&a, &b, &src).await;
        if !saved {
            std::fs::set_permissions(&from, std::fs::Permissions::from_mode(0o0)).unwrap();
            if std::fs::read(&from).is_ok() {
                return; // As root.
            }
        }
        b.node.accept(id, AcceptOptions::default()).unwrap();
        if saved {
            // Once there's a folder for it.
            wait(&b.node, id, 20, "the first", |t| t.files[0].complete).await;
            std::fs::write(&to, "in the way").unwrap();
        }
        a.node.set_rate_limits(RateLimits::default());
        let whose = if saved { &b } else { &a };
        let asks = |t: &TransferSummary| t.waits_for(Reason::Files);
        let t = wait(&whose.node, id, 20, "a question", asks).await;
        let why = why(&t, Reason::Files).unwrap();
        let is = match saved {
            true => why.contains("\"set/zz/b\" can't be saved here"),
            false => why.contains("b can't be read") && why.contains(src.to_str().unwrap()),
        };
        assert!(is, "{why}");
        // Also of the folder it's in.
        let missing = || whose.node.browse(&id, "", 0, 9).unwrap()[0].missing;
        assert_eq!(missing(), 1);
        check_received(&b, &files);
        assert_eq!(b.node.transfer(&id).unwrap().status, Status::Active);
        match (saved, helped) {
            (_, false) => whose.node.finish_without(id).unwrap(),
            (true, true) => {
                std::fs::remove_file(&to).unwrap();
                b.node.resume(id).unwrap();
            }
            // That's seen.
            (false, true) => {
                let open = std::fs::Permissions::from_mode(0o644);
                std::fs::set_permissions(&from, open).unwrap()
            }
        }
        if helped {
            files.push(("set/zz/b".into(), bad));
        }
        let done = |t: &TransferSummary| t.status == Status::Completed;
        for p in [&a, &b] {
            let t = wait(&p.node, id, 20, "the end", done).await;
            assert_eq!(t.counts.without, u64::from(!helped));
        }
        assert_eq!(failed(&b, &id).len(), usize::from(!helped));
        check_received(&b, &files);
        assert_nothing_left(&b.dir.join("downloads"));
    }
}

/// What can't be saved about a device is said, counts all the same, and is
/// saved once that works again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocking_with_a_full_disk() {
    let (_n, _d, a, b, ..) = setup(&[]).await;
    let at = b.dir.join("state/peers.json");
    let _ = std::fs::remove_file(&at);
    std::fs::create_dir(&at).unwrap();
    let them = a.node.peer_id();
    assert!(b.node.block_peer(them, true).is_err());
    let blocked = |all: &[PeerEntry]| all.iter().any(|p| p.peer == Some(them) && p.blocked);
    assert!(blocked(&b.node.peers()));
    std::fs::remove_dir(&at).unwrap();
    let since = std::time::Instant::now();
    loop {
        let saved = std::fs::read(&at).unwrap_or_default();
        if serde_json::from_slice(&saved).is_ok_and(|all: Vec<PeerEntry>| blocked(&all)) {
            break;
        }
        assert!(since.elapsed().as_secs() < 10, "it's never saved");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    b.node.block_peer(them, false).unwrap();
    assert!(b.node.remove_peer(&them).unwrap());
}

/// Whoever the user takes something from is a contact from then on, and everyone
/// who shows contacts hears it. One that's removed is new when they come back,
/// and says what they're called. And nobody's a contact for having been blocked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn who_the_user_deals_with_is_a_contact() {
    let (_n, _d, a, b, src, _) = setup(&[("a", 1000)]).await;
    let them = a.node.peer_id();
    a.node.set_display_name(Some("Zoe".into()));
    let known = || {
        let mut all = b.node.peers().into_iter();
        all.find(|p| p.peer == Some(them)).map(|p| !p.is_stranger())
    };
    for _ in 0..2 {
        let id = offer(&a, &b, &src).await;
        let named = |t: &TransferSummary| t.peer_name.as_deref() == Some("Zoe");
        wait(&b.node, id, 10, "a name", named).await;
        assert_eq!(known(), Some(false));
        for blocked in [true, false] {
            b.node.block_peer(them, blocked).unwrap();
        }
        assert_eq!(known(), Some(false));
        let id = offer(&a, &b, &src).await;
        // What came before has been told by then.
        tokio::time::sleep(Duration::from_secs(1)).await;
        let mut told = b.node.subscribe();
        b.node.accept(id, AcceptOptions::default()).unwrap();
        let heard = async {
            // Another one may be on its way still.
            while !matches!(told.recv().await, Ok(Event::PeerUpdated { peer }) if peer == them)
                || known() != Some(true)
            {}
        };
        let heard = tokio::time::timeout(Duration::from_secs(5), heard).await;
        assert!(heard.is_ok(), "nobody hears of the contact");
        assert_eq!(known(), Some(true));
        let done = |t: &TransferSummary| t.status == Status::Completed;
        wait(&b.node, id, 10, "done", done).await;
        assert!(b.node.remove_peer(&them).unwrap());
    }
}

/// Whoever does something too late, or twice, hears why it can't be, and nothing
/// comes of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_comes_too_late_does_nothing() {
    let (_n, _d, a, b, src, files) = setup(&[("a", 100_000)]).await;
    let (me, them) = (a.node.peer_id(), b.node.peer_id());
    let no = |did: fileshare_core::Result<()>, why: &str| {
        let said = did.expect_err(why).to_string();
        assert!(said.contains(why), "{said}");
    };
    let id = offer(&a, &b, &src).await;
    let nothing = AcceptOptions {
        files: Some(one(7)),
        ..Default::default()
    };
    no(b.node.accept(id, nothing), "at least one file");
    // It's not theirs to answer.
    no(
        a.node.accept(id, AcceptOptions::default()),
        "already answered",
    );
    no(a.node.try_again(id).await.map(|_| ()), "is over");
    for node in [&a.node, &b.node] {
        no(node.remove(id), "cancel it first");
    }
    a.node.pause(id).unwrap();
    b.node.accept(id, AcceptOptions::default()).unwrap();
    no(
        b.node.accept(id, AcceptOptions::default()),
        "already answered",
    );
    no(b.node.reject(id), "already answered");
    no(b.node.remove(id), "cancel it first");
    a.node.resume(id).unwrap();
    let done = |t: &TransferSummary| t.status == Status::Completed;
    for node in [&b.node, &a.node] {
        wait(node, id, 10, "done", done).await;
        no(node.pause(id), "isn't running");
        no(node.finish_without(id), "isn't running");
        no(node.cancel(id, true), "already over");
        assert_eq!(node.transfer(&id).unwrap().status, Status::Completed);
    }
    check_received(&b, &files);

    let id = offer(&a, &b, &src).await;
    b.node.reject(id).unwrap();
    let declined = |t: &TransferSummary| matches!(t.status, Status::Rejected { .. });
    wait(&a.node, id, 10, "declined", declined).await;
    // Pressed twice, it's sent once.
    let (one, two) = tokio::join!(a.node.try_again(id), a.node.try_again(id));
    let new = one.or(two.map_err(|_| ())).expect("neither is sent");
    let all = a.node.transfers();
    let offered: Vec<_> = all.iter().filter(|t| t.status == Status::Offered).collect();
    assert_eq!(offered.iter().map(|t| t.id).collect::<Vec<_>>(), [new]);

    a.node.block_peer(them, true).unwrap();
    let sent = a.node.send(them, vec![src.clone()], SendOptions::default());
    no(sent.await.map(|_| ()), "unblock it");
    no(a.node.connect(them).await, "blocked");
    b.node.remove_peer(&me).unwrap();
}

/// Nothing goes on with a device that's blocked, in either direction. It only
/// hears of that once it may connect again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocking_ends_what_was_going() {
    let (net, _d, a, b, src, _) = setup(&[("a", 100_000)]).await;
    let (me, them) = (b.node.peer_id(), a.node.peer_id());
    let came = offer(&a, &b, &src).await;
    let sent = b.node.send(them, vec![src], SendOptions::default());
    let sent = sent.await.unwrap();
    let offered = |t: &TransferSummary| t.status == Status::AwaitingDecision;
    wait(&a.node, sent, 10, "offered", offered).await;
    b.node.block_peer(them, true).unwrap();
    let over = |by: bool| move |t: &TransferSummary| matches!(t.status, Status::Cancelled { by_local, .. } if by_local == by);
    for id in [came, sent] {
        assert!(over(true)(&b.node.transfer(&id).unwrap()));
        assert!(!a.node.transfer(&id).unwrap().status.is_final());
    }
    assert!(b.node.accept(came, AcceptOptions::default()).is_err());

    // It tries to go on with that for days: now and then, not all the time. It
    // never seems connected.
    let (mut heard, before) = (a.node.subscribe(), net.links());
    tokio::time::sleep(Duration::from_secs(3)).await;
    let tries = net.links() - before;
    assert!((1..30).contains(&tries), "tried {tries} times");
    while let Ok(e) = heard.try_recv() {
        assert!(!matches!(e, Event::SessionUp { .. }));
    }
    b.node.block_peer(them, false).unwrap();
    a.node.connect(me).await.unwrap();
    for id in [came, sent] {
        wait(&a.node, id, 10, "told", over(false)).await;
    }
}

// -- Several at once --------------------------------------------------------

async fn accepted(a: &Peer, b: &Peer, name: &str, size: usize) -> TransferId {
    let file = a.dir.join(name);
    std::fs::write(&file, noise(size, size as u64)).unwrap();
    let id = offer(a, b, &file).await;
    b.node.accept(id, AcceptOptions::default()).unwrap();
    id
}

/// They share what there is: small ones don't wait for a large one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_large_transfer_holds_up_no_small_ones() {
    let (_n, _d, a, b, ..) = setup(&[]).await;
    b.node.set_rate_limits(RateLimits {
        upload: None,
        download: Some(1_000_000),
    });
    let large = accepted(&a, &b, "large", 20_000_000).await;
    wait(&b.node, large, 10, "a start", |t| t.bytes_done > 1_000_000).await;
    // Several, as it could be chance for one.
    for n in 0..6 {
        let small = accepted(&a, &b, &format!("small{n}"), 20_000 + n).await;
        let done = |t: &TransferSummary| t.status == Status::Completed;
        wait(&b.node, small, 10, "a small one", done).await;
    }
    let large = b.node.transfer(&large).unwrap();
    assert_eq!(large.status, Status::Active);
}

/// A limit for one transfer slows down that one only, until it's lifted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_limit_for_one_transfer_is_for_that_one() {
    let (_n, _d, a, b, ..) = setup(&[]).await;
    let done = |t: &TransferSummary| t.status == Status::Completed;
    let file = a.dir.join("limited");
    std::fs::write(&file, noise(1_000_000, 1)).unwrap();
    let slow = offer(&a, &b, &file).await;
    // A minute for each chunk. So nothing comes for a while, and it looks as if
    // the way to that device were as slow.
    a.node.set_transfer_rate_limit(slow, Some(70)).unwrap();
    b.node.accept(slow, AcceptOptions::default()).unwrap();
    tokio::time::sleep(Duration::from_millis(1000)).await;
    let fast = accepted(&a, &b, "fast", 1_000_001).await;
    wait(&b.node, fast, 30, "the one without a limit", done).await;
    assert!(b.node.transfer(&slow).unwrap().bytes_done <= 4096);
    a.node.set_transfer_rate_limit(slow, None).unwrap();
    wait(&b.node, slow, 30, "the other one", done).await;
}

// -- Before the offer ----------------------------------------------------------

/// "Cancel" with what's complete deleted as well: nothing of it is left but what the user made
/// their own, and it doesn't count as received.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_came_is_deleted_with_a_cancel() {
    let files = [("a", 5_000), ("deep/b", 5_000), ("large", 8_000_000)];
    let (_net, _disc, a, b, src, _) = setup(&files).await;
    a.node.set_rate_limits(RateLimits {
        upload: Some(500_000),
        download: None,
    });
    let id = offer(&a, &b, &src).await;
    b.node.accept(id, AcceptOptions::default()).unwrap();
    wait(&b.node, id, 30, "two files", |t| t.counts.done == 2).await;
    let set = b.dir.join("downloads/set");
    std::fs::write(set.join("a"), "The user's own by now.").unwrap();

    b.node.cancel(id, true).unwrap();
    for _ in 0..500 {
        if !set.join("deep").exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(!set.join("deep").exists(), "a file or its folder is left");
    assert!(set.join("a").exists(), "the user's file is deleted");
    let t = b.node.transfer(&id).unwrap();
    assert_eq!((t.counts.done, t.bytes_done), (0, 0));
    assert!(t.files.iter().all(|f| !f.complete), "{t:#?}");
    assert_nothing_left(&b.dir.join("downloads"));
}

/// What someone declined by mistake, or was cancelled, is sent once more: the
/// folder that was picked, not each file in it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trying_again_after_a_no_sends_it_once_more() {
    let (_net, _disc, a, b, src, files) = setup(&[("one", 3000), ("two", 3000)]).await;
    std::fs::create_dir(src.join("in")).unwrap();
    std::fs::rename(src.join("two"), src.join("in/two")).unwrap();
    let id = offer(&a, &b, &src).await;
    b.node.reject(id).unwrap();
    let ended = |t: &TransferSummary| t.status.is_final();
    wait(&a.node, id, 10, "the no", ended).await;
    let new = a.node.try_again(id).await.unwrap();
    assert!(a.node.transfer(&id).is_none());
    let asked = |t: &TransferSummary| t.status == Status::AwaitingDecision;
    wait(&b.node, new, 10, "the offer", asked).await;
    let heard = |t: &TransferSummary| t.status == Status::Offered && !t.unheard;
    wait(&a.node, new, 10, "hearing of that", heard).await;
    b.node.accept(new, AcceptOptions::default()).unwrap();
    wait(&b.node, new, 10, "the files", ended).await;
    assert_eq!(received(&b, "set/one"), Some(files[0].1.clone()));
    assert_eq!(received(&b, "set/in/two"), Some(files[1].1.clone()));
}

/// A send of `src` whose sender ended while its files were still looked for. `b` is off.
async fn ends_while_listing(a: &Peer, b: &Peer, src: &Path) -> TransferId {
    b.node.shutdown();
    let sent = a
        .node
        .send(b.node.peer_id(), vec![src.into()], Default::default());
    let id = sent.await.unwrap();
    a.node.shutdown();
    let state = FsStore::open(a.dir.join("state")).unwrap();
    let mut all = state.load_all().unwrap();
    let mut rec = all.pop().unwrap();
    assert!(rec.listed && all.is_empty());
    (rec.listed, rec.files, rec.bytes) = (false, 0, 0);
    rec.real.clear();
    std::fs::remove_file(state.list(&id)).unwrap();
    state.save(&rec).unwrap();
    id
}

/// Quitting while files are looked for doesn't lose the send: it starts over after the restart. It
/// waits for what isn't there any more, says what that is, and goes on once it's back. Its user can
/// pause and limit it meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_send_starts_over_after_a_restart() {
    let (net, disc, mut a, mut b, src, files) = setup(&[("one.bin", 30_000)]).await;
    let id = ends_while_listing(&a, &b, &src).await;
    let away = src.with_file_name("away");
    std::fs::rename(&src, &away).unwrap();
    let waits = |t: &TransferSummary| t.waits_for(Reason::Files);
    // The user may not have looked by then.
    for _ in 0..2 {
        a.restart(&net, &disc).await;
        let t = wait(&a.node, id, 30, "a reason", waits).await;
        let name = src.file_name().unwrap().to_str().unwrap();
        assert_eq!(t.status, Status::Offered);
        assert!(t.listing.is_some());
        let why = why(&t, Reason::Files).unwrap();
        assert!(why.contains(name) && !why.contains("os error"), "{why}");
    }
    // Nothing would be left without it.
    a.node.resume(id).unwrap();
    wait(&a.node, id, 30, "the same", waits).await;
    a.node.finish_without(id).unwrap();
    wait(&a.node, id, 30, "the same", waits).await;
    a.node.pause(id).unwrap();
    a.node.set_transfer_rate_limit(id, Some(7_000_000)).unwrap();
    std::fs::rename(&away, &src).unwrap();
    a.restart(&net, &disc).await;
    b.restart(&net, &disc).await;
    a.node.resume(id).unwrap();
    let asked = |t: &TransferSummary| t.status == Status::AwaitingDecision;
    wait(&b.node, id, 30, "offered", asked).await;
    let t = a.node.transfer(&id).unwrap();
    assert_eq!((t.rate_limit, t.listing), (Some(7_000_000), None));
    b.node.accept(id, AcceptOptions::default()).unwrap();
    let done = |t: &TransferSummary| t.status == Status::Completed;
    wait(&b.node, id, 30, "complete", done).await;
    check_received(&b, &files);
}

/// The others are sent without a folder that can't be opened, and whoever sends them hears that. If
/// it's all that was picked, nothing is.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_folder_that_cant_be_opened() {
    use std::os::unix::fs::PermissionsExt;
    let (_n, _d, a, b, src, files) = setup(&[("ok.bin", 3000)]).await;
    let locked = src.join("locked");
    std::fs::create_dir(&locked).unwrap();
    std::fs::write(locked.join("in"), "it").unwrap();
    let set = |mode| std::fs::set_permissions(&locked, PermissionsExt::from_mode(mode)).unwrap();
    set(0);
    if std::fs::read_dir(&locked).is_ok() {
        return; // running as root: permissions don't apply
    }
    let to = b.node.peer_id();
    let sent = a
        .node
        .start_send(to, vec![locked.clone()], SendOptions::default());
    let says = sent.await.unwrap_err().to_string();
    assert!(says.contains("locked"), "{says}");
    assert!(a.node.transfers().is_empty());
    let mut heard = a.node.subscribe();
    let id = offer(&a, &b, &src).await;
    let says = loop {
        if let Event::Warning { message, .. } = heard.recv().await.unwrap() {
            break message;
        }
    };
    let is = says.starts_with("Not sent, as it can't be: 1 file or folder that can't be read");
    assert!(is && says.contains("locked"), "{says}");
    b.node.accept(id, AcceptOptions::default()).unwrap();
    let done = |t: &TransferSummary| t.status == Status::Completed;
    wait(&b.node, id, 20, "complete", done).await;
    check_received(&b, &files);
    set(0o755);
}

/// What an app only had to send it doesn't come back: nobody waits for that, or
/// gets another one that's called the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_was_picked_may_be_gone_for_good() {
    let (_n, _d, a, b, ..) = setup(&[]).await;
    let picked = a.dir.join("picked/1");
    let file = picked.join("image.jpg");
    std::fs::create_dir_all(&picked).unwrap();
    std::fs::write(&file, "for b").unwrap();
    let to = b.node.peer_id();
    let id = a.node.send(to, vec![file], SendOptions::default());
    let id = id.await.unwrap();
    let asked = |t: &TransferSummary| t.status == Status::AwaitingDecision;
    wait(&b.node, id, 10, "offered", asked).await;
    std::fs::remove_dir_all(&picked).unwrap();
    b.node.accept(id, AcceptOptions::default()).unwrap();
    for p in [&a, &b] {
        let waits = |t: &TransferSummary| t.waits_for(Reason::Files);
        let t = wait(&p.node, id, 10, "it's gone", waits).await;
        let why = why(&t, Reason::Files).unwrap();
        assert!(why.contains("isn't there any more. Pick it again"), "{why}");
    }
}

// -- Activity monitor --------------------------------------------------------

/// Network and disk use are counted (all nodes in a process share one
/// meter, so only growth is checked).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn activity_counts_network_and_disk() {
    use fileshare_core::engine::activity::meter;
    let before = meter().snapshot(1).totals;
    let (_n, _d, a, b, src, files) = setup(&[("x.bin", 400_000)]).await;
    timed_transfer(&a, &b, &src, |_| {}).await;
    check_received(&b, &files);
    let after = meter().snapshot(300).totals;
    assert!(
        after.net_in >= before.net_in + 400_000,
        "{before:?} -> {after:?}"
    );
    assert!(after.net_out >= before.net_out + 400_000);
    assert!(after.disk_write >= before.disk_write + 400_000);
    // Hashing before sending, then serving each chunk.
    assert!(after.disk_read >= before.disk_read + 800_000);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let snap = meter().snapshot(10);
    assert_eq!(snap.per_second.len(), 10);
    assert!(
        snap.per_second.iter().map(|s| s.net_in).sum::<u64>() > 0,
        "recent seconds show the transfer"
    );
}

/// Events and lists of a transfer with many files have the first of them and say
/// how many there are; asked for, it has them all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn events_dont_have_all_of_many_files() {
    let names: Vec<_> = (0..250).map(|n| format!("{n:03}")).collect();
    let files: Vec<_> = names.iter().map(|n| (&**n, 10)).collect();
    let (_n, _d, a, b, src, _) = setup(&files).await;
    let mut heard = [a.node.subscribe(), b.node.subscribe()];
    let id = offer(&a, &b, &src).await;
    b.node.accept(id, AcceptOptions::default()).unwrap();
    for node in [&a.node, &b.node] {
        let done = |t: &TransferSummary| t.status == Status::Completed;
        let t = wait(node, id, 30, "completed", done).await;
        assert_eq!((t.files.len(), t.bytes_total), (100, 2500));
        assert_eq!((t.counts.files, t.counts.done), (250, 250));
        let rest = node.files(&id, 100, 1000).unwrap();
        assert!(rest.len() == 150 && rest.iter().all(|f| f.complete));
    }
    for heard in &mut heard {
        while let Ok(mut ev) = heard.try_recv() {
            if let Some(t) = ev.summary() {
                let all = (t.files.len(), t.counts.files);
                assert!(t.listing.is_some() || all == (100, 250), "{t:?}");
            }
        }
    }
}

/// It ended just after a device was blocked, and what they sent wasn't over yet: it is after the
/// restart. Nobody else is asked for it either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn who_is_blocked_has_nothing_going_after_a_restart() {
    let (net, disc, a, mut b, src, _) = setup(&[("a", 100_000)]).await;
    let them = a.node.peer_id();
    let took = offer(&a, &b, &src).await;
    b.node.accept(took, AcceptOptions::default()).unwrap();
    let id = offer(&a, &b, &src).await;
    let done = |t: &TransferSummary| t.status == Status::Completed;
    wait(&b.node, took, 10, "done", done).await;
    b.node.shutdown();
    let at = b.dir.join("state/peers.json");
    let mut all: Vec<PeerEntry> = serde_json::from_slice(&std::fs::read(&at).unwrap()).unwrap();
    let one = all.iter_mut().find(|p| p.peer == Some(them)).unwrap();
    one.blocked = true;
    std::fs::write(&at, serde_json::to_vec(&all).unwrap()).unwrap();
    b.restart(&net, &disc).await;
    let its = b.node.transfer(&id).unwrap().status;
    assert!(matches!(its, Status::Cancelled { by_local: true, .. }));
    assert!(b.node.accept(id, AcceptOptions::default()).is_err());
    assert!(done(&b.node.transfer(&took).unwrap()));
}

/// One of the two was updated to a version that speaks another protocol: they stay connected, both
/// hear that files wait for them, and once it's the same again those are sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn other_versions_are_seen_and_what_is_sent_waits() {
    use fileshare_core::{
        crypto::{self, noise, HandshakeParams},
        transport::{Address, Transport},
        wire::Msg,
        PROTOCOL_VERSION,
    };
    let (net, disc, a, mut b, src, _) = setup(&[("a", 100_000)]).await;
    b.node.shutdown();
    let (me, them) = (b.node.peer_id(), a.node.peer_id());
    let mut heard = a.node.subscribe();
    let send = |src: PathBuf| a.node.send(me, vec![src], SendOptions::default());
    let id = send(src.clone()).await.unwrap();

    let at = Address::new("mem://a").unwrap();
    let link = net.transport("b").dial(&at).await.unwrap();
    let to = HandshakeParams {
        expect: Some(them),
        pake: None,
    };
    let me_ = Identity::from_seed(b.seed);
    let mut ch = crypto::connect(&noise::suites(), link, &me_, &to)
        .await
        .unwrap();
    let mut hello = Msg::Hello {
        version: PROTOCOL_VERSION + 2,
        agent: "later".into(),
        features: Vec::new(),
        oldest: PROTOCOL_VERSION + 1,
    }
    .encode()
    .unwrap();
    hello.extend(b"and more than this version knows of");
    ch.tx.send(&hello).await.unwrap();
    for m in [
        &[77, 7, 7][..],
        &Msg::Waiting { files: 3 }.encode().unwrap(),
    ] {
        ch.tx.send(m).await.unwrap();
    }
    // Longer than it takes until one that says nothing is hung up on.
    let mut waits = Vec::new();
    let until = tokio::time::Instant::now() + Duration::from_secs(7);
    let mut second = None;
    while let Ok(m) = tokio::time::timeout_at(until, ch.rx.recv()).await {
        match Msg::decode_common(&m.expect("hung up")) {
            Some(Msg::Ping { n }) => {
                let pong = Msg::Pong { n }.encode().unwrap();
                ch.tx.send(&pong).await.unwrap();
            }
            Some(Msg::Waiting { files }) => {
                waits.push(files);
                if second.is_none() {
                    second = Some(send(src.clone()).await.unwrap());
                }
            }
            Some(_) => {}
            None => panic!("something it can't understand"),
        }
    }
    assert_eq!(waits, [1, 2]);
    assert_eq!(a.node.connected(), [me]);
    let newer = Some(fileshare_core::engine::Version::Newer);
    assert_eq!(a.node.versions().get(&me).copied(), newer);
    let t = a.node.transfer(&id).unwrap();
    assert!((t.version, &t.status) == (newer, &Status::Offered), "{t:?}");
    let mut told = Vec::new();
    while let Ok(ev) = heard.try_recv() {
        if let Event::Warning { message, .. } = ev {
            told.push(message);
        }
    }
    let one = |what: &str| told.iter().filter(|m| m.contains(what)).count();
    assert_eq!(
        one("wants to send you 3 files, but has a newer version"),
        1,
        "{told:?}"
    );
    assert_eq!((one("Your files for"), told.len()), (2, 3), "{told:?}");

    // They have the same again.
    drop(ch);
    b.restart(&net, &disc).await;
    for id in [id, second.unwrap()] {
        let asked = |t: &TransferSummary| t.status == Status::AwaitingDecision;
        wait(&b.node, id, 20, "offered", asked).await;
        b.node.accept(id, AcceptOptions::default()).unwrap();
        let done = |t: &TransferSummary| t.status == Status::Completed;
        let t = wait(&a.node, id, 20, "sent", done).await;
        assert_eq!(t.version, None);
    }
    assert!(a.node.versions().is_empty());
}
