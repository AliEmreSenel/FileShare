#![allow(dead_code)]

use fileshare_core::{
    discovery::MemDiscovery,
    engine::{AcceptOptions, Node, NodeBuilder, NodeConfig, SendOptions, TransferSummary},
    manifest::TransferId,
    store::Status,
    transport::{Address, Transport},
    Identity,
};
use fileshare_netsim::{
    v4, HostId, SimNet, SimQuicConfig, SimQuicTransport, SimRelayServer, SimRelayTransport, SimRng,
};
use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tempfile::TempDir;

pub const DEFAULT_CHUNK_SIZE: u32 = 16 * 1024;

/// A test peer owning a temporary root directory (with `state`, `downloads`,
/// `src`, and canary files outside `downloads`), a deterministic `Identity`,
/// and a running `Node`.
pub struct SimPeer {
    pub name: String,
    pub root: TempDir,
    pub seed: [u8; 32],
    pub host: HostId,
    pub node: Node,
    pub cfg: NodeConfig,
    pub quic: Option<Arc<SimQuicTransport>>,
    pub relay: Option<Arc<SimRelayTransport>>,
    pub disc: MemDiscovery,
    pub canary_outside: PathBuf,
    pub canary_bytes: Vec<u8>,
}

impl Drop for SimPeer {
    fn drop(&mut self) {
        self.node.shutdown();
        if let Some(q) = self.quic.take() {
            q.close();
        }
    }
}

impl SimPeer {
    pub fn state_dir(&self) -> PathBuf {
        self.root.path().join("state")
    }

    pub fn download_dir(&self) -> PathBuf {
        self.root.path().join("downloads")
    }

    pub fn src_dir(&self) -> PathBuf {
        self.root.path().join("src")
    }

    pub fn quic_addr(&self) -> Option<Address> {
        self.quic
            .as_ref()
            .and_then(|q| q.advertised_addresses().into_iter().next())
    }

    pub fn relay_addr(&self) -> Option<Address> {
        self.relay.as_ref().map(|r| r.address())
    }

    /// Assert that canary files outside `downloads` and `state` are untouched.
    pub fn assert_outside_untouched(&self) {
        let got = std::fs::read(&self.canary_outside).expect("canary file missing");
        assert_eq!(got, self.canary_bytes, "canary file outside dest modified");
        let mut entries: Vec<String> = std::fs::read_dir(self.root.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        entries.sort();
        for name in &entries {
            assert!(
                matches!(
                    name.as_str(),
                    "state" | "downloads" | "src" | "canary_outside.txt"
                ),
                "unexpected file/dir created outside destination dir: {name}"
            );
        }
    }

    /// Crash (`shutdown`) and restart the `Node` from the exact same `state_dir`.
    pub async fn restart_node(
        &mut self,
        net: &SimNet,
        bind_quic: Option<SocketAddr>,
        quic_cfg: SimQuicConfig,
        relay_srv: Option<&SimRelayServer>,
    ) {
        self.node.shutdown();
        if let Some(q) = self.quic.take() {
            q.close();
        }
        self.relay = None;
        tokio::time::sleep(Duration::from_millis(50)).await;

        let mut builder = NodeBuilder::new(Identity::from_seed(self.seed), self.cfg.clone())
            .discovery(Arc::new(self.disc.clone()));

        if let Some(bind_addr) = bind_quic {
            let qt = SimQuicTransport::bind(net.clone(), self.host, bind_addr, quic_cfg)
                .expect("rebind quic");
            for a in qt.advertised_addresses() {
                builder = builder.advertise(a);
            }
            builder = builder.transport(qt.clone());
            self.quic = Some(qt);
        }
        if let Some(srv) = relay_srv {
            let rt = SimRelayTransport::new(net.clone(), self.host, &self.name, srv.addr());
            builder = builder.advertise(rt.address()).transport(rt.clone());
            self.relay = Some(rt);
        }

        self.node = builder.start().await.expect("restart node");
        self.node.announce().await;
    }
}

pub fn fast_node_config(root: &Path) -> NodeConfig {
    let mut c = NodeConfig::new(root.join("state"), root.join("downloads"));
    c.chunk_size = DEFAULT_CHUNK_SIZE;
    c.max_inflight = 16;
    c.request_timeout = Duration::from_secs(4);
    c.idle_timeout = Duration::from_secs(12);
    c.keepalive = Duration::from_secs(2);
    c.dial_timeout = Duration::from_secs(5);
    c.handshake_timeout = Duration::from_secs(8);
    c.reconnect_base = Duration::from_millis(40);
    c.reconnect_max = Duration::from_millis(800);
    c.tick = Duration::from_millis(50);
    c.flush_every = 4;
    c
}

pub async fn spawn_peer_with_config(
    name: &str,
    net: &SimNet,
    host: HostId,
    disc: MemDiscovery,
    cfg_fn: impl FnOnce(&mut NodeConfig),
    bind_quic: Option<SocketAddr>,
    quic_cfg: SimQuicConfig,
    relay_srv: Option<&SimRelayServer>,
    seed: [u8; 32],
) -> SimPeer {
    let name = name.to_string();
    let net = net.clone();
    let root = tempfile::tempdir().unwrap();
    let mut cfg = fast_node_config(root.path());
    cfg_fn(&mut cfg);
    let canary_outside = root.path().join("canary_outside.txt");
    let canary_bytes = b"DO_NOT_TOUCH_OUTSIDE_DESTINATION_CANARY_V2".to_vec();
    std::fs::write(&canary_outside, &canary_bytes).unwrap();
    std::fs::create_dir_all(root.path().join("downloads")).unwrap();
    std::fs::create_dir_all(root.path().join("src")).unwrap();

    let mut builder =
        NodeBuilder::new(Identity::from_seed(seed), cfg.clone()).discovery(Arc::new(disc.clone()));

    let mut quic = None;
    if let Some(bind_addr) = bind_quic {
        let qt = SimQuicTransport::bind(net.clone(), host, bind_addr, quic_cfg).expect("bind quic");
        for a in qt.advertised_addresses() {
            builder = builder.advertise(a);
        }
        builder = builder.transport(qt.clone());
        quic = Some(qt);
    }

    let mut relay = None;
    if let Some(srv) = relay_srv {
        let rt = SimRelayTransport::new(net.clone(), host, &name, srv.addr());
        builder = builder.advertise(rt.address()).transport(rt.clone());
        relay = Some(rt);
    }

    let node = builder.start().await.expect("start node");
    node.announce().await;

    SimPeer {
        name,
        root,
        seed,
        host,
        node,
        cfg,
        quic,
        relay,
        disc,
        canary_outside,
        canary_bytes,
    }
}

pub async fn make_quic_pair(
    net: &SimNet,
    ip_a: IpAddr,
    ip_b: IpAddr,
    quic_cfg: SimQuicConfig,
    cfg_fn: impl Fn(&mut NodeConfig),
) -> (SimPeer, SimPeer, MemDiscovery) {
    let disc = MemDiscovery::default();
    let ha = net.add_host("alice", ip_a);
    let hb = net.add_host("bob", ip_b);
    let rng = net.fork_rng();
    let seed_a: [u8; 32] = rng.random_bytes(32).try_into().unwrap();
    let seed_b: [u8; 32] = rng.random_bytes(32).try_into().unwrap();

    let a = spawn_peer_with_config(
        "alice",
        net,
        ha,
        disc.clone(),
        &cfg_fn,
        Some(SocketAddr::new(ip_a, 4433)),
        quic_cfg.clone(),
        None,
        seed_a,
    )
    .await;
    let b = spawn_peer_with_config(
        "bob",
        net,
        hb,
        disc.clone(),
        &cfg_fn,
        Some(SocketAddr::new(ip_b, 4433)),
        quic_cfg,
        None,
        seed_b,
    )
    .await;
    (a, b, disc)
}

/// Deterministic test tree containing:
/// - 0 bytes
/// - 1 byte
/// - chunk - 1
/// - chunk
/// - chunk + 1
/// - multi-MB file (~2.2 MiB)
/// - 20 small files across nested subdirectories
pub fn write_standard_tree(
    src_root: &Path,
    chunk_size: usize,
    rng: &SimRng,
) -> (PathBuf, Vec<(String, Vec<u8>)>) {
    let set_dir = src_root.join("bundle");
    std::fs::create_dir_all(&set_dir).unwrap();
    let mut expected = Vec::new();

    let mut specs: Vec<(String, usize)> = vec![
        ("bundle/zero.bin".into(), 0),
        ("bundle/one.bin".into(), 1),
        (
            "bundle/edges/chunk_minus_1.bin".into(),
            chunk_size.saturating_sub(1),
        ),
        ("bundle/edges/chunk_exact.bin".into(), chunk_size),
        ("bundle/edges/chunk_plus_1.bin".into(), chunk_size + 1),
        ("bundle/big/multi_mb.bin".into(), 2_200_000),
    ];

    for i in 0..20usize {
        let depth = (i % 4) + 1;
        let mut rel = String::from("bundle/small");
        for d in 0..depth {
            rel.push_str(&format!("/d{}", (i + d) % 5));
        }
        rel.push_str(&format!("/item_{i:02}.dat"));
        let sz = 13 + (i * 73) % 600;
        specs.push((rel, sz));
    }

    for (rel, sz) in specs {
        let data = rng.random_bytes(sz);
        let p = src_root.join(&rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, &data).unwrap();
        expected.push((rel, data));
    }

    (set_dir, expected)
}

/// Compact tree covering edge sizes (0, 1, chunk-1, chunk+1, nested small files,
/// and multi-chunk file) for extreme 99%-loss tests.
pub fn write_compact_tree(
    src_root: &Path,
    chunk_size: usize,
    rng: &SimRng,
) -> (PathBuf, Vec<(String, Vec<u8>)>) {
    let set_dir = src_root.join("compact");
    std::fs::create_dir_all(&set_dir).unwrap();
    let mut expected = Vec::new();
    let specs: Vec<(String, usize)> = vec![
        ("compact/zero.bin".into(), 0),
        ("compact/one.bin".into(), 1),
        (
            "compact/sub/c_minus_1.bin".into(),
            chunk_size.saturating_sub(1),
        ),
        ("compact/sub/c_plus_1.bin".into(), chunk_size + 1),
        ("compact/sub/deep/small_a.bin".into(), 127),
        ("compact/sub/deep/small_b.bin".into(), 511),
        ("compact/multi.bin".into(), chunk_size * 3 + 333),
    ];
    for (rel, sz) in specs {
        let data = rng.random_bytes(sz);
        let p = src_root.join(&rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, &data).unwrap();
        expected.push((rel, data));
    }
    (set_dir, expected)
}

pub async fn wait_status(
    node: &Node,
    id: TransferId,
    timeout: Duration,
    what: &str,
    pred: impl Fn(&TransferSummary) -> bool,
) -> TransferSummary {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Some(t) = node.transfer(&id) {
            if pred(&t) {
                return t;
            }
            if tokio::time::Instant::now() >= deadline {
                panic!(
                    "timeout ({timeout:?}) waiting for {what}; state: {:?} {}/{} (paused_local={}, paused_remote={})",
                    t.status, t.bytes_done, t.bytes_total, t.paused_local, t.paused_remote
                );
            }
        } else if tokio::time::Instant::now() >= deadline {
            panic!("timeout ({timeout:?}) waiting for {what}: transfer unknown");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

pub async fn send_and_accept(
    sender: &SimPeer,
    receiver: &SimPeer,
    src_path: &Path,
    wait_timeout: Duration,
) -> TransferId {
    let mut ev = receiver.node.subscribe();
    let id = sender
        .node
        .send(
            receiver.node.peer_id(),
            vec![src_path.to_path_buf()],
            SendOptions {
                message: Some("netsim".into()),
                chunk_size: None,
                ..Default::default()
            },
        )
        .await
        .expect("send failed");

    let deadline = tokio::time::Instant::now() + wait_timeout;
    loop {
        if let Some(t) = receiver.node.transfer(&id) {
            if t.status == Status::AwaitingDecision {
                break;
            }
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("timeout waiting for offer {id} to arrive");
        }
        let _ = tokio::time::timeout(Duration::from_millis(100), ev.recv()).await;
    }

    receiver
        .node
        .accept(id, AcceptOptions::default())
        .expect("accept failed");
    id
}

/// What's left of a transfer is deleted a moment after it's over.
pub fn assert_nothing_left(folder: &std::path::Path) {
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

/// Assert byte-exact output, zero staging leftovers, and zero unexpected files
/// inside `dest_dir`.
pub fn assert_received_tree_exact(dest_dir: &Path, expected: &[(String, Vec<u8>)]) {
    let mut expected_map: BTreeMap<String, &Vec<u8>> = BTreeMap::new();
    for (rel, data) in expected {
        expected_map.insert(rel.clone(), data);
    }

    assert_nothing_left(dest_dir);
    let mut found_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    collect_dir_files(dest_dir, dest_dir, &mut found_files);

    for (rel, exp) in &expected_map {
        let got = found_files
            .get(rel)
            .unwrap_or_else(|| panic!("missing expected file {rel} in {}", dest_dir.display()));
        assert_eq!(
            got.len(),
            exp.len(),
            "length mismatch in {rel}: got {} expected {}",
            got.len(),
            exp.len()
        );
        assert!(got == *exp, "content mismatch in {rel}");
    }

    assert_eq!(
        found_files.len(),
        expected_map.len(),
        "unexpected files in destination {}: {:?}",
        dest_dir.display(),
        found_files
            .keys()
            .filter(|k| !expected_map.contains_key(*k))
            .collect::<Vec<_>>()
    );
}

fn collect_dir_files(base: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with(".fileshare-"),
            "leftover staging path found: {}",
            entry.path().display()
        );
        let p = entry.path();
        if p.is_dir() {
            collect_dir_files(base, &p, out);
        } else {
            let rel = p
                .strip_prefix(base)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            out.insert(rel, std::fs::read(&p).unwrap());
        }
    }
}

pub fn assert_terminal_completed(sender: &Node, receiver: &Node, id: TransferId) {
    let st = sender.transfer(&id).expect("sender missing transfer");
    let rt = receiver.transfer(&id).expect("receiver missing transfer");
    assert_eq!(
        st.status,
        Status::Completed,
        "sender status: {:?}",
        st.status
    );
    assert_eq!(
        rt.status,
        Status::Completed,
        "receiver status: {:?}",
        rt.status
    );
    assert_eq!(st.bytes_done, st.bytes_total);
    assert_eq!(rt.bytes_done, rt.bytes_total);
    assert_eq!(st.bytes_total, rt.bytes_total);
}

pub fn replay_seed(default_seed: u64) -> u64 {
    std::env::var("FILESHARE_NETSIM_SEED")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(default_seed)
}

/// Helper to spawn a peer using custom `Transport` list (e.g. wrapped in MITM).
pub async fn spawn_custom_peer(
    name: &str,
    host: HostId,
    disc: MemDiscovery,
    cfg: NodeConfig,
    seed: [u8; 32],
    transports: Vec<(Arc<dyn Transport>, Vec<Address>)>,
) -> SimPeer {
    let root = tempfile::tempdir().unwrap();
    let mut cfg = cfg;
    cfg.state_dir = root.path().join("state");
    cfg.download_dir = root.path().join("downloads");
    let canary_outside = root.path().join("canary_outside.txt");
    let canary_bytes = b"DO_NOT_TOUCH_OUTSIDE_DESTINATION_CANARY_V2".to_vec();
    std::fs::write(&canary_outside, &canary_bytes).unwrap();
    std::fs::create_dir_all(&cfg.download_dir).unwrap();
    std::fs::create_dir_all(root.path().join("src")).unwrap();

    let mut builder =
        NodeBuilder::new(Identity::from_seed(seed), cfg.clone()).discovery(Arc::new(disc.clone()));
    for (t, addrs) in transports {
        for a in addrs {
            builder = builder.advertise(a);
        }
        builder = builder.transport(t);
    }
    let node = builder.start().await.expect("start custom node");
    node.announce().await;

    SimPeer {
        name: name.into(),
        root,
        seed,
        host,
        node,
        cfg,
        quic: None,
        relay: None,
        disc,
        canary_outside,
        canary_bytes,
    }
}

pub fn ipv4_pair() -> (IpAddr, IpAddr) {
    (v4(10, 0, 0, 1), v4(10, 0, 0, 2))
}
