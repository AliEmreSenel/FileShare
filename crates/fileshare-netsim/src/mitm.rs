//! Malicious-actor harness:
//! - Byte-stream MITM (`MitmTransport`) capable of dropping, replaying,
//!   reordering, bit-flipping, and injecting bytes into `Link` streams.
//! - Session recorder / replayer (`SessionRecorder`) to replay old session bytes.
//! - Protocol-level malicious server/peer (`MaliciousPeer`) that attempts
//!   manifest substitution, signature tampering, path-traversal manifests,
//!   chunk-hash substitution, forged chunk injection, and old-offer replay.

use crate::rng::SimRng;
use async_trait::async_trait;
use fileshare_core::{
    crypto::{self, HandshakeParams, SecureChannel, SecureSuite},
    id::PeerId,
    manifest::{chunk_hash, root, FileEntry, Manifest, SignedManifest, TransferId},
    transport::{Address, AsyncLink, Link, Listener, Transport},
    wire::{Msg, OfferReply},
    Identity, PROTOCOL_VERSION, PROTOCOL_VERSION_CUTS,
};
use std::{
    collections::VecDeque,
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::mpsc,
};

/// Stream-level man-in-the-middle fault policy applied to bytes passing
/// through a wrapped [`Link`].
#[derive(Clone, Debug)]
pub struct MitmStreamPolicy {
    pub active: bool,
    /// Probability `[0.0, 1.0]` of dropping a write chunk silently.
    pub drop_prob: f64,
    /// Probability `[0.0, 1.0]` of replaying a previously observed chunk.
    pub replay_prob: f64,
    /// Probability `[0.0, 1.0]` of buffering a chunk to reorder it behind the next one.
    pub reorder_prob: f64,
    /// Probability `[0.0, 1.0]` of flipping 1..=4 random bits in a chunk.
    pub flip_prob: f64,
    /// Probability `[0.0, 1.0]` of injecting random garbage bytes into the stream.
    pub inject_prob: f64,
    /// Optional byte threshold before MITM starts attacking (e.g. target mid-transfer).
    pub after_bytes: u64,
    /// Maximum number of chunks retained for replay.
    pub max_recorded_chunks: usize,
}

impl Default for MitmStreamPolicy {
    fn default() -> Self {
        Self {
            active: true,
            drop_prob: 0.0,
            replay_prob: 0.0,
            reorder_prob: 0.0,
            flip_prob: 0.0,
            inject_prob: 0.0,
            after_bytes: 0,
            max_recorded_chunks: 64,
        }
    }
}

/// Statistics observed by [`MitmTransport`].
#[derive(Clone, Debug, Default)]
pub struct MitmStats {
    pub chunks_seen: u64,
    pub bytes_seen: u64,
    pub dropped: u64,
    pub replayed: u64,
    pub reordered: u64,
    pub flipped: u64,
    pub injected: u64,
    pub recorded_sessions: usize,
}

/// Shared handle to control and inspect a [`MitmTransport`] at runtime.
#[derive(Clone)]
pub struct MitmController {
    inner: Arc<Mutex<MitmControllerInner>>,
}

struct MitmControllerInner {
    policy: MitmStreamPolicy,
    rng: SimRng,
    stats: MitmStats,
    /// Full recorded initiator->responder transcripts from past sessions.
    recorded_transcripts: Vec<Vec<u8>>,
    replay_next_session: bool,
}

impl MitmController {
    pub fn new(policy: MitmStreamPolicy, seed: u64) -> Self {
        Self {
            inner: Arc::new(Mutex::new(MitmControllerInner {
                policy,
                rng: SimRng::new(seed),
                stats: MitmStats::default(),
                recorded_transcripts: Vec::new(),
                replay_next_session: false,
            })),
        }
    }

    pub fn set_policy(&self, policy: MitmStreamPolicy) {
        self.inner.lock().unwrap().policy = policy;
    }

    pub fn set_active(&self, active: bool) {
        self.inner.lock().unwrap().policy.active = active;
    }

    /// When enabled, the next dialed link ignores the caller and replays a
    /// previously recorded session transcript instead.
    pub fn set_replay_next_session(&self, enable: bool) {
        self.inner.lock().unwrap().replay_next_session = enable;
    }

    pub fn stats(&self) -> MitmStats {
        let g = self.inner.lock().unwrap();
        let mut s = g.stats.clone();
        s.recorded_sessions = g.recorded_transcripts.len();
        s
    }

    pub fn recorded_transcript_count(&self) -> usize {
        self.inner.lock().unwrap().recorded_transcripts.len()
    }
}

/// A [`Transport`] wrapper placing an active MITM proxy on every dialed and
/// accepted [`Link`].
pub struct MitmTransport {
    inner: Arc<dyn Transport>,
    ctl: MitmController,
}

impl MitmTransport {
    pub fn wrap(inner: Arc<dyn Transport>, ctl: MitmController) -> Arc<Self> {
        Arc::new(Self { inner, ctl })
    }

    pub fn controller(&self) -> &MitmController {
        &self.ctl
    }
}

#[async_trait]
impl Transport for MitmTransport {
    fn name(&self) -> &'static str {
        self.inner.name()
    }

    fn schemes(&self) -> Vec<&'static str> {
        self.inner.schemes()
    }

    async fn dial(&self, addr: &Address) -> fileshare_core::Result<Link> {
        let link = self.inner.dial(addr).await?;
        let replay_bytes = {
            let mut g = self.ctl.inner.lock().unwrap();
            if g.replay_next_session && !g.recorded_transcripts.is_empty() {
                g.replay_next_session = false;
                Some(g.recorded_transcripts[0].clone())
            } else {
                None
            }
        };
        if let Some(bytes) = replay_bytes {
            // Pump the recorded transcript directly into the remote link, then close.
            let mut remote_io = link.io;
            tokio::spawn(async move {
                for chunk in bytes.chunks(1024) {
                    if remote_io.write_all(chunk).await.is_err() {
                        break;
                    }
                    let _ = remote_io.flush().await;
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            });
            // Give the local caller a dead/bogus duplex stream that times out/closes.
            let (_a, b) = tokio::io::duplex(4096);
            return Ok(Link {
                io: Box::new(b),
                info: link.info,
            });
        }
        Ok(wrap_link_mitm(link, self.ctl.clone(), true))
    }

    async fn listen(&self) -> fileshare_core::Result<Box<dyn Listener>> {
        let inner_l = self.inner.listen().await?;
        Ok(Box::new(MitmListener {
            inner: inner_l,
            ctl: self.ctl.clone(),
        }))
    }
}

struct MitmListener {
    inner: Box<dyn Listener>,
    ctl: MitmController,
}

#[async_trait]
impl Listener for MitmListener {
    async fn accept(&mut self) -> fileshare_core::Result<Link> {
        let link = self.inner.accept().await?;
        Ok(wrap_link_mitm(link, self.ctl.clone(), false))
    }

    fn addresses(&self) -> Vec<Address> {
        self.inner.addresses()
    }
}

fn wrap_link_mitm(link: Link, ctl: MitmController, record_outbound: bool) -> Link {
    let (local_end, proxy_end) = tokio::io::duplex(256 * 1024);
    let (mut p_read, mut p_write) = tokio::io::split(proxy_end);
    let (mut r_read, mut r_write) = tokio::io::split(link.io);

    // Local -> Remote (with MITM tampering + optional session recording).
    let ctl_out = ctl.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 16 * 1024];
        let mut history: VecDeque<Vec<u8>> = VecDeque::new();
        let mut reorder_slot: Option<Vec<u8>> = None;
        let mut session_log: Vec<u8> = Vec::new();
        let mut bytes_seen: u64 = 0;

        loop {
            let n = match p_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            let chunk = buf[..n].to_vec();
            if record_outbound && session_log.len() < 256 * 1024 {
                session_log.extend_from_slice(&chunk);
            }

            let mut to_send: Vec<Vec<u8>> = Vec::new();
            {
                let mut g = ctl_out.inner.lock().unwrap();
                let p = g.policy.clone();
                let rng = g.rng.clone();
                g.stats.chunks_seen += 1;
                g.stats.bytes_seen += n as u64;
                bytes_seen += n as u64;

                if !p.active || bytes_seen <= p.after_bytes {
                    if let Some(prev) = reorder_slot.take() {
                        to_send.push(prev);
                    }
                    to_send.push(chunk);
                } else {
                    if p.max_recorded_chunks > 0 {
                        if history.len() >= p.max_recorded_chunks {
                            history.pop_front();
                        }
                        history.push_back(chunk.clone());
                    }

                    if p.drop_prob > 0.0 && rng.chance(p.drop_prob) {
                        g.stats.dropped += 1;
                    } else {
                        let mut mutated = chunk;
                        if p.flip_prob > 0.0 && !mutated.is_empty() && rng.chance(p.flip_prob) {
                            let bits = rng.gen_range_usize(1, 5);
                            rng.flip_bits(&mut mutated, bits);
                            g.stats.flipped += 1;
                        }
                        if p.reorder_prob > 0.0 && rng.chance(p.reorder_prob) {
                            if let Some(prev) = reorder_slot.replace(mutated) {
                                to_send.push(prev);
                            }
                            g.stats.reordered += 1;
                        } else {
                            to_send.push(mutated);
                            if let Some(prev) = reorder_slot.take() {
                                to_send.push(prev);
                            }
                        }
                    }

                    if p.replay_prob > 0.0 && !history.is_empty() && rng.chance(p.replay_prob) {
                        let idx = rng.choose_index(history.len());
                        to_send.push(history[idx].clone());
                        g.stats.replayed += 1;
                    }

                    if p.inject_prob > 0.0 && rng.chance(p.inject_prob) {
                        let len = rng.gen_range_usize(8, 128);
                        to_send.push(rng.random_bytes(len));
                        g.stats.injected += 1;
                    }
                }
            }

            for out in to_send {
                if r_write.write_all(&out).await.is_err() {
                    break;
                }
            }
            let _ = r_write.flush().await;
        }

        if let Some(prev) = reorder_slot {
            let _ = r_write.write_all(&prev).await;
            let _ = r_write.flush().await;
        }
        if record_outbound && !session_log.is_empty() {
            let mut g = ctl_out.inner.lock().unwrap();
            if g.recorded_transcripts.len() < 8 {
                g.recorded_transcripts.push(session_log);
            }
        }
    });

    // Remote -> Local (clean pass-through so we can test unidirectional or bidirectional).
    tokio::spawn(async move {
        let _ = tokio::io::copy(&mut r_read, &mut p_write).await;
    });

    Link {
        io: Box::new(local_end),
        info: link.info,
    }
}

/// Wrapper for [`AsyncLink`] that reads exact bytes or inspects protocol traffic.
pub struct RecordingLink {
    inner: Box<dyn AsyncLink>,
    transcript: Arc<Mutex<Vec<u8>>>,
}

impl RecordingLink {
    pub fn new(inner: Box<dyn AsyncLink>) -> (Self, Arc<Mutex<Vec<u8>>>) {
        let t = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                inner,
                transcript: t.clone(),
            },
            t,
        )
    }
}

impl AsyncRead for RecordingLink {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let newly = &buf.filled()[before..];
            if !newly.is_empty() {
                self.transcript.lock().unwrap().extend_from_slice(newly);
            }
        }
        res
    }
}

impl AsyncWrite for RecordingLink {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Protocol-level attack modes executed by [`MaliciousServerPeer`].
#[derive(Clone, Debug)]
pub enum MaliciousAttack {
    /// Send a valid `SignedManifest` signed by `other_sender` (not matching the
    /// Noise session identity).
    WrongSenderSignedManifest { other_sender: Identity },
    /// Flip a byte inside `SignedManifest.bytes` so the signature fails.
    TamperedManifestBytes,
    /// Send a signed manifest with a path-traversal filename (`../escape.txt`).
    PathTraversalManifest,
    /// Send a valid signed manifest, wait for `OfferReply::Accept`, then reply
    /// to `GetChunkMap` with substituted chunk hashes that aren't those of the root.
    SubstituteChunkHashes,
    /// Send a valid signed manifest and valid chunk hashes, wait for
    /// `Msg::Request`, then reply with forged chunk bytes (`0xDEADBEEF...`).
    SubstituteChunkData,
    /// Replay an already-captured `Msg::Offer` (or old `SignedManifest`) with
    /// mismatched digest / stale session state.
    ReplayManifest(SignedManifest),
}

/// A malicious protocol peer/server running over a real `Transport` + Noise XX
/// channel to test `fileshare-core`'s cryptographic and integrity defenses.
pub struct MaliciousServerPeer {
    pub identity: Identity,
    suites: Vec<Arc<dyn SecureSuite>>,
}

impl MaliciousServerPeer {
    pub fn new(identity: Identity) -> Self {
        Self {
            identity,
            suites: vec![
                Arc::new(crypto::noise::NoiseXx),
                Arc::new(crypto::noise::NoiseXxAesGcm),
            ],
        }
    }

    pub fn peer_id(&self) -> PeerId {
        self.identity.peer_id()
    }

    /// Connect to `target_addr` (expecting `victim_peer`) and execute `attack`.
    /// Returns the `TransferId` used in the attack and any protocol messages
    /// observed back from the victim before disconnect/failure.
    pub async fn run_attack(
        &self,
        transport: Arc<dyn Transport>,
        target_addr: &Address,
        victim_peer: PeerId,
        attack: MaliciousAttack,
    ) -> fileshare_core::Result<(TransferId, Vec<Msg>)> {
        let link = transport.dial(target_addr).await?;
        let mut ch: SecureChannel = crypto::connect(
            &self.suites,
            link,
            &self.identity,
            &HandshakeParams {
                expect: Some(victim_peer),
                pake: None,
            },
        )
        .await?;

        ch.tx
            .send(
                &Msg::Hello {
                    version: PROTOCOL_VERSION,
                    agent: "malicious-relay/1.0".into(),
                    features: vec!["resume".into()],
                }
                .encode()?,
            )
            .await?;

        // Two chunks: the hash of a single one is known by the offer.
        let real_data = b"verified-authentic-payload-bytes-for-test".repeat(160);
        let chunk_size = 4096u32;
        let real_chunks: Vec<_> = real_data.chunks(chunk_size as usize).collect();
        let real_list = real_chunks.iter().map(|c| (c.len() as u32, chunk_hash(c)));
        let real_list: Vec<_> = real_list.collect();
        let size = real_data.len() as u64;
        let real_root = root(PROTOCOL_VERSION_CUTS, chunk_size, size, &real_list);
        let tid = TransferId::random();

        let (signed_manifest, effective_tid) = match &attack {
            MaliciousAttack::WrongSenderSignedManifest { other_sender } => {
                let m = Manifest {
                    version: PROTOCOL_VERSION_CUTS,
                    transfer_id: tid,
                    sender: other_sender.peer_id(),
                    recipient: Some(victim_peer),
                    created_at: 0,
                    chunk_size,
                    files: vec![FileEntry {
                        path: "secret.bin".into(),
                        size: real_data.len() as u64,
                        root: real_root,
                        mode: None,
                        mtime: None,
                        mime: None,
                    }],
                    message: Some("forged sender".into()),
                    part: None,
                    share: None,
                };
                (m.sign(other_sender)?, tid)
            }
            MaliciousAttack::TamperedManifestBytes => {
                let m = Manifest {
                    version: PROTOCOL_VERSION_CUTS,
                    transfer_id: tid,
                    sender: self.identity.peer_id(),
                    recipient: Some(victim_peer),
                    created_at: 0,
                    chunk_size,
                    files: vec![FileEntry {
                        path: "tampered.bin".into(),
                        size: real_data.len() as u64,
                        root: real_root,
                        mode: None,
                        mtime: None,
                        mime: None,
                    }],
                    message: None,
                    part: None,
                    share: None,
                };
                let mut s = m.sign(&self.identity)?;
                let last = s.bytes.len() - 1;
                s.bytes[last] ^= 0x55;
                (s, tid)
            }
            MaliciousAttack::PathTraversalManifest => {
                let m = Manifest {
                    version: PROTOCOL_VERSION_CUTS,
                    transfer_id: tid,
                    sender: self.identity.peer_id(),
                    recipient: Some(victim_peer),
                    created_at: 0,
                    chunk_size,
                    files: vec![FileEntry {
                        path: "../escaped.bin".into(),
                        size: real_data.len() as u64,
                        root: real_root,
                        mode: None,
                        mtime: None,
                        mime: None,
                    }],
                    message: None,
                    part: None,
                    share: None,
                };
                // Sign raw bytes bypassing Manifest::validate() to test receiver validation.
                let bytes = postcard::to_stdvec(&m)?;
                let mut input = b"fileshare v2 manifest\0".to_vec();
                input.extend_from_slice(&bytes);
                let sig = self.identity.sign(&input).to_vec();
                (SignedManifest { bytes, sig }, tid)
            }
            MaliciousAttack::SubstituteChunkHashes | MaliciousAttack::SubstituteChunkData => {
                let m = Manifest {
                    version: PROTOCOL_VERSION_CUTS,
                    transfer_id: tid,
                    sender: self.identity.peer_id(),
                    recipient: Some(victim_peer),
                    created_at: 0,
                    chunk_size,
                    files: vec![FileEntry {
                        path: "payload.bin".into(),
                        size: real_data.len() as u64,
                        root: real_root,
                        mode: None,
                        mtime: None,
                        mime: None,
                    }],
                    message: Some("attack".into()),
                    part: None,
                    share: None,
                };
                (m.sign(&self.identity)?, tid)
            }
            MaliciousAttack::ReplayManifest(old) => {
                let m: Manifest = postcard::from_bytes(&old.bytes)?;
                (old.clone(), m.transfer_id)
            }
        };

        ch.tx
            .send(
                &Msg::Offer {
                    manifest: signed_manifest,
                }
                .encode()?,
            )
            .await?;

        let mut observed = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline {
            let Ok(res) = tokio::time::timeout(Duration::from_millis(500), ch.rx.recv()).await
            else {
                break;
            };
            let Ok(bytes) = res else {
                break;
            };
            let Ok(msg) = Msg::decode(&bytes) else {
                break;
            };
            observed.push(msg.clone());
            match (&attack, msg) {
                (MaliciousAttack::SubstituteChunkHashes, Msg::GetChunkMap { id, file, .. })
                    if id == effective_tid =>
                {
                    let bogus = real_list.iter().map(|c| (c.0, [0xAA; 32]));
                    let _ = ch
                        .tx
                        .send(
                            &Msg::ChunkMap {
                                id,
                                file,
                                start: 0,
                                chunks: bogus.collect(),
                            }
                            .encode()?,
                        )
                        .await;
                }
                (MaliciousAttack::SubstituteChunkData, Msg::GetChunkMap { id, file, .. })
                    if id == effective_tid =>
                {
                    let _ = ch
                        .tx
                        .send(
                            &Msg::ChunkMap {
                                id,
                                file,
                                start: 0,
                                chunks: real_list.clone(),
                            }
                            .encode()?,
                        )
                        .await;
                }
                (MaliciousAttack::SubstituteChunkData, Msg::Request { id, file, ranges })
                    if id == effective_tid =>
                {
                    for r in ranges {
                        for i in 0..r.count {
                            let index = r.start + i as u64;
                            let Some(real) = real_chunks.get(index as usize) else {
                                continue;
                            };
                            let forged = vec![0xDEu8; real.len()];
                            let _ = ch
                                .tx
                                .send(
                                    &Msg::Chunk {
                                        id,
                                        file,
                                        index,
                                        data: forged,
                                    }
                                    .encode()?,
                                )
                                .await;
                        }
                    }
                }
                (
                    _,
                    Msg::OfferReply {
                        reply: OfferReply::Reject { .. },
                        ..
                    },
                ) => break,
                _ => {}
            }
        }

        Ok((effective_tid, observed))
    }
}

/// Helper to spawn a passive MITM channel logger/injector on top of a `mpsc` if needed.
pub fn _mitm_marker(_tx: mpsc::UnboundedSender<()>) {}
