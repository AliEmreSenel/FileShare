//! Malicious-actor harness:
//! - Byte-stream MITM (`MitmTransport`) capable of dropping, replaying,
//!   reordering, bit-flipping, and injecting bytes into `Link` streams.
//! - A session that says whatever a test wants it to ([`rude_session`]).

use crate::rng::SimRng;
use async_trait::async_trait;
use fileshare_core::{
    crypto::{self, HandshakeParams, SecureChannel},
    id::PeerId,
    transport::{Address, Link, Listener, Transport},
    wire::Msg,
    Identity, PROTOCOL_VERSION,
};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
            let (mut remote_io, ctl) = (link.io, self.ctl.clone());
            tokio::spawn(async move {
                for chunk in bytes.chunks(1024) {
                    if remote_io.write_all(chunk).await.is_err() {
                        break;
                    }
                    let _ = remote_io.flush().await;
                    ctl.inner.lock().unwrap().stats.replayed += 1;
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

/// A session with `victim` that says whatever it's told to: for someone who doesn't keep to the
/// rules. What's sent is up to them: [`Msg::encode`] refuses what nobody should send.
pub async fn rude_session(
    who: &Identity,
    transport: &dyn Transport,
    at: &Address,
    victim: PeerId,
) -> fileshare_core::Result<SecureChannel> {
    let link = transport.dial(at).await?;
    let to = HandshakeParams {
        expect: Some(victim),
        pake: None,
    };
    let mut ch = crypto::connect(&crypto::noise::suites(), link, who, &to).await?;
    let hello = Msg::Hello {
        version: PROTOCOL_VERSION,
        agent: "rude/1.0".into(),
        features: Vec::new(),
    };
    ch.tx.send(&hello.encode()?).await?;
    Ok(ch)
}
