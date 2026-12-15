//! Packet-level link impairments: latency, jitter, bandwidth pacing, MTU,
//! IID and Gilbert-Elliott bursty loss, duplication, reordering, corruption,
//! and truncation.

use crate::rng::SimRng;
use bytes::{Bytes, BytesMut};
use std::time::Duration;
use tokio::time::Instant;

/// Packet loss model for a single link direction.
#[derive(Clone, Debug, PartialEq, Default)]
pub enum LossModel {
    /// No packet loss.
    #[default]
    None,
    /// Independent, identically distributed drop probability in `[0.0, 1.0]`.
    Iid(f64),
    /// Two-state Markov chain (Good / Bad) for bursty packet loss.
    GilbertElliott {
        /// Transition probability Good -> Bad per packet.
        p_good_to_bad: f64,
        /// Transition probability Bad -> Good per packet.
        p_bad_to_good: f64,
        /// Drop probability while in Good state.
        loss_good: f64,
        /// Drop probability while in Bad state.
        loss_bad: f64,
    },
}

/// Characteristics of a single unidirectional link between two endpoints.
#[derive(Clone, Debug)]
pub struct LinkProfile {
    /// Base one-way propagation delay.
    pub latency: Duration,
    /// Maximum additional random jitter in `[0, jitter]`.
    pub jitter: Duration,
    /// Optional serialization rate limit in bits per second.
    pub bandwidth_bps: Option<u64>,
    /// Maximum queue backlog in packets before tail-drop (`None` = unlimited).
    pub max_queue_packets: Option<usize>,
    /// Maximum packet payload/datagram size in bytes (`None` = unlimited).
    pub mtu: Option<usize>,
    /// Packet loss model.
    pub loss: LossModel,
    /// Probability `[0.0, 1.0]` of duplicating a surviving packet.
    pub duplicate_prob: f64,
    /// Probability `[0.0, 1.0]` of delaying a packet to induce reordering.
    pub reorder_prob: f64,
    /// Extra delay applied when `reorder_prob` triggers.
    pub reorder_delay: Duration,
    /// Probability `[0.0, 1.0]` of flipping `1..=corrupt_max_bits` bits.
    pub corrupt_prob: f64,
    /// Maximum random bit flips when corruption triggers.
    pub corrupt_max_bits: usize,
    /// Probability `[0.0, 1.0]` of truncating a packet to a shorter length.
    pub truncate_prob: f64,
    /// Whether this link direction is currently down (drops all packets).
    pub down: bool,
}

impl Default for LinkProfile {
    fn default() -> Self {
        Self {
            latency: Duration::from_millis(5),
            jitter: Duration::ZERO,
            bandwidth_bps: None,
            max_queue_packets: None,
            mtu: Some(1500),
            loss: LossModel::None,
            duplicate_prob: 0.0,
            reorder_prob: 0.0,
            reorder_delay: Duration::from_millis(40),
            corrupt_prob: 0.0,
            corrupt_max_bits: 3,
            truncate_prob: 0.0,
            down: false,
        }
    }
}

impl LinkProfile {
    /// Construct a symmetric pair of profiles (forward, reverse).
    pub fn symmetric(profile: LinkProfile) -> (LinkProfile, LinkProfile) {
        (profile.clone(), profile)
    }

    /// Helper for a clean LAN-like link.
    pub fn lan() -> Self {
        Self {
            latency: Duration::from_millis(1),
            mtu: Some(1500),
            ..Default::default()
        }
    }

    /// Helper for a typical WAN link.
    pub fn wan() -> Self {
        Self {
            latency: Duration::from_millis(25),
            jitter: Duration::from_millis(5),
            bandwidth_bps: Some(50_000_000),
            mtu: Some(1500),
            ..Default::default()
        }
    }
}

/// Outcome of evaluating a packet against one directional link.
#[derive(Debug)]
pub struct LinkOutcome {
    /// Delivery instances `(deliver_at, mutated_payload)`.
    /// Empty means dropped; 1 means normal; 2 means duplicated.
    pub deliveries: Vec<(Instant, Bytes)>,
    pub dropped_loss: bool,
    pub dropped_mtu: bool,
    pub dropped_down: bool,
    pub dropped_queue: bool,
    pub corrupted: bool,
    pub truncated: bool,
    pub duplicated: bool,
    pub reordered: bool,
}

/// Mutable per-direction runtime state (Gilbert-Elliott Markov state + tx pacing).
#[derive(Clone, Debug)]
pub struct DirectionalState {
    pub profile: LinkProfile,
    /// `true` = Good state, `false` = Bad state for Gilbert-Elliott.
    ge_good: bool,
    /// Time at which the serialized egress queue becomes idle.
    tx_free_at: Instant,
}

impl DirectionalState {
    pub fn new(profile: LinkProfile, now: Instant) -> Self {
        Self {
            profile,
            ge_good: true,
            tx_free_at: now,
        }
    }

    pub fn set_profile(&mut self, profile: LinkProfile) {
        self.profile = profile;
    }

    /// Process an outbound packet at `now` using deterministic `rng`.
    pub fn process(&mut self, payload: Bytes, now: Instant, rng: &SimRng) -> LinkOutcome {
        let mut out = LinkOutcome {
            deliveries: Vec::new(),
            dropped_loss: false,
            dropped_mtu: false,
            dropped_down: false,
            dropped_queue: false,
            corrupted: false,
            truncated: false,
            duplicated: false,
            reordered: false,
        };

        if self.profile.down {
            out.dropped_down = true;
            return out;
        }

        if let Some(mtu) = self.profile.mtu {
            if payload.len() > mtu {
                out.dropped_mtu = true;
                return out;
            }
        }

        if self.should_drop_loss(rng) {
            out.dropped_loss = true;
            return out;
        }

        // Bandwidth serialization / queue model.
        let tx_start = if self.tx_free_at > now {
            self.tx_free_at
        } else {
            now
        };
        if let (Some(bps), Some(max_q)) =
            (self.profile.bandwidth_bps, self.profile.max_queue_packets)
        {
            if bps > 0 {
                let queued_dur = tx_start.saturating_duration_since(now);
                // Approximate queue depth in ~MTU packets.
                let pkt_bytes = self.profile.mtu.unwrap_or(1500).max(256) as f64;
                let pkt_dur_secs = (pkt_bytes * 8.0) / bps as f64;
                let est_pkts = (queued_dur.as_secs_f64() / pkt_dur_secs.max(1e-9)).floor() as usize;
                if est_pkts >= max_q {
                    out.dropped_queue = true;
                    return out;
                }
            }
        }
        let serialization = match self.profile.bandwidth_bps {
            Some(bps) if bps > 0 => {
                let nanos = ((payload.len() as u128) * 8 * 1_000_000_000) / (bps as u128);
                Duration::from_nanos(nanos.min(u64::MAX as u128) as u64)
            }
            _ => Duration::ZERO,
        };
        let tx_end = tx_start + serialization;
        self.tx_free_at = tx_end;

        // Mutate payload (truncation / bit corruption).
        let mut data = payload;
        if self.profile.truncate_prob > 0.0
            && data.len() > 1
            && rng.chance(self.profile.truncate_prob)
        {
            let new_len = rng.gen_range_usize(1, data.len());
            data = data.slice(0..new_len);
            out.truncated = true;
        }
        if self.profile.corrupt_prob > 0.0
            && !data.is_empty()
            && rng.chance(self.profile.corrupt_prob)
        {
            let max_bits = self.profile.corrupt_max_bits.max(1);
            let bits = rng.gen_range_usize(1, max_bits + 1);
            let mut mut_buf = BytesMut::from(data.as_ref());
            rng.flip_bits(&mut mut_buf, bits);
            data = mut_buf.freeze();
            out.corrupted = true;
        }

        // Propagation delay + jitter + optional reordering.
        let mut delay = self.profile.latency + rng.gen_duration(self.profile.jitter);
        if self.profile.reorder_prob > 0.0 && rng.chance(self.profile.reorder_prob) {
            delay += rng.gen_duration_between(
                self.profile.reorder_delay / 2,
                self.profile.reorder_delay.max(Duration::from_millis(1)),
            );
            out.reordered = true;
        }
        let deliver_at = tx_end + delay;
        out.deliveries.push((deliver_at, data.clone()));

        if self.profile.duplicate_prob > 0.0 && rng.chance(self.profile.duplicate_prob) {
            let extra = rng.gen_duration(self.profile.jitter.max(Duration::from_millis(2)));
            out.deliveries.push((deliver_at + extra, data));
            out.duplicated = true;
        }

        out
    }

    fn should_drop_loss(&mut self, rng: &SimRng) -> bool {
        match self.profile.loss {
            LossModel::None => false,
            LossModel::Iid(p) => rng.chance(p),
            LossModel::GilbertElliott {
                p_good_to_bad,
                p_bad_to_good,
                loss_good,
                loss_bad,
            } => {
                if self.ge_good {
                    if rng.chance(p_good_to_bad) {
                        self.ge_good = false;
                    }
                } else if rng.chance(p_bad_to_good) {
                    self.ge_good = true;
                }
                let p_drop = if self.ge_good { loss_good } else { loss_bad };
                rng.chance(p_drop)
            }
        }
    }
}
