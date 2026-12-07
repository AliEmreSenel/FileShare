//! IPFS / libp2p Kademlia discovery backend.
//!
//! Runs a `rust-libp2p` swarm on a dedicated background Tokio task with bounded
//! connections, bounded record store memory, and periodic record refresh.
//! Records are stored under `/fileshare/v2/peer/<32-byte PeerId>` and verified
//! via [`SignedPeerRecord::verify`] on lookup.

use crate::{
    common::{decode_and_verify_record, encode_signed_record, verify_now, MAX_WIRE_RECORD_BYTES},
    config::KadConfig,
};
use async_trait::async_trait;
use fileshare_core::{
    discovery::{Discovery, SignedPeerRecord},
    store::now_secs,
    Error, Identity, PeerId, Result,
};
use futures::StreamExt;
use libp2p::{
    connection_limits::{self, ConnectionLimits},
    identify,
    kad::{
        self,
        store::{MemoryStore, MemoryStoreConfig},
        GetRecordOk, Mode, QueryId, QueryResult, Quorum, Record, RecordKey,
    },
    multiaddr::Protocol,
    noise,
    swarm::{NetworkBehaviour, SwarmEvent},
    tcp, yamux, Multiaddr, PeerId as Libp2pPeerId, StreamProtocol, Swarm, SwarmBuilder,
};
use std::{collections::HashMap, time::Duration};
use tokio::sync::{mpsc, oneshot, watch};

/// Prefix for FileShare peer records in Kademlia.
pub const KAD_PEER_KEY_PREFIX: &[u8] = b"/fileshare/v2/peer/";
/// Bounded command channel capacity to the swarm task.
const CMD_CHANNEL_CAP: usize = 64;
/// Maximum concurrent in-flight Kademlia queries tracked by the swarm task.
const MAX_PENDING_QUERIES: usize = 32;

/// Compute the Kademlia [`RecordKey`] for a [`PeerId`]:
/// `/fileshare/v2/peer/<peer id bytes>`.
pub fn peer_record_key(peer: &PeerId) -> RecordKey {
    let mut raw = Vec::with_capacity(KAD_PEER_KEY_PREFIX.len() + 32);
    raw.extend_from_slice(KAD_PEER_KEY_PREFIX);
    raw.extend_from_slice(peer.as_bytes());
    RecordKey::from(raw)
}

mod behaviour {
    #![allow(unreachable_code)]
    use super::*;

    #[derive(NetworkBehaviour)]
    pub(super) struct KadBehaviour {
        pub(super) kad: kad::Behaviour<MemoryStore>,
        pub(super) identify: identify::Behaviour,
        pub(super) limits: connection_limits::Behaviour,
    }
}
use behaviour::{KadBehaviour, KadBehaviourEvent};

enum KadCommand {
    Publish {
        key: RecordKey,
        value: Vec<u8>,
        reply: oneshot::Sender<Result<()>>,
    },
    Lookup {
        key: RecordKey,
        expected_peer: PeerId,
        reply: oneshot::Sender<Result<Vec<SignedPeerRecord>>>,
    },
    Info {
        reply: oneshot::Sender<KadSwarmInfo>,
    },
    AddPeer {
        peer: Libp2pPeerId,
        addr: Multiaddr,
        reply: oneshot::Sender<Result<()>>,
    },
}

/// Runtime info about the Kademlia swarm (useful for tests and diagnostics).
#[derive(Clone, Debug)]
pub struct KadSwarmInfo {
    pub local_peer_id: Libp2pPeerId,
    pub listen_addrs: Vec<Multiaddr>,
}

struct PendingGet {
    expected_peer: PeerId,
    records: Vec<SignedPeerRecord>,
    reply: oneshot::Sender<Result<Vec<SignedPeerRecord>>>,
}

/// IPFS / libp2p Kademlia discovery backend.
pub struct KadDiscovery {
    config: KadConfig,
    identity: Identity,
    cmd_tx: mpsc::Sender<KadCommand>,
    shutdown_tx: watch::Sender<bool>,
}

impl KadDiscovery {
    /// Spawn the libp2p Kademlia swarm on a dedicated Tokio task.
    pub fn new(config: KadConfig, identity: &Identity) -> Result<Self> {
        let mut kad_seed = blake3::derive_key("fileshare v2 kad identity", &identity.seed());
        let keypair = libp2p::identity::Keypair::ed25519_from_bytes(&mut kad_seed)
            .map_err(|e| Error::Other(format!("failed to derive libp2p identity: {e}")))?;

        let proto = StreamProtocol::try_from_owned(config.protocol_name.clone())
            .map_err(|e| Error::malformed(format!("invalid kad protocol_name: {e}")))?;

        let parsed_bootstraps = parse_bootstrap_peers(&config.bootstrap_peers)?;
        let parsed_listens: Vec<Multiaddr> = config
            .listen_addrs
            .iter()
            .map(|s| {
                s.parse::<Multiaddr>()
                    .map_err(|e| Error::malformed(format!("invalid kad listen_addr {s:?}: {e}")))
            })
            .collect::<Result<Vec<_>>>()?;

        let query_timeout = Duration::from_secs(config.query_timeout_secs.max(1));
        let max_records = config.max_records.max(16);
        let max_conns = config.max_connections.max(4);
        let server_mode = config.server_mode;
        let proto_for_behaviour = proto.clone();

        let mut swarm = SwarmBuilder::with_existing_identity(keypair)
            .with_tokio()
            .with_tcp(
                tcp::Config::default(),
                noise::Config::new,
                yamux::Config::default,
            )
            .map_err(|e| Error::Other(format!("libp2p tcp init failed: {e}")))?
            .with_quic()
            .with_dns()
            .map_err(|e| Error::Other(format!("libp2p dns init failed: {e}")))?
            .with_behaviour(move |key| {
                let local_id = key.public().to_peer_id();
                let store_cfg = MemoryStoreConfig {
                    max_records,
                    max_value_bytes: MAX_WIRE_RECORD_BYTES,
                    max_providers_per_key: 20,
                    max_provided_keys: 256,
                };
                let store = MemoryStore::with_config(local_id, store_cfg);
                let mut kad_cfg = kad::Config::new(proto_for_behaviour);
                kad_cfg.set_query_timeout(query_timeout);
                // Refresh is handled explicitly by our bounded background timer.
                kad_cfg.set_publication_interval(None);
                let mut kad = kad::Behaviour::with_config(local_id, store, kad_cfg);
                kad.set_mode(Some(if server_mode {
                    Mode::Server
                } else {
                    Mode::Client
                }));

                let identify = identify::Behaviour::new(identify::Config::new(
                    "/fileshare/id/2.0.0".to_string(),
                    key.public(),
                ));

                let limits = connection_limits::Behaviour::new(
                    ConnectionLimits::default()
                        .with_max_pending_incoming(Some(16))
                        .with_max_pending_outgoing(Some(16))
                        .with_max_established_incoming(Some(max_conns))
                        .with_max_established_outgoing(Some(max_conns))
                        .with_max_established_per_peer(Some(2)),
                );

                KadBehaviour {
                    kad,
                    identify,
                    limits,
                }
            })
            .map_err(|e| Error::Other(format!("libp2p behaviour init failed: {e}")))?
            .with_swarm_config(|cfg| cfg.with_idle_connection_timeout(Duration::from_secs(30)))
            .build();

        for addr in parsed_listens {
            swarm
                .listen_on(addr)
                .map_err(|e| Error::Other(format!("libp2p listen_on failed: {e}")))?;
        }

        let has_bootstrap = !parsed_bootstraps.is_empty();
        for (peer, addr) in parsed_bootstraps {
            swarm.behaviour_mut().kad.add_address(&peer, addr);
        }
        if has_bootstrap {
            let _ = swarm.behaviour_mut().kad.bootstrap();
        }

        let (cmd_tx, cmd_rx) = mpsc::channel(CMD_CHANNEL_CAP);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let refresh_secs = config.refresh_interval_secs;

        tokio::spawn(run_swarm_task(swarm, cmd_rx, shutdown_rx, refresh_secs));

        Ok(Self {
            config,
            identity: identity.clone(),
            cmd_tx,
            shutdown_tx,
        })
    }

    /// Return the local libp2p PeerId and active listening multiaddrs.
    pub async fn swarm_info(&self) -> Result<KadSwarmInfo> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(KadCommand::Info { reply: tx })
            .await
            .map_err(|_| Error::Closed)?;
        rx.await.map_err(|_| Error::Closed)
    }

    /// Add a known Kademlia peer address directly (useful for local tests).
    pub async fn add_peer(&self, peer: Libp2pPeerId, addr: Multiaddr) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(KadCommand::AddPeer {
                peer,
                addr,
                reply: tx,
            })
            .await
            .map_err(|_| Error::Closed)?;
        rx.await.map_err(|_| Error::Closed)?
    }
}

impl Drop for KadDiscovery {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

#[async_trait]
impl Discovery for KadDiscovery {
    fn name(&self) -> &'static str {
        "kad"
    }

    async fn publish(&self, record: &SignedPeerRecord) -> Result<()> {
        let parsed = verify_now(record, Some(&self.identity.peer_id()))?;
        let key = peer_record_key(&parsed.peer);
        let value = encode_signed_record(record)?;

        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(KadCommand::Publish {
                key,
                value,
                reply: tx,
            })
            .await
            .map_err(|_| Error::Closed)?;

        let timeout = Duration::from_secs(self.config.query_timeout_secs.max(1) + 2);
        tokio::time::timeout(timeout, rx)
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(|_| Error::Closed)?
    }

    async fn lookup(&self, peer: &PeerId) -> Result<Vec<SignedPeerRecord>> {
        let key = peer_record_key(peer);
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(KadCommand::Lookup {
                key,
                expected_peer: *peer,
                reply: tx,
            })
            .await
            .map_err(|_| Error::Closed)?;

        let timeout = Duration::from_secs(self.config.query_timeout_secs.max(1) + 2);
        tokio::time::timeout(timeout, rx)
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(|_| Error::Closed)?
    }
}

async fn run_swarm_task(
    mut swarm: Swarm<KadBehaviour>,
    mut cmd_rx: mpsc::Receiver<KadCommand>,
    mut shutdown_rx: watch::Receiver<bool>,
    refresh_interval_secs: u64,
) {
    let mut pending_puts: HashMap<QueryId, oneshot::Sender<Result<()>>> = HashMap::new();
    let mut pending_gets: HashMap<QueryId, PendingGet> = HashMap::new();
    let mut latest_record: Option<(RecordKey, Vec<u8>)> = None;
    let mut listen_addrs: Vec<Multiaddr> = Vec::new();

    let refresh_period = if refresh_interval_secs > 0 {
        Duration::from_secs(refresh_interval_secs.max(10))
    } else {
        Duration::from_secs(3600 * 24 * 365)
    };
    let mut refresh_tick = tokio::time::interval(refresh_period);
    refresh_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Consume immediate initial tick.
    refresh_tick.tick().await;

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => break,
            _ = refresh_tick.tick(), if refresh_interval_secs > 0 => {
                if let Some((ref key, ref value)) = latest_record {
                    let rec = Record::new(key.clone(), value.clone());
                    let _ = swarm.behaviour_mut().kad.put_record(rec, Quorum::One);
                }
            }
            Some(cmd) = cmd_rx.recv() => {
                match cmd {
                    KadCommand::Publish { key, value, reply } => {
                        if pending_puts.len() + pending_gets.len() >= MAX_PENDING_QUERIES {
                            let _ = reply.send(Err(Error::Other("kad query queue full".into())));
                            continue;
                        }
                        latest_record = Some((key.clone(), value.clone()));
                        let rec = Record::new(key, value);
                        match swarm.behaviour_mut().kad.put_record(rec, Quorum::One) {
                            Ok(qid) => {
                                pending_puts.insert(qid, reply);
                            }
                            Err(e) => {
                                let _ = reply.send(Err(Error::Other(format!("kad put_record failed: {e}"))));
                            }
                        }
                    }
                    KadCommand::Lookup { key, expected_peer, reply } => {
                        if pending_puts.len() + pending_gets.len() >= MAX_PENDING_QUERIES {
                            let _ = reply.send(Err(Error::Other("kad query queue full".into())));
                            continue;
                        }
                        let qid = swarm.behaviour_mut().kad.get_record(key);
                        pending_gets.insert(qid, PendingGet {
                            expected_peer,
                            records: Vec::new(),
                            reply,
                        });
                    }
                    KadCommand::Info { reply } => {
                        let _ = reply.send(KadSwarmInfo {
                            local_peer_id: *swarm.local_peer_id(),
                            listen_addrs: listen_addrs.clone(),
                        });
                    }
                    KadCommand::AddPeer { peer, addr, reply } => {
                        swarm.behaviour_mut().kad.add_address(&peer, addr);
                        let _ = swarm.behaviour_mut().kad.bootstrap();
                        let _ = reply.send(Ok(()));
                    }
                }
            }
            ev = swarm.select_next_some() => {
                match ev {
                    SwarmEvent::NewListenAddr { address, .. } => {
                        if !listen_addrs.contains(&address) {
                            listen_addrs.push(address);
                        }
                    }
                    SwarmEvent::ExpiredListenAddr { address, .. } => {
                        listen_addrs.retain(|a| a != &address);
                    }
                    SwarmEvent::Behaviour(KadBehaviourEvent::Identify(
                        identify::Event::Received { peer_id, info, .. },
                    )) => {
                        for addr in info.listen_addrs {
                            swarm.behaviour_mut().kad.add_address(&peer_id, addr);
                        }
                    }
                    SwarmEvent::Behaviour(KadBehaviourEvent::Kad(
                        kad::Event::OutboundQueryProgressed { id, result, step, .. },
                    )) => {
                        match result {
                            QueryResult::PutRecord(res) => {
                                if let Some(reply) = pending_puts.remove(&id) {
                                    let mapped = res
                                        .map(|_| ())
                                        .map_err(|e| Error::Other(format!("kad put failed: {e}")));
                                    let _ = reply.send(mapped);
                                }
                            }
                            QueryResult::GetRecord(Ok(GetRecordOk::FoundRecord(peer_rec))) => {
                                if let Some(pending) = pending_gets.get_mut(&id) {
                                    if let Ok((signed, _)) = decode_and_verify_record(
                                        &peer_rec.record.value,
                                        now_secs(),
                                        Some(&pending.expected_peer),
                                    ) {
                                        if !pending.records.contains(&signed) {
                                            pending.records.push(signed);
                                        }
                                    }
                                    if step.last {
                                        if let Some(done) = pending_gets.remove(&id) {
                                            let _ = done.reply.send(Ok(done.records));
                                        }
                                    }
                                }
                            }
                            QueryResult::GetRecord(Ok(GetRecordOk::FinishedWithNoAdditionalRecord { .. })) => {
                                if let Some(done) = pending_gets.remove(&id) {
                                    let _ = done.reply.send(Ok(done.records));
                                }
                            }
                            QueryResult::GetRecord(Err(e)) => {
                                if let Some(done) = pending_gets.remove(&id) {
                                    if !done.records.is_empty() {
                                        let _ = done.reply.send(Ok(done.records));
                                    } else {
                                        match e {
                                            kad::GetRecordError::NotFound { .. } => {
                                                let _ = done.reply.send(Ok(Vec::new()));
                                            }
                                            kad::GetRecordError::Timeout { .. } => {
                                                let _ = done.reply.send(Err(Error::Timeout));
                                            }
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

fn parse_bootstrap_peers(addrs: &[String]) -> Result<Vec<(Libp2pPeerId, Multiaddr)>> {
    let mut out = Vec::with_capacity(addrs.len());
    for raw in addrs {
        let mut ma: Multiaddr = raw
            .parse()
            .map_err(|e| Error::malformed(format!("invalid bootstrap multiaddr {raw:?}: {e}")))?;
        match ma.pop() {
            Some(Protocol::P2p(peer)) => out.push((peer, ma)),
            _ => {
                return Err(Error::malformed(format!(
                    "bootstrap multiaddr {raw:?} must end with /p2p/<peer_id>"
                )));
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fileshare_core::{discovery::PeerRecord, transport::Address};

    #[test]
    fn kad_record_key_format_and_bounds() {
        let id = Identity::generate();
        let key = peer_record_key(&id.peer_id());
        let expected_prefix = b"/fileshare/v2/peer/";
        assert_eq!(key.as_ref().len(), expected_prefix.len() + 32);
        assert_eq!(&key.as_ref()[..expected_prefix.len()], expected_prefix);
        assert_eq!(&key.as_ref()[expected_prefix.len()..], id.peer_id().as_bytes());

        // Reject oversized wire payload.
        let giant = vec![0u8; MAX_WIRE_RECORD_BYTES + 1];
        assert!(decode_and_verify_record(&giant, now_secs(), Some(&id.peer_id())).is_err());

        // Valid record roundtrip + forged/expired rejection.
        let now = now_secs();
        let rec = PeerRecord {
            peer: id.peer_id(),
            seq: 7,
            expires_at: now + 300,
            name: None,
            handle: None,
            addresses: vec![Address::new("tcp://127.0.0.1:7000").unwrap()],
        }
        .sign(&id)
        .unwrap();
        let wire = encode_signed_record(&rec).unwrap();
        let (dec, parsed) = decode_and_verify_record(&wire, now, Some(&id.peer_id())).unwrap();
        assert_eq!(dec, rec);
        assert_eq!(parsed.peer, id.peer_id());
        assert!(decode_and_verify_record(&wire, now + 500, Some(&id.peer_id())).is_err());
        let other = Identity::generate().peer_id();
        assert!(decode_and_verify_record(&wire, now, Some(&other)).is_err());
    }
}
