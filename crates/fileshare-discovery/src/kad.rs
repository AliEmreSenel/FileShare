//! IPFS / libp2p Kademlia discovery backend.
//!
//! Runs a `rust-libp2p` swarm on a dedicated background Tokio task with bounded
//! connections, bounded record store memory, and periodic record refresh.
//! Records are published as IPNS records under the peer's name for the week
//! (see [`crate::ipns`]), which public IPFS nodes store, and verified via
//! [`SignedPeerRecord::verify`] on lookup.

use crate::{common::verify_now, config::KadConfig, ipns};
use async_trait::async_trait;
use fileshare_core::{
    discovery::{Discovery, SignedPeerRecord},
    hidden::{weeks, Disguise, Hidden},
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
    swarm::{dial_opts::DialOpts, NetworkBehaviour, SwarmEvent},
    tcp, yamux, Multiaddr, PeerId as Libp2pPeerId, StreamProtocol, Swarm, SwarmBuilder,
};
use std::{collections::HashMap, num::NonZeroUsize, time::Duration};
use tokio::{
    sync::{mpsc, oneshot, watch},
    time::Instant,
};

/// Bounded command channel capacity to the swarm task.
const CMD_CHANNEL_CAP: usize = 64;
/// Maximum concurrent in-flight Kademlia queries tracked by the swarm task.
const MAX_PENDING_QUERIES: usize = 32;
const ASKED_AT_ONCE: NonZeroUsize = NonZeroUsize::new(10).unwrap();

/// The Kademlia [`RecordKey`] of a peer's record: the IPNS name of what it
/// goes by, `/ipns/<libp2p peer id of that key>`.
pub fn peer_record_key(hidden: &Hidden) -> RecordKey {
    RecordKey::from(ipns::record_key(&hidden.name))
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
        hidden: Hidden,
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

/// How long to look for a record, and for a newer one once there's one.
const LOOK_FOR: Duration = Duration::from_secs(30);
const NEWER: Duration = Duration::from_secs(2);

struct PendingGet {
    until: Instant,
    hidden: Hidden,
    expected_peer: PeerId,
    records: Vec<SignedPeerRecord>,
    reply: oneshot::Sender<Result<Vec<SignedPeerRecord>>>,
}

/// IPFS / libp2p Kademlia discovery backend.
pub struct KadDiscovery {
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
                    max_value_bytes: ipns::MAX_IPNS_RECORD_BYTES,
                    max_providers_per_key: 20,
                    max_provided_keys: 256,
                };
                let store = MemoryStore::with_config(local_id, store_cfg);
                let mut kad_cfg = kad::Config::new(proto_for_behaviour);
                kad_cfg.set_query_timeout(query_timeout);
                // As many at once as IPFS itself asks: many nodes that others
                // name aren't there any more, and each takes 10 s.
                kad_cfg.set_parallelism(ASKED_AT_ONCE);
                // Each announcement is one, and looks around on the way.
                kad_cfg.set_publication_interval(None);
                kad_cfg.set_periodic_bootstrap_interval(None);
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
                        .with_max_pending_outgoing(Some(64))
                        .with_max_established_incoming(Some(max_conns))
                        .with_max_established_outgoing(Some(2 * max_conns))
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

        tokio::spawn(run_swarm_task(swarm, cmd_rx, shutdown_rx));

        Ok(Self {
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
        for week in weeks(now_secs()) {
            let me = Disguise::new(&self.identity, week)?;
            let (tx, rx) = oneshot::channel();
            self.cmd_tx
                .send(KadCommand::Publish {
                    key: peer_record_key(&me.hidden),
                    value: ipns::encode(&self.identity, &me, record, &parsed)?,
                    reply: tx,
                })
                .await
                .map_err(|_| Error::Closed)?;

            // Each of its two steps ends by itself.
            rx.await.map_err(|_| Error::Closed)??;
        }
        Ok(())
    }

    async fn lookup(&self, peer: &PeerId) -> Result<Vec<SignedPeerRecord>> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(KadCommand::Lookup {
                hidden: Hidden::at(peer, now_secs())?,
                expected_peer: *peer,
                reply: tx,
            })
            .await
            .map_err(|_| Error::Closed)?;

        rx.await.map_err(|_| Error::Closed)?
    }
}

async fn run_swarm_task(
    mut swarm: Swarm<KadBehaviour>,
    mut cmd_rx: mpsc::Receiver<KadCommand>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    // First who's near the key is looked for, then it's stored there.
    let mut pending_walks: HashMap<QueryId, (Record, oneshot::Sender<Result<()>>)> = HashMap::new();
    let mut pending_puts: HashMap<QueryId, oneshot::Sender<Result<()>>> = HashMap::new();
    let mut pending_gets: HashMap<QueryId, PendingGet> = HashMap::new();
    let mut listen_addrs: Vec<Multiaddr> = Vec::new();

    loop {
        let next = pending_gets.values().map(|get| get.until).min();
        let until = tokio::time::sleep_until(next.unwrap_or_else(Instant::now));
        tokio::select! {
            _ = shutdown_rx.changed() => break,
            _ = until, if next.is_some() => {
                let now = Instant::now();
                for (id, get) in pending_gets.extract_if(|_, get| get.until <= now) {
                    if let Some(mut query) = swarm.behaviour_mut().kad.query_mut(&id) {
                        query.finish();
                    }
                    let _ = get.reply.send(match get.records.is_empty() {
                        true => Err(Error::Timeout),
                        false => Ok(get.records),
                    });
                }
            }
            Some(cmd) = cmd_rx.recv() => {
                match cmd {
                    KadCommand::Publish { key, value, reply } => {
                        let qid = swarm.behaviour_mut().kad.get_closest_peers(key.to_vec());
                        pending_walks.insert(qid, (Record::new(key, value), reply));
                    }
                    KadCommand::Lookup { hidden, expected_peer, reply } => {
                        if pending_gets.len() >= MAX_PENDING_QUERIES {
                            let _ = reply.send(Err(Error::Other("kad query queue full".into())));
                            continue;
                        }
                        let qid = swarm.behaviour_mut().kad.get_record(peer_record_key(&hidden));
                        pending_gets.insert(qid, PendingGet {
                            until: Instant::now() + LOOK_FOR,
                            hidden,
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
                        kad::Event::OutboundQueryProgressed { id, result, step, stats },
                    )) => {
                        match result {
                            QueryResult::GetClosestPeers(res) => {
                                let Some((record, reply)) = pending_walks.remove(&id) else {
                                    continue;
                                };
                                // Those it found until then will do.
                                let near = match res {
                                    Ok(found) => found.peers,
                                    Err(kad::GetClosestPeersError::Timeout { peers, .. }) => peers,
                                };
                                tracing::debug!(near = near.len(), ?stats, "kad: looked for nodes near the key");
                                // Where they are is only known for as long as
                                // that took, and some connections are closed.
                                for p in &near {
                                    let to = DialOpts::peer_id(p.peer_id);
                                    let to = to.addresses(p.addrs.clone()).build();
                                    let _ = swarm.dial(to);
                                }
                                let near = near.into_iter().map(|p| p.peer_id);
                                let kad = &mut swarm.behaviour_mut().kad;
                                let qid = kad.put_record_to(record, near, Quorum::All);
                                pending_puts.insert(qid, reply);
                            }
                            QueryResult::PutRecord(res) => {
                                let Some(reply) = pending_puts.remove(&id) else {
                                    continue;
                                };
                                tracing::debug!(?stats, "kad: stored it");
                                let stored = match res {
                                    Ok(_) => Ok(()),
                                    // Not everywhere, but somewhere.
                                    Err(kad::PutRecordError::QuorumFailed { success, .. }
                                    | kad::PutRecordError::Timeout { success, .. })
                                        if !success.is_empty() => Ok(()),
                                    Err(e) => Err(Error::Other(format!("kad put failed: {e}"))),
                                };
                                let _ = reply.send(stored);
                            }
                            QueryResult::GetRecord(Ok(GetRecordOk::FoundRecord(peer_rec))) => {
                                if let Some(pending) = pending_gets.get_mut(&id) {
                                    if let Ok(signed) = ipns::decode(
                                        &peer_rec.record.value,
                                        now_secs(),
                                        &pending.expected_peer,
                                        &pending.hidden,
                                    ) {
                                        if !pending.records.contains(&signed) {
                                            pending.records.push(signed);
                                            let soon = Instant::now() + NEWER;
                                            pending.until = pending.until.min(soon);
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

    #[test]
    fn kad_record_key_is_the_ipns_name() {
        let hidden = Hidden::at(&Identity::generate().peer_id(), now_secs()).unwrap();
        let name = libp2p::identity::ed25519::PublicKey::try_from_bytes(&hidden.name.0).unwrap();
        let name = libp2p::identity::PublicKey::from(name).to_peer_id();
        let want = [b"/ipns/", &name.to_bytes()[..]].concat();
        assert_eq!(peer_record_key(&hidden).as_ref(), &want[..]);
    }
}
