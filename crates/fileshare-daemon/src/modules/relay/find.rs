//! Finding peer relays in the public directory: with `find_relays`, the daemon
//! lists relays in the DHT directory, reads each one's challenge, and keeps up
//! to `max_relays` that accept it (open, or trusting an issuer of one of our
//! passes). Their addresses, pinned to their keys, go into our peer record.
//!
//! One that no longer answers is only given up for another that does: it may
//! be our own network that's gone.

use crate::{config::DaemonConfig, modules::discovery::LanHandle};
use fileshare_core::{
    engine::Node, id::PeerId, retry::Backoff, store::now_secs, transport::Transport, Error,
    Identity, Result,
};
use fileshare_rendezvous::{
    client::{ClientConfig, RendezvousClient},
    pass::SignedRelayPass,
    pool::{describe_relay_pinned, RelayPool, RelayTarget},
    proto::{Limits, RelayAccess},
};
use futures::{
    future::{self, BoxFuture},
    stream::{self, FuturesUnordered},
    Stream, StreamExt,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::watch,
    time::Instant,
};

/// How often the relays in use are asked whether they still take us.
const CHECK_EVERY: Duration = Duration::from_secs(60);
/// While there are too few, more are looked for every so often: at first, and
/// after a while.
const FIND_AFTER: [Duration; 2] = [Duration::from_secs(10), Duration::from_secs(30 * 60)];
/// How often they have to show that they do relay.
const TRY_EVERY: Duration = Duration::from_secs(60 * 60);
/// How long a relay may take to let us in, and to carry something.
const LET_IN: Duration = Duration::from_secs(8);
const MAX_DISCOVERED: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredRelay {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_id: Option<PeerId>,
    #[serde(default)]
    pub groups: Vec<String>,
    pub access: String,
    pub source: String,
    pub last_seen: u64,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct ServeState {
    pub mode: String,
    pub relay_id: String,
    pub listening: Option<String>,
    pub public_url: Option<String>,
    /// `wss://…#<relay id>`, for `relay.use_relays` on other devices.
    pub share: Option<String>,
    pub reachable: Option<bool>,
    pub advertised: bool,
    pub error: Option<String>,
    /// Relays we found in the directory and use.
    pub using: Vec<String>,
    /// Relays discovered from DHT, Nostr, LAN, and verified contacts.
    pub discovered: Vec<DiscoveredRelay>,
}

#[derive(Clone, Default)]
pub struct ServeStatus(Arc<Mutex<ServeState>>);

impl ServeStatus {
    pub fn snapshot(&self) -> ServeState {
        self.0.lock().unwrap().clone()
    }
    pub(super) fn update(&self, f: impl FnOnce(&mut ServeState)) {
        f(&mut self.0.lock().unwrap())
    }
    pub fn record_discovered(&self, entry: DiscoveredRelay) {
        self.update(|s| {
            let key = entry.peer_id;
            let same = |d: &&mut DiscoveredRelay| {
                d.url == entry.url || (key.is_some() && d.peer_id == key)
            };
            if let Some(prev) = s.discovered.iter_mut().find(same) {
                *prev = entry;
            } else {
                s.discovered.push(entry);
            }
            if s.discovered.len() > MAX_DISCOVERED {
                s.discovered.sort_by_key(|a| std::cmp::Reverse(a.last_seen));
                s.discovered.truncate(MAX_DISCOVERED);
            }
        });
    }
    pub fn discovered(&self) -> Vec<DiscoveredRelay> {
        self.0.lock().unwrap().discovered.clone()
    }
}

pub(super) fn access_label(a: RelayAccess) -> &'static str {
    match a {
        RelayAccess::Open => "open",
        RelayAccess::Allowlist => "allowlist",
        RelayAccess::Pass => "pass",
    }
}

struct Candidate {
    url: String,
    /// To try if nothing answers there.
    fallback: Option<String>,
    expected: Option<PeerId>,
    source: &'static str,
    groups: Vec<String>,
}

/// Discover candidate relays across Mainline DHT (global + subscribed groups),
/// Nostr (`kind: 30079`), LAN beacons, and verified contacts' addresses, probe
/// them with pinning checks, and record results into `status`.
pub async fn discover_once(
    cfg: &DaemonConfig,
    identity: &Identity,
    node: Option<&Node>,
    lan: Option<&LanHandle>,
    status: &ServeStatus,
) -> Vec<DiscoveredRelay> {
    let found = relays(cfg, identity, node, lan, status);
    found.for_each(|_| std::future::ready(())).await;
    status.discovered()
}

#[cfg(feature = "discovery-mainline")]
pub(super) fn directory(
    cfg: &DaemonConfig,
) -> fileshare_discovery::relay_directory::RelayDirectory {
    let config = crate::modules::discovery::settings(cfg).mainline;
    fileshare_discovery::relay_directory::RelayDirectory::new(&config)
}

/// All that can be found, as they're found and answer: the fast ways don't wait
/// for the slow ones. Each relay once, at the address where it answers first.
fn relays<'a>(
    cfg: &'a DaemonConfig,
    identity: &'a Identity,
    node: Option<&'a Node>,
    lan: Option<&'a LanHandle>,
    status: &'a ServeStatus,
) -> impl Stream<Item = (DiscoveredRelay, Limits)> + 'a {
    #[cfg(not(feature = "discovery-lan"))]
    let _ = lan;
    #[cfg(not(feature = "discovery-mainline"))]
    let _ = cfg;
    let ways: Vec<BoxFuture<'a, Vec<Candidate>>> = vec![
        Box::pin(async move { node.map(of_contacts).unwrap_or_default() }),
        #[cfg(feature = "discovery-lan")]
        Box::pin(async move {
            let Some(lan) = lan else { return Vec::new() };
            let all = lan.discover_relays(Duration::from_millis(600)).await;
            all.into_iter().flat_map(|a| announced(a, "lan")).collect()
        }),
        #[cfg(feature = "discovery-mainline")]
        Box::pin(in_directory(cfg)),
        #[cfg(feature = "discovery-nostr")]
        Box::pin(on_nostr(cfg)),
    ];
    let (mut tried, mut known) = (HashSet::new(), HashSet::new());
    let me = identity.peer_id();
    ways.into_iter()
        .collect::<FuturesUnordered<_>>()
        .flat_map(stream::iter)
        .filter(move |c| std::future::ready(tried.insert(c.url.clone())))
        .map(probe)
        .buffer_unordered(8)
        .filter_map(move |answer| {
            let new = answer.filter(|(entry, limits)| {
                let other = entry.peer_id.filter(|key| *key != me);
                limits.relay_bytes_per_sec > 0 && other.is_some_and(|key| known.insert(key))
            });
            if let Some((entry, _)) = &new {
                status.record_discovered(entry.clone());
            }
            std::future::ready(new)
        })
}

/// BitTorrent's Mainline DHT: all relays, and those of the groups we follow.
#[cfg(feature = "discovery-mainline")]
async fn in_directory(cfg: &DaemonConfig) -> Vec<Candidate> {
    let directory = directory(cfg);
    let candidate = |at: std::net::SocketAddr, groups| Candidate {
        url: format!("wss://{at}/v2/ws"),
        fallback: Some(format!("ws://{at}/v2/ws")),
        expected: None,
        source: "dht",
        groups,
    };
    let all = directory.find(48, Duration::from_secs(10));
    let of_groups = cfg.relay.relay_groups.iter().map(|group| {
        let found = directory.find_group(group, 24, Duration::from_secs(6));
        async move { (group.clone(), found.await) }
    });
    let (all, of_groups) = futures::join!(all, future::join_all(of_groups));
    // Those of our groups first.
    let of_groups = of_groups.into_iter().flat_map(|(group, found)| {
        let candidate = move |at| candidate(at, vec![group.clone()]);
        found.into_iter().map(candidate)
    });
    let all = all.into_iter().map(|at| candidate(at, Vec::new()));
    // One that only reaches this device knows of nothing else.
    let bound = crate::modules::discovery::settings(cfg)
        .mainline
        .bind_address;
    let bound = bound.and_then(|at| at.parse::<std::net::IpAddr>().ok());
    let here = bound.is_some_and(|ip| ip.is_loopback());
    let found = of_groups.chain(all);
    found.filter(|c| here || !is_near(&c.url)).collect()
}

/// Announcements on Nostr (`kind: 30079`): all, and those of our groups.
#[cfg(feature = "discovery-nostr")]
async fn on_nostr(cfg: &DaemonConfig) -> Vec<Candidate> {
    let nostr = crate::modules::discovery::nostr_relays(cfg);
    let groups = cfg
        .relay
        .relay_groups
        .iter()
        .map(|g| (Some(g.as_str()), 16));
    let asked = groups.chain([(None, 32)]).map(|(group, most)| {
        fileshare_discovery::nostr::query_relay_announcements(&nostr, group, most)
    });
    let found = future::join_all(asked).await.into_iter().flatten();
    found.flat_map(|a| announced(a, "nostr")).collect()
}

/// Anyone can announce anything: only the host and port count, and those in our
/// own network only if we heard of them there.
#[cfg(any(feature = "discovery-lan", feature = "discovery-nostr"))]
fn announced(
    a: fileshare_discovery::RelayAnnouncement,
    source: &'static str,
) -> impl Iterator<Item = Candidate> {
    let urls = a.urls.into_iter().filter_map(move |url| {
        let there = fileshare_rendezvous::pool::only_host(&url).ok()?;
        (source == "lan" || !is_near(&url)).then_some(there)
    });
    urls.map(move |url| Candidate {
        url,
        fallback: None,
        expected: Some(a.peer),
        source,
        groups: a.groups.clone(),
    })
}

/// The relays that verified contacts can be reached through.
fn of_contacts(node: &Node) -> Vec<Candidate> {
    let verified = node.peers().into_iter().filter(|p| p.verified);
    let targets = verified.flat_map(|p| p.addresses);
    let targets = targets.filter_map(|a| RelayTarget::parse(&a).ok());
    let candidate = |t: RelayTarget| Candidate {
        url: t.ws_url(),
        fallback: None,
        expected: t.relay,
        source: "contact",
        groups: Vec::new(),
    };
    targets.map(candidate).collect()
}

/// Ask a relay what it is.
async fn probe(c: Candidate) -> Option<(DiscoveredRelay, Limits)> {
    let urls = [Some(c.url), c.fallback];
    for url in urls.into_iter().flatten() {
        let asked = describe_relay_pinned(&url, c.expected, Duration::from_secs(3)).await;
        let Ok((key, limits)) = asked else { continue };
        let mut groups = limits.groups.clone();
        groups.extend(c.groups);
        let mut once = HashSet::new();
        groups.retain(|g| once.insert(g.clone()));
        let entry = DiscoveredRelay {
            url,
            peer_id: Some(key),
            groups,
            access: access_label(limits.relay_access).to_string(),
            source: c.source.to_string(),
            last_seen: now_secs(),
        };
        return Some((entry, limits));
    }
    None
}

/// A relay that was found, and that we can be reached through.
struct InUse {
    url: String,
    key: PeerId,
    client: RendezvousClient,
    /// Only in our own network: of no use to anyone elsewhere.
    near: bool,
    /// Whether it took us when it was last asked. None if it didn't answer, or
    /// carried nothing.
    takes_us: Option<bool>,
    tried: Option<Instant>,
}

impl InUse {
    async fn ask(&mut self) {
        let client = &self.client;
        let asked = async {
            client.connected(LET_IN).await.ok()?;
            client.relay_usage().await.ok()
        };
        let answer = tokio::time::timeout(LET_IN, asked).await.ok().flatten();
        let right = client.server_peer_id() == Some(self.key);
        self.takes_us = answer.map(|usage| usage.authorized && right);
        if self.works() && self.tried.is_none_or(|at| at.elapsed() > TRY_EVERY) {
            let carried = tokio::time::timeout(LET_IN, self.carries()).await;
            match carried.unwrap_or(Err(Error::Timeout)) {
                Ok(()) => self.tried = Some(Instant::now()),
                Err(e) => {
                    tracing::info!(url = %self.url, "a relay that says it takes us doesn't: {e}");
                    self.takes_us = None;
                }
            }
        }
    }

    /// Send something through it, to a device that nobody has ever seen: anyone
    /// can say that they're a relay.
    async fn carries(&self) -> Result<()> {
        let mut config = ClientConfig::new(&self.url);
        config.expected_server = Some(self.key);
        let other = RendezvousClient::connect_with_config(config, Identity::generate()).await?;
        let mut there = other.listen().await?;
        let at = other.relay_address();
        let ways = tokio::try_join!(self.client.dial(&at), there.accept());
        let (mut out, mut arrived) = match ways {
            Ok(ways) => ways,
            // It may want a pass of both.
            Err(Error::Refused(_)) if self.wants_pass() => return Ok(()),
            Err(e) => return Err(e),
        };
        let sent: [u8; 32] = Identity::generate().peer_id().0;
        let mut came = [0; 32];
        out.io.write_all(&sent).await?;
        out.io.flush().await?;
        arrived.io.read_exact(&mut came).await?;
        match came == sent {
            true => Ok(()),
            false => Err(Error::protocol("something else came out of it")),
        }
    }

    fn wants_pass(&self) -> bool {
        let limits = self.client.limits();
        limits.is_some_and(|l| l.relay_access == RelayAccess::Pass)
    }

    fn works(&self) -> bool {
        self.takes_us == Some(true)
    }
}

/// Whether only this network leads there.
fn is_near(url: &str) -> bool {
    let Ok(url) = url::Url::parse(url) else {
        return false;
    };
    match url.host() {
        Some(url::Host::Ipv4(ip)) => !fileshare_core::interface::public_ip(ip.into()),
        Some(url::Host::Ipv6(ip)) => !fileshare_core::interface::public_ip(ip.into()),
        Some(url::Host::Domain(name)) => name == "localhost" || name.ends_with(".local"),
        None => false,
    }
}

/// Keep up to `relay.max_relays` relays from the directory that accept us, and
/// as many in our own network.
pub async fn find(
    cfg: Arc<RwLock<DaemonConfig>>,
    identity: Identity,
    pool: RelayPool,
    node: Node,
    lan: Option<LanHandle>,
    status: ServeStatus,
    mut shut: watch::Receiver<bool>,
) {
    if !cfg.read().unwrap().relay.find_relays {
        return;
    }
    let mut networks = node.networks();
    let mut using: Vec<InUse> = Vec::new();
    let mut searches = Backoff::new(FIND_AFTER[0], FIND_AFTER[1]);
    // Give what else starts a moment.
    let mut search_at = Instant::now() + Duration::from_secs(1);
    loop {
        let mut next = Instant::now() + CHECK_EVERY;
        // In the past if there were enough of them by then.
        if search_at > Instant::now() {
            next = next.min(search_at);
        }
        tokio::select! {
            _ = shut.changed() => return,
            _ = tokio::time::sleep_until(next) => {}
            Ok(()) = networks.changed() => {
                searches.reset();
                search_at = Instant::now();
            }
        }
        let cfg = cfg.read().unwrap().clone();
        let max = cfg.relay.max_relays;
        let worked = using.iter().filter(|r| r.works()).count();
        future::join_all(using.iter_mut().map(InUse::ask)).await;
        // Those that no longer want us.
        let (gone, left): (Vec<_>, Vec<_>) =
            using.into_iter().partition(|r| r.takes_us == Some(false));
        using = left;
        let mut changed = drop_relays(gone, &pool, &node);
        if using.iter().filter(|r| r.works()).count() < worked {
            searches.reset();
            search_at = Instant::now();
        }
        let too_few = |using: &[InUse], near| {
            using.iter().filter(|r| r.works() && r.near == near).count() < max
        };
        if too_few(&using, false) && Instant::now() >= search_at {
            let mut found =
                std::pin::pin!(relays(&cfg, &identity, Some(&node), lan.as_ref(), &status));
            let passes = super::parse_passes(&cfg.relay.passes, |who| *who == identity.peer_id());
            while let Some((entry, limits)) = found.next().await {
                if !too_few(&using, false) {
                    break;
                }
                let near = is_near(&entry.url);
                let Some(key) = entry.peer_id else { continue };
                // We may be there already: it's a server in the settings, or
                // was found before.
                if !too_few(&using, near)
                    || !worth_trying(&limits, &passes)
                    || pool.has_home(&entry.url, Some(key))
                {
                    continue;
                }
                let Ok(client) = pool.add_home(&entry.url, Some(key)) else {
                    continue;
                };
                let mut relay = InUse {
                    url: entry.url,
                    key,
                    client,
                    near,
                    takes_us: None,
                    tried: None,
                };
                relay.ask().await;
                if !relay.works() {
                    drop_relays(vec![relay], &pool, &node);
                    continue;
                }
                node.add_advertised_address(pool.address_via(&relay.client));
                tracing::info!(url = %relay.url, relay = %key, source = %entry.source, "using discovered relay");
                using.push(relay);
                changed = true;
                // It takes the place of one that no longer answers.
                let silent = |r: &InUse| r.near == near && r.takes_us.is_none();
                if using.iter().filter(|r| r.near == near).count() > max {
                    if let Some(at) = using.iter().position(silent) {
                        drop_relays(vec![using.remove(at)], &pool, &node);
                    }
                }
            }
            search_at = Instant::now() + searches.next_delay();
        }
        status.update(|s| s.using = using.iter().map(|u| u.url.clone()).collect());
        if changed {
            let node = node.clone();
            tokio::spawn(async move { node.announce().await });
        }
    }
}

/// Stop being reached through these. Whether there were any.
fn drop_relays(relays: Vec<InUse>, pool: &RelayPool, node: &Node) -> bool {
    let any = !relays.is_empty();
    for relay in relays {
        let address = pool.address_via(&relay.client);
        // It may be used for something else too.
        if pool.remove(&relay.url, Some(relay.key)) {
            node.remove_advertised_address(&address);
        }
    }
    any
}

/// Whether a relay may take us, by what it says about itself.
fn worth_trying(limits: &Limits, passes: &[SignedRelayPass]) -> bool {
    let now = now_secs();
    let fits = |p: &SignedRelayPass| {
        let group = p.body.group.as_ref();
        limits.pass_issuers.contains(&p.body.issuer)
            && group.is_none_or(|g| limits.groups.contains(g))
            && now < p.body.not_after
    };
    limits.relay_access != RelayAccess::Pass || passes.iter().any(fits)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::testing::hub;
    use fileshare_rendezvous::server::HubConfig;
    use tokio::net::TcpListener;

    /// What anyone can say makes nobody ask for more than whether there's a
    /// relay, nor for anything at home.
    #[cfg(any(feature = "discovery-lan", feature = "discovery-nostr"))]
    #[test]
    fn an_announcement_is_only_a_place() {
        let asked = |url: &str, source| {
            let a = fileshare_discovery::RelayAnnouncement {
                peer: Identity::generate().peer_id(),
                urls: vec![url.into()],
                groups: Vec::new(),
                access: "open".into(),
                ts: 0,
                expires_at: 0,
            };
            let all: Vec<_> = announced(a, source).map(|c| c.url).collect();
            all.join(" ")
        };
        for (url, elsewhere, here) in [
            ("wss://r.example/v2/ws", "wss://r.example/v2/ws", true),
            ("wss://r.example:81", "wss://r.example:81/v2/ws", true),
            ("wss://u:p@r.example/x?y=1#z", "wss://r.example/v2/ws", true),
            ("quic://r.example:4433/x?y", "quic://r.example:4433", true),
            ("ws://192.168.1.1/reboot.cgi?now=1", "", true),
            ("ws://127.0.0.1:631/", "", true),
            ("ws://[fe80::1]/", "", true),
            ("ws://printer.local/", "", true),
            ("ws://localhost/", "", true),
            ("http://r.example/", "", false),
            ("ws:///", "", false),
        ] {
            assert_eq!(asked(url, "nostr"), elsewhere, "{url}");
            let near = asked(url, "lan");
            assert_eq!(!near.is_empty(), here, "{url}");
            assert!(!near.contains(['?', '@', '#']) && !near.contains(".cgi"));
        }
    }

    /// A relay is one that relays, whatever it says.
    #[tokio::test]
    async fn only_those_that_do_relay() {
        for relays in [true, false] {
            let mut config = HubConfig::default();
            if !relays {
                config.limits.relay_max_channels = 0;
            }
            let at = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("ws://{}/v2/ws", at.local_addr().unwrap());
            let _hub = hub(at, config);
            let client = RendezvousClient::connect(&url, Identity::generate()).await;
            let client = client.unwrap();
            let mut relay = InUse {
                url,
                key: client.server_peer_id().unwrap(),
                client,
                near: true,
                takes_us: None,
                tried: None,
            };
            let usage = relay.client.relay_usage().await.unwrap();
            assert!(usage.authorized);
            relay.ask().await;
            assert_eq!(relay.works(), relays);
        }
    }
}
