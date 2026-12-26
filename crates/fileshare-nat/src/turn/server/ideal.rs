//! What a TURN relay should do, stated by itself, and the real server
//! compared to it in every state a few requests can bring it to: it carries
//! datagrams between a client and exactly those that client asked for, for as
//! long as it asked and its account has some of its quota left, and does nothing
//! for anyone without a login. However much strangers ask, that stays so.

use super::*;
use crate::datagram::Received;
use quinn::udp::EcnCodepoint;
use std::{
    collections::{BTreeMap, HashSet, VecDeque},
    io,
    sync::Mutex,
};

const REALM_NAME: &str = "fileshare.test";
const USERS: [&str; 2] = ["one", "two"];
const CHANNELS: [u16; 3] = [0x4000, 0x4001, 0x4002];
/// Peers a client may have at once, and channels.
const ROOM: usize = 2;

#[derive(Clone, Copy, Debug)]
enum Act {
    Allocate(usize),
    Refresh(usize, u32),
    /// Let the peer send to it and it to the peer.
    Permit(usize, usize),
    Bind(usize, usize, usize),
    /// [`Act::Permit`] for the first client and peer, with a wrong password.
    Guess,
    /// The same, with the right password of someone else.
    Pretend,
    /// It, with what only another client was told to say, or long ago.
    Stale(usize, u64),
    /// Ask for an address of the server's as a peer: where it's asked, or this
    /// relay.
    Itself(bool),
    Wait(u64),
    /// The account of the first client has used up what it may relay.
    Spend,
}

/// How it should be: until when each thing lasts, in seconds.
#[derive(Clone, Debug, Default)]
struct Ideal {
    now: u64,
    clients: [Lease; 2],
    spent: bool,
}

#[derive(Clone, Debug, Default)]
struct Lease {
    until: u64,
    permitted: BTreeMap<IpAddr, u64>,
    channels: BTreeMap<usize, (usize, u64)>,
}

impl Ideal {
    /// Whether the request should be granted; then it holds from now on.
    fn take(&mut self, act: Act, peers: &[SocketAddr]) -> bool {
        let now = self.now;
        let open = |lease: &Lease| lease.until > now;
        match act {
            Act::Wait(secs) => {
                self.now += secs;
                true
            }
            Act::Spend => {
                self.spent = true;
                true
            }
            Act::Guess | Act::Pretend | Act::Stale(..) | Act::Itself(_) => false,
            Act::Allocate(c) => {
                let free = !open(&self.clients[c]) && !(self.spent && c == 0);
                if free {
                    self.clients[c] = Lease {
                        until: now + 600,
                        ..Default::default()
                    };
                }
                free
            }
            Act::Refresh(c, secs) => {
                let open = open(&self.clients[c]);
                if open {
                    self.clients[c].until = now + u64::from(secs);
                }
                open
            }
            Act::Permit(c, p) => {
                let lease = &mut self.clients[c];
                open(lease) && lease.permit(peers[p].ip(), now)
            }
            Act::Bind(c, n, p) => {
                let lease = &mut self.clients[c];
                lease.channels.retain(|_, (_, until)| *until > now);
                let mut bound = lease.channels.iter();
                let clash = bound.any(|(m, (q, _))| (*m == n) != (*q == p));
                let room = lease.channels.len() < ROOM || lease.channels.contains_key(&n);
                if !open(lease) || clash || !room || !lease.permit(peers[p].ip(), now) {
                    return false;
                }
                lease.channels.insert(n, (p, now + 600));
                true
            }
        }
    }

    fn may_talk(&self, c: usize, peer: SocketAddr) -> bool {
        let lease = &self.clients[c];
        let until = lease.permitted.get(&peer.ip()).copied().unwrap_or(0);
        lease.until > self.now && until > self.now && !(self.spent && c == 0)
    }

    fn channel(&self, c: usize, p: usize) -> Option<usize> {
        let mut bound = self.clients[c].channels.iter();
        let live = |(_, (q, until)): &(&usize, &(usize, u64))| *q == p && *until > self.now;
        bound.find(live).map(|(n, _)| *n)
    }
}

impl Lease {
    fn permit(&mut self, ip: IpAddr, now: u64) -> bool {
        self.permitted.retain(|_, until| *until > now);
        let room = self.permitted.len() < ROOM || self.permitted.contains_key(&ip);
        if room {
            self.permitted.insert(ip, now + 300);
        }
        room
    }
}

/// What the server sends to its clients.
#[derive(Default)]
struct Outbox(Mutex<Vec<(SocketAddr, Vec<u8>)>>);

#[async_trait::async_trait]
impl crate::datagram::DatagramSocket for Outbox {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(itself())
    }
    async fn recv_from(&self, _: &mut [u8]) -> io::Result<Received> {
        std::future::pending().await
    }
    async fn send_to(
        &self,
        data: &[u8],
        target: SocketAddr,
        _: Option<IpAddr>,
        _: Option<EcnCodepoint>,
    ) -> io::Result<()> {
        self.0.lock().unwrap().push((target, data.to_vec()));
        Ok(())
    }
}

fn itself() -> SocketAddr {
    "127.0.0.1:3478".parse().unwrap()
}

fn client(c: usize) -> Client {
    Client {
        remote: SocketAddr::new([10, 0, 0, 1 + c as u8].into(), 1000),
        local_ip: itself().ip(),
    }
}

struct World {
    server: Server,
    outbox: Arc<Outbox>,
    /// Where each client's relay was last, and the one before.
    relays: [Vec<SocketAddr>; 2],
    ideal: Ideal,
    account: Arc<Mutex<Account>>,
}

/// What the server asked and was told about who may relay how much.
#[derive(Default)]
struct Account {
    spent: bool,
    carried: [usize; 2],
}

impl World {
    fn new() -> Self {
        let users = USERS.map(|u| (u.to_string(), format!("password of {u}")));
        let credentials = Credentials {
            users: users.into(),
            rest_secret: None,
        };
        let mut config = TurnConfig::new(REALM_NAME, credentials, itself().ip());
        config.allow_private_peers = true;
        config.limits.permissions_per_allocation = ROOM;
        config.limits.channels_per_allocation = ROOM;
        let account = Arc::<Mutex<Account>>::default();
        let asked = account.clone();
        config.carry = Some(Arc::new(move |who, bytes| {
            let mut account = asked.lock().unwrap();
            let c = USERS.iter().position(|user| *user == who).unwrap();
            let may = !(account.spent && c == 0);
            account.carried[c] += if may { bytes } else { 0 };
            may
        }));
        let outbox = Arc::<Outbox>::default();
        let server = Server {
            config,
            control: outbox.clone(),
            control_port: itself().port(),
            nonce: [7; 32],
            allocations: HashMap::new(),
            cached: HashMap::new(),
            relayed: mpsc::channel(1).0,
            response_quota: Bucket::new(2048),
        };
        Self {
            server,
            outbox,
            relays: Default::default(),
            ideal: Ideal::default(),
            account,
        }
    }

    /// `act` as a datagram, and who it is from.
    fn datagram(&self, act: Act, peers: &[SocketAddr]) -> (usize, Vec<u8>) {
        let (c, method, login) = match act {
            Act::Allocate(c) => (c, ALLOCATE, c),
            Act::Refresh(c, _) => (c, REFRESH, c),
            Act::Permit(c, _) => (c, CREATE_PERMISSION, c),
            Act::Bind(c, ..) => (c, CHANNEL_BIND, c),
            Act::Pretend => (0, CREATE_PERMISSION, 1),
            _ => (0, CREATE_PERMISSION, 0),
        };
        let mut msg = Builder::new(Class::Request, method, transaction_id().unwrap()).unwrap();
        let peer = |p| (XOR_PEER_ADDRESS, p);
        let (kind, to) = match act {
            Act::Permit(_, p) | Act::Bind(_, _, p) => peer(peers[p]),
            Act::Itself(relay) => {
                let relay = self.relays[0].last().filter(|_| relay);
                peer(relay.copied().unwrap_or(itself()))
            }
            _ => peer(peers[0]),
        };
        match act {
            Act::Allocate(_) => {
                msg.field(REQUESTED_TRANSPORT, &[17, 0, 0, 0]).unwrap();
            }
            Act::Refresh(_, secs) => {
                msg.number(LIFETIME, secs).unwrap();
            }
            _ => {
                msg.address(kind, to).unwrap();
            }
        }
        if let Act::Bind(_, n, _) = act {
            let n = u32::from(CHANNELS[n]) << 16;
            msg.number(CHANNEL_NUMBER, n).unwrap();
        }
        let user = USERS[login];
        let (told, ago) = match act {
            Act::Stale(told, ago) => (told, ago),
            _ => (c, 0),
        };
        let nonce = self.server.nonce(client(told), unix_seconds() - ago);
        msg.field(USERNAME, user.as_bytes()).unwrap();
        msg.field(REALM, REALM_NAME.as_bytes()).unwrap();
        msg.field(NONCE, nonce.as_bytes()).unwrap();
        let password = match act {
            Act::Guess => "a guess".into(),
            _ => format!("password of {user}"),
        };
        msg.sign(Integrity::Sha1, &long_term_key(user, REALM_NAME, &password))
            .unwrap();
        (c, msg.finish(true).unwrap())
    }

    async fn asked(&mut self, c: usize, datagram: &[u8]) -> Vec<u8> {
        self.server.request(client(c), datagram).await;
        let mut sent = std::mem::take(&mut *self.outbox.0.lock().unwrap());
        let (to, reply) = sent.pop().expect("an answer");
        assert!(sent.is_empty() && to == client(c).remote);
        reply
    }

    async fn step(&mut self, act: Act, peers: &[SocketAddr]) {
        if let Act::Wait(_) | Act::Spend = act {
            if let Act::Wait(secs) = act {
                tokio::time::advance(Duration::from_secs(secs)).await;
            } else {
                self.account.lock().unwrap().spent = true;
            }
            self.ideal.take(act, peers);
            return;
        }
        // Strangers have asked for all that they get answers to. A guess is
        // one of theirs.
        self.server.response_quota = Bucket::new(2048);
        if !matches!(act, Act::Guess) {
            assert!(self.server.response_quota.take(2048, 2048));
        }
        let (c, datagram) = self.datagram(act, peers);
        let reply = self.asked(c, &datagram).await;
        let granted = Message::parse(&reply).unwrap().class == Class::Success;
        assert_eq!(granted, self.ideal.take(act, peers), "{act:?}");
        if let (Act::Allocate(_), true) = (act, granted) {
            let relay = Message::parse(&reply).unwrap();
            let relay = relay.address(XOR_RELAYED_ADDRESS).unwrap();
            self.relays[c].push(relay);
        }
        // The answer may have got lost: asked again, it's the same one, and
        // nothing happens twice.
        let before = self.state();
        let again = self.asked(c, &datagram).await;
        let [again, reply] = [&again, &reply].map(|m| Message::parse(m).unwrap());
        let what = |m: &Message| (m.class, m.error_code(), m.address(XOR_RELAYED_ADDRESS));
        assert_eq!(what(&again), what(&reply), "{act:?} again");
        assert_eq!(self.state(), before, "{act:?} again");
    }

    /// Everything about the server that matters, and about the ideal.
    fn state(&self) -> String {
        let now = Instant::now();
        let left = |t: &Instant| t.saturating_duration_since(now).as_secs();
        let clients = [0, 1].map(|c| {
            let a = self.server.allocations.get(&client(c))?;
            let mut permitted: Vec<_> = a.permissions.iter().map(|(p, t)| (*p, left(t))).collect();
            permitted.sort();
            let bound = a.channels.iter();
            let mut bound: Vec<_> = bound.map(|(n, (p, t))| (*n, *p, left(t))).collect();
            bound.sort();
            Some((left(&a.expires), permitted, bound))
        });
        let ideal = self.ideal.clients.clone().map(|lease| {
            let left = |until: u64| until.saturating_sub(self.ideal.now);
            let permitted = lease.permitted.into_iter().map(|(p, t)| (p, left(t)));
            let bound = lease.channels.into_iter();
            let bound = bound.map(|(n, (p, t))| (n, p, left(t)));
            let permitted: Vec<_> = permitted.collect();
            (left(lease.until), permitted, bound.collect::<Vec<_>>())
        });
        let (relays, spent) = (self.relays[0].len().min(2), self.ideal.spent);
        format!("{clients:?} {ideal:?} {relays} {spent}")
    }

    /// Every client and every peer, in both directions, in every way.
    async fn everyone_talks(&mut self, sockets: &[std::net::UdpSocket], peers: &[SocketAddr]) {
        for (c, p) in [0, 1]
            .into_iter()
            .flat_map(|c| (0..peers.len()).map(move |p| (c, p)))
        {
            let may = self.ideal.may_talk(c, peers[p]);
            let bound = self.ideal.channel(c, p);
            let relay = self.relays[c].last().copied();
            let before = self.account.lock().unwrap().carried;
            let indication = data_indication(SEND, peers[p], b"out").unwrap();
            self.server.request(client(c), &indication).await;
            assert_eq!(arrived(sockets, p), relay.filter(|_| may), "{c} to {p}");
            let mut counted = before;
            counted[c] += if may { b"out".len() } else { 0 };
            assert_eq!(self.account.lock().unwrap().carried, counted);
            for (n, channel) in CHANNELS.into_iter().enumerate() {
                if bound == Some(n) {
                    let data = channel_data(channel, b"out");
                    self.server.request(client(c), &data).await;
                    assert_eq!(arrived(sockets, p), relay.filter(|_| may), "{c} by {n}");
                }
            }
            for (age, relay) in self.relays[c].clone().into_iter().rev().enumerate() {
                let inbound = Inbound {
                    client: client(c),
                    relay,
                    peer: peers[p],
                    data: b"in".into(),
                };
                self.server.forward_to_client(inbound).await;
                let mut sent = std::mem::take(&mut *self.outbox.0.lock().unwrap());
                // What came to a relay it gave up isn't for the next one.
                let relays = self.relays[c].iter().filter(|r| **r == relay).count();
                if age > 0 && relays == 1 {
                    assert!(sent.is_empty(), "{p} to {c}, long gone");
                    continue;
                }
                assert_eq!(sent.len(), usize::from(may), "{p} to {c}");
                let Some((to, data)) = sent.pop() else { break };
                assert_eq!(to, client(c).remote);
                if let Some(n) = bound {
                    assert_eq!(parse_channel(&data), Some((CHANNELS[n], &b"in"[..])));
                } else {
                    let msg = Message::parse(&data).unwrap();
                    assert_eq!((msg.method, msg.class), (DATA, Class::Indication));
                    assert_eq!(msg.address(XOR_PEER_ADDRESS), Some(peers[p]));
                    assert_eq!(msg.field(DATA_ATTR), Some(&b"in"[..]));
                }
                break;
            }
        }
        // A channel nobody bound leads nowhere.
        for c in [0, 1] {
            for (n, channel) in CHANNELS.into_iter().enumerate() {
                if !(0..peers.len()).any(|p| self.ideal.channel(c, p) == Some(n)) {
                    let data = channel_data(channel, b"out");
                    self.server.request(client(c), &data).await;
                }
            }
        }
        for p in 0..peers.len() {
            assert_eq!(arrived(sockets, p), None);
        }
    }
}

/// Who sent peer `p` something, if anyone did. Nobody else got any.
fn arrived(sockets: &[std::net::UdpSocket], p: usize) -> Option<SocketAddr> {
    let mut buffer = [0; 16];
    let mut from = None;
    for (q, socket) in sockets.iter().enumerate() {
        while let Ok((len, sender)) = socket.recv_from(&mut buffer) {
            assert!(q == p && from.is_none() && &buffer[..len] == b"out");
            from = Some(sender);
        }
    }
    from
}

/// The first few requests, with every test run.
#[tokio::test(start_paused = true)]
async fn it_relays_what_it_was_asked_to() {
    ask(4).await;
}

#[tokio::test(start_paused = true)]
#[ignore = "see formal/check.sh"]
async fn it_relays_only_what_it_was_asked_to() {
    ask(7).await;
}

/// `steps` of all that two clients can ask for, in every order.
async fn ask(steps: usize) {
    // Two at one address, and two at others of their own.
    let sockets = [2, 2, 3, 4].map(|last| {
        let address = SocketAddr::new([127, 0, 0, last].into(), 0);
        let socket = std::net::UdpSocket::bind(address).unwrap();
        socket.set_nonblocking(true).unwrap();
        socket
    });
    let peers: Vec<_> = sockets.iter().map(|s| s.local_addr().unwrap()).collect();
    let acts = [
        Act::Allocate(0),
        Act::Refresh(0, 0),
        Act::Refresh(0, 450),
        Act::Permit(0, 0),
        Act::Permit(0, 2),
        Act::Permit(0, 3),
        Act::Bind(0, 0, 0),
        Act::Bind(0, 0, 1),
        Act::Bind(0, 1, 0),
        Act::Bind(0, 1, 2),
        Act::Bind(0, 2, 1),
        Act::Guess,
        Act::Pretend,
        Act::Stale(1, 0),
        Act::Stale(0, NONCE_LIFETIME),
        Act::Itself(false),
        Act::Itself(true),
        Act::Allocate(1),
        Act::Permit(1, 0),
        Act::Wait(200),
        Act::Wait(301),
        Act::Spend,
    ];
    let mut seen = HashSet::new();
    let mut todo: VecDeque<Vec<Act>> = [Vec::new()].into();
    let mut count = 0;
    while let Some(way) = todo.pop_front() {
        for act in acts {
            let mut world = World::new();
            for before in &way {
                world.step(*before, &peers).await;
            }
            world.step(act, &peers).await;
            count += 1;
            if seen.insert(world.state()) {
                let mut way = way.clone();
                way.push(act);
                world.everyone_talks(&sockets, &peers).await;
                if way.len() < steps {
                    todo.push_back(way);
                }
            }
        }
    }
    println!("{} states, {count} requests", seen.len());
}
