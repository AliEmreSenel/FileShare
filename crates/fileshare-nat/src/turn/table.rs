//! Who has which address of a TURN server, and what's carried for them, without the sockets. Nothing
//! is used after its time, also if it's still there.

use super::{TurnConfig, TurnLimits};
use crate::{
    candidate::{ordinary_address, public_ip},
    stun::codec::TransactionId,
};
#[cfg(kani)]
use fileshare_core::engine::small::{HashMap, HashSet};
use fileshare_core::{engine::Bucket, interface::network};
#[cfg(not(kani))]
use std::collections::{HashMap, HashSet};
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::time::Instant;

const PERMISSION_LIFETIME: Duration = Duration::from_secs(300);
const CHANNEL_LIFETIME: Duration = Duration::from_secs(600);

#[derive(Clone, Copy, Hash, Eq, PartialEq)]
#[cfg_attr(kani, derive(PartialOrd, Ord))]
pub(super) struct Client {
    pub remote: SocketAddr,
    pub local_ip: IpAddr,
}

pub(super) struct Allocation<S> {
    pub id: TransactionId,
    pub grant: u32,
    pub expires: Instant,
    pub user: String,
    pub account: String,
    pub socket: S,
    pub address: SocketAddr,
    pub permissions: HashMap<IpAddr, Instant>,
    pub channels: HashMap<u16, (SocketAddr, Instant)>,
    pub quota: Bucket,
}

impl<S> Allocation<S> {
    fn permitted(&self, ip: IpAddr, now: Instant) -> bool {
        self.permissions
            .get(&ip)
            .is_some_and(|expires| *expires > now)
    }

    /// All of them or none, see [`Table::permit`].
    fn allow(
        &mut self,
        limits: &TurnLimits,
        peers: &[SocketAddr],
        channel: Option<u16>,
        now: Instant,
    ) -> Result<(), (u16, &'static str)> {
        let (permissions, channels) = (&mut self.permissions, &mut self.channels);
        permissions.retain(|_, expires| *expires > now);
        channels.retain(|_, (_, expires)| *expires > now);
        let new = peers.iter().map(SocketAddr::ip);
        let new: HashSet<_> = new.filter(|ip| !permissions.contains_key(ip)).collect();
        if new.len() + permissions.len() > limits.permissions_per_allocation {
            return Err((508, "Permission Quota Reached"));
        }
        for (channel, peer) in channel.into_iter().zip(peers) {
            let mut its = channels.iter();
            if its.any(|(n, (target, _))| (*n == channel) != (target == peer)) {
                return Err((400, "Channel Already Bound"));
            }
            if !channels.contains_key(&channel) && channels.len() >= limits.channels_per_allocation
            {
                return Err((508, "Channel Quota Reached"));
            }
            channels.insert(channel, (*peer, now + CHANNEL_LIFETIME));
        }
        for peer in peers {
            permissions.insert(peer.ip(), now + PERMISSION_LIFETIME);
        }
        Ok(())
    }
}

/// Where a client wants something to go.
pub(super) enum To {
    Channel(u16),
    Peer(SocketAddr),
}

pub(super) struct Table<S> {
    pub config: TurnConfig,
    control_port: u16,
    allocations: HashMap<Client, Allocation<S>>,
}

impl<S> Table<S> {
    pub fn new(config: TurnConfig, control_port: u16) -> Self {
        Self {
            config,
            control_port,
            allocations: HashMap::new(),
        }
    }

    pub fn clean(&mut self, now: Instant) {
        self.allocations.retain(|_, a| a.expires > now);
    }

    pub fn get(&self, client: &Client, now: Instant) -> Option<&Allocation<S>> {
        self.allocations.get(client).filter(|a| a.expires > now)
    }

    /// Whether another client of that account may have an address.
    pub fn has_room(&mut self, client: &Client, account: &str, now: Instant) -> bool {
        self.clean(now);
        let limits = &self.config.limits;
        let same_account = self.allocations.values().filter(|a| a.account == account);
        let same_network =
            |other: &&Client| network(other.remote.ip()) == network(client.remote.ip());
        self.allocations.len() < limits.allocations
            && same_account.count() < limits.allocations_per_user
            && self.allocations.keys().filter(same_network).count() < limits.allocations_per_ip
            && self.config.carries(account, 0)
    }

    /// If it [`has_room`](Self::has_room).
    pub fn insert(&mut self, client: Client, new: Allocation<S>) {
        self.allocations.insert(client, new);
    }

    /// From now on it's for `lifetime` seconds. Whether there's one.
    pub fn refresh(&mut self, client: &Client, lifetime: u32, now: Instant) -> bool {
        self.clean(now);
        let Some(a) = self.allocations.get_mut(client) else {
            return false;
        };
        if lifetime == 0 {
            self.allocations.remove(client);
        } else {
            a.expires = now + Duration::from_secs(lifetime.into());
        }
        true
    }

    /// Whether these may send something to the client, and it to them, all of them or none. With a
    /// channel it's one, which has that number from now on. If not, why.
    pub fn permit(
        &mut self,
        client: &Client,
        peers: &[SocketAddr],
        channel: Option<u16>,
        now: Instant,
    ) -> Result<(), (u16, &'static str)> {
        let config = &self.config;
        let a = self.allocations.get_mut(client);
        let Some(a) = a.filter(|a| a.expires > now) else {
            return Err((437, "Allocation Mismatch"));
        };
        let ours = [client.local_ip, a.address.ip(), config.relay_bind_ip];
        for peer in peers {
            if peer.is_ipv4() != a.address.is_ipv4() {
                return Err((443, "Peer Address Family Mismatch"));
            }
            if (channel.is_some() && peer.port() == 0)
                || !ordinary_address(SocketAddr::new(peer.ip(), 1))
                || (!config.allow_private_peers && !public_ip(peer.ip()))
                || (peer.port() == self.control_port && ours.contains(&peer.ip()))
                || *peer == a.address
            {
                return Err((403, "Forbidden Peer Address"));
            }
        }
        a.allow(&config.limits, peers, channel, now)
    }

    /// Whether that's this server itself, but no address of another client: what else runs on it
    /// isn't for them.
    fn is_ours(&self, client: &Client, peer: SocketAddr, now: Instant) -> bool {
        let config = &self.config;
        let relays = [config.relay_advertise_ip, config.relay_bind_ip].contains(&peer.ip());
        let given = |(its, a): (&Client, &Allocation<S>)| {
            relays && its != client && a.expires > now && a.address.port() == peer.port()
        };
        (relays || peer.ip() == client.local_ip)
            && (peer.port() == self.control_port
                || !config.allow_private_peers && !self.allocations.iter().any(given))
    }

    /// From which socket so many bytes go where, if they may.
    pub fn carry_out(
        &mut self,
        client: &Client,
        to: To,
        len: usize,
        now: Instant,
    ) -> Option<(&S, SocketAddr)> {
        let peer = match to {
            To::Peer(peer) => peer,
            To::Channel(channel) => {
                let its = self.get(client, now)?.channels.get(&channel);
                its.filter(|(_, expires)| *expires > now)?.0
            }
        };
        let ours = self.is_ours(client, peer, now);
        let limits = &self.config.limits;
        let a = self.allocations.get_mut(client)?;
        let may = a.expires > now
            && len <= limits.max_payload
            && ordinary_address(peer)
            && peer.is_ipv4() == a.address.is_ipv4()
            && a.permitted(peer.ip(), now)
            && a.address != peer
            && !ours
            && a.quota.take(limits.bytes_per_second.into(), len + 64, now)
            && self.config.carries(&a.account, len);
        may.then_some((&a.socket, peer))
    }

    /// Whether so many bytes that came to that address go to the client, and as which channel.
    pub fn carry_in(
        &mut self,
        client: &Client,
        (relay, peer): (SocketAddr, SocketAddr),
        len: usize,
        now: Instant,
    ) -> Option<Option<u16>> {
        let limits = &self.config.limits;
        let a = self.allocations.get_mut(client)?;
        let may = a.expires > now
            && a.address == relay
            && a.permitted(peer.ip(), now)
            && a.quota.take(limits.bytes_per_second.into(), len + 64, now)
            && self.config.carries(&a.account, len);
        let its =
            |(_, (to, expires)): &(&u16, &(SocketAddr, Instant))| *to == peer && *expires > now;
        may.then(|| a.channels.iter().find(its).map(|(channel, _)| *channel))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::turn::Credentials;

    /// A server with several addresses may run something at the same port of another one.
    #[test]
    fn only_the_address_itself_is_another_clients() {
        let ip = |last| IpAddr::from([9, 9, 9, last]);
        let mut config = TurnConfig::new("test", Credentials::default(), ip(1));
        config.relay_bind_ip = ip(3);
        let (mut table, now) = (Table::new(config, 3479), Instant::now());
        let client = |port| Client {
            remote: ([8, 8, 8, 8], port).into(),
            local_ip: ip(2),
        };
        for port in [5000, 6000] {
            let new = Allocation {
                id: Default::default(),
                grant: 600,
                expires: now + Duration::from_secs(600),
                user: "a".into(),
                account: "a".into(),
                socket: (),
                address: (ip(1), port).into(),
                permissions: HashMap::new(),
                channels: HashMap::new(),
                quota: Bucket::default(),
            };
            table.insert(client(port), new);
        }
        let me = client(5000);
        let all = [1, 2, 3].map(|last| (ip(last), 6000).into());
        table.permit(&me, &all, None, now).unwrap();
        let mut reaches = |last, port| {
            let to = To::Peer((ip(last), port).into());
            table.carry_out(&me, to, 1, now).is_some()
        };
        assert!(reaches(1, 6000) && reaches(3, 6000));
        assert!(!reaches(2, 6000), "that's another address of the server");
        assert!(!reaches(1, 5000) && !reaches(3, 5000), "that's its own");
    }
}

/// What's proven of the above: see `formal/README.md`.
#[cfg(kani)]
pub(super) mod proofs {
    use super::*;
    use std::{
        cmp::PartialEq as Same,
        mem::{ManuallyDrop, MaybeUninit},
        net::{Ipv4Addr, Ipv6Addr},
    };

    /// The same as the standard library's, but at once.
    pub fn same_v4(a: &Ipv4Addr, b: &Ipv4Addr) -> bool {
        a.to_bits() == b.to_bits()
    }

    pub fn same_v6(a: &Ipv6Addr, b: &Ipv6Addr) -> bool {
        a.to_bits() == b.to_bits()
    }

    /// Whatever is in the memory, for what nobody may look at.
    fn anything<T>() -> T {
        unsafe { MaybeUninit::uninit().assume_init() }
    }

    fn now() -> Instant {
        let at: (u64, u32) = (kani::any(), kani::any());
        kani::assume(at.0 < 1 << 40 && at.1 < 1_000_000_000);
        unsafe { std::mem::transmute([at.0, u64::from(at.1)]) }
    }

    /// Whether there's enough of its limit.
    fn any_take<const MOST: u64>(_: &mut Bucket<MOST>, _: u64, _: usize, _: Instant) -> bool {
        kani::any()
    }

    fn any_ip() -> IpAddr {
        match kani::any() {
            true => IpAddr::V4(kani::any::<u32>().into()),
            false => IpAddr::V6(kani::any::<u128>().into()),
        }
    }

    pub fn any_address() -> SocketAddr {
        SocketAddr::new(any_ip(), kani::any())
    }

    fn any_client() -> Client {
        Client {
            remote: any_address(),
            local_ip: any_ip(),
        }
    }

    fn any_account() -> String {
        String::from(if kani::any() { "a" } else { "b" })
    }

    /// No packet is larger.
    fn any_len() -> usize {
        kani::any::<u16>().into()
    }

    fn any_limit() -> usize {
        kani::any_where(|most| *most <= 3)
    }

    pub type Any = ManuallyDrop<Table<u8>>;

    fn one(socket: u8) -> Allocation<u8> {
        Allocation {
            id: anything(),
            grant: kani::any(),
            expires: now(),
            user: String::new(),
            account: any_account(),
            socket,
            address: any_address(),
            permissions: anything(),
            channels: anything(),
            quota: anything(),
        }
    }

    /// Any table there is with up to three clients, and one of them, who may have an address, and
    /// up to three permissions and channels. Nothing but that client's own is ever looked at.
    pub fn any() -> (Any, Client) {
        any_with(kani::any(), kani::any())
    }

    /// The same with nobody else.
    pub fn alone() -> (Any, Client) {
        any_with(false, false)
    }

    fn any_with(one_more: bool, another: bool) -> (Any, Client) {
        let config = TurnConfig {
            realm: String::new(),
            credentials: anything(),
            relay_bind_ip: any_ip(),
            relay_advertise_ip: any_ip(),
            allow_private_peers: kani::any(),
            relay_ports: None,
            limits: TurnLimits {
                allocations: any_limit(),
                allocations_per_user: any_limit(),
                allocations_per_ip: any_limit(),
                permissions_per_allocation: any_limit(),
                channels_per_allocation: any_limit(),
                bytes_per_second: kani::any(),
                max_lifetime: kani::any(),
                max_payload: kani::any(),
            },
            carry: None,
        };
        let mut table = ManuallyDrop::new(Table::new(config, kani::any()));
        let (me, others) = (any_client(), [any_client(), any_client()]);
        kani::assume(me != others[0] && me != others[1] && others[0] != others[1]);
        let permission = || kani::any::<bool>().then(|| (any_ip(), now()));
        let permissions = [permission(), permission(), permission()];
        let channel = || kani::any::<bool>().then(|| (kani::any(), (any_address(), now())));
        let channels = [channel(), channel(), channel()];
        kani::assume(are_apart(&permissions) && are_apart(&channels));
        let mine = Allocation {
            permissions: HashMap::of(permissions),
            channels: HashMap::of(channels),
            ..one(0)
        };
        for (a, b) in [(0, 1), (1, 2), (2, 0)] {
            kani::assume(is_valid(&table.config, &mine, a, b));
        }
        let is = |is: bool, client, a| is.then_some((client, a));
        table.allocations = HashMap::of([
            is(kani::any(), me, mine),
            is(one_more, others[0], one(1)),
            is(another, others[1], one(2)),
        ]);
        (table, me)
    }

    fn are_apart<K: PartialEq, V>(all: &[Option<(K, V)>; 3]) -> bool {
        let same = |a: usize, b: usize| match (&all[a], &all[b]) {
            (Some(a), Some(b)) => a.0 == b.0,
            _ => false,
        };
        !same(0, 1) && !same(1, 2) && !same(0, 2)
    }

    fn may_be_peer(config: &TurnConfig, a: &Allocation<u8>, ip: IpAddr) -> bool {
        let public = config.allow_private_peers || public_ip(ip);
        public && ip.is_ipv4() == a.address.is_ipv4() && ordinary_address(SocketAddr::new(ip, 1))
    }

    /// Whatever two permissions and channels are looked at.
    fn is_valid(config: &TurnConfig, a: &Allocation<u8>, one: usize, other: usize) -> bool {
        let limits = &config.limits;
        let its = a.permissions.each()[one].is_none_or(|(ip, _)| may_be_peer(config, a, *ip));
        let channels = a.channels.each();
        let sound = channels[one].is_none_or(|(_, (to, _))| {
            may_be_peer(config, a, to.ip()) && to.port() != 0 && *to != a.address
        });
        let apart = match (channels[one], channels[other]) {
            (Some((n, (to, _))), Some((m, (too, _)))) => (n == m) == (to == too),
            _ => true,
        };
        its && sound
            && apart
            && a.permissions.len() <= limits.permissions_per_allocation
            && a.channels.len() <= limits.channels_per_allocation
    }

    fn check(table: &Table<u8>, me: &Client) {
        if let Some(a) = table.allocations.get(me) {
            let (one, other) = kani::any_where(|(a, b)| *a < 3 && *b < 3);
            assert!(is_valid(&table.config, a, one, other));
        }
    }

    /// Since when and how long someone is allowed to, if it's still so.
    pub fn permission(table: &Table<u8>, me: &Client, ip: IpAddr, now: Instant) -> Option<Instant> {
        let its = table.get(me, now)?.permissions.get(&ip);
        its.copied().filter(|until| *until > now)
    }

    fn channel(table: &Table<u8>, me: &Client, n: u16, now: Instant) -> Option<SocketAddr> {
        let its = table.get(me, now)?.channels.get(&n);
        its.filter(|(_, until)| *until > now).map(|(to, _)| *to)
    }

    /// Where something went, from the client's own address and only where it's allowed.
    fn carry_out(table: &mut Table<u8>, me: &Client, to: To, now: Instant) -> Option<SocketAddr> {
        let sent = table.carry_out(me, to, any_len(), now);
        let sent = sent.map(|(socket, peer)| (*socket, peer));
        let Some((socket, peer)) = sent else {
            return None;
        };
        assert!(socket == 0, "it came from someone else's address");
        assert!(permission(table, me, peer.ip(), now).is_some());
        let config = &table.config;
        assert!(config.allow_private_peers || public_ip(peer.ip()));
        let ours = [me.local_ip, config.relay_bind_ip, config.relay_advertise_ip];
        if ours.contains(&peer.ip()) {
            assert!(peer.port() != table.control_port);
            let others = table.allocations.each();
            let given = others.into_iter().flatten().any(|(_, a)| {
                let its = [config.relay_advertise_ip, config.relay_bind_ip];
                a.socket != 0
                    && a.expires > now
                    && a.address.port() == peer.port()
                    && its.contains(&peer.ip())
            });
            assert!(given || config.allow_private_peers, "it's no client's");
            kani::cover!(!config.allow_private_peers, "to another client");
        }
        kani::cover!(peer.is_ipv6());
        Some(peer)
    }

    #[kani::proof]
    #[kani::stub(Bucket::take, any_take)]
    #[kani::stub(<Ipv4Addr as Same>::eq, same_v4)]
    #[kani::stub(<Ipv6Addr as Same>::eq, same_v6)]
    #[kani::unwind(5)]
    fn only_peers_that_are_allowed_get_something() {
        let ((mut table, me), now, peer) = (any(), now(), any_address());
        let sent = carry_out(&mut table, &me, To::Peer(peer), now);
        assert!(sent.is_none_or(|to| to == peer));
    }

    #[kani::proof]
    #[kani::stub(Bucket::take, any_take)]
    #[kani::stub(<Ipv4Addr as Same>::eq, same_v4)]
    #[kani::stub(<Ipv6Addr as Same>::eq, same_v6)]
    #[kani::unwind(5)]
    fn a_channel_goes_to_the_one_it_is_for() {
        let ((mut table, me), now, n) = (any(), now(), kani::any());
        let its = channel(&table, &me, n, now);
        let sent = carry_out(&mut table, &me, To::Channel(n), now);
        assert!(sent.is_none() || sent == its);
        kani::cover!(its.is_none(), "nobody has it");
    }

    #[kani::proof]
    #[kani::stub(Bucket::take, any_take)]
    #[kani::stub(<Ipv4Addr as Same>::eq, same_v4)]
    #[kani::stub(<Ipv6Addr as Same>::eq, same_v6)]
    #[kani::unwind(5)]
    fn only_from_peers_that_are_allowed_something_comes() {
        let ((mut table, me), now) = (any(), now());
        let (relay, peer, n) = (any_address(), any_address(), kani::any());
        let Some(comes) = table.carry_in(&me, (relay, peer), any_len(), now) else {
            return;
        };
        assert!(table.get(&me, now).unwrap().address == relay);
        assert!(permission(&table, &me, peer.ip(), now).is_some());
        let its = channel(&table, &me, n, now) == Some(peer);
        assert!(
            its == (comes == Some(n)),
            "it's said to come from another one"
        );
        kani::cover!(its, "as what the client calls it");
        kani::cover!(comes.is_none(), "it has no number");
    }

    /// All of them or none, whatever is wrong with one, and nothing else changes: whoever was allowed
    /// still is, just as long.
    fn permit(
        (mut table, me): (Any, Client),
        peers: &[SocketAddr],
        n: Option<u16>,
    ) -> (bool, Option<SocketAddr>) {
        let now = now();
        let (ip, number) = (any_ip(), kani::any());
        let was = permission(&table, &me, ip, now);
        let channel_was = channel(&table, &me, number, now);
        let done = table.permit(&me, peers, n, now).is_ok();
        let allowed = done && peers.iter().any(|peer| peer.ip() == ip);
        let is = permission(&table, &me, ip, now);
        let anew = Some(now + PERMISSION_LIFETIME);
        assert!(is == if allowed { anew } else { was });
        let is = channel(&table, &me, number, now);
        let asked = done && n == Some(number);
        assert!(is == if asked { Some(peers[0]) } else { channel_was });
        assert!(!asked || channel_was.is_none_or(|to| to == peers[0]));
        kani::cover!(done);
        kani::cover!(!done && was.is_some());
        (asked, channel_was)
    }

    #[kani::proof]
    #[kani::stub(<Ipv4Addr as Same>::eq, same_v4)]
    #[kani::stub(<Ipv6Addr as Same>::eq, same_v6)]
    #[kani::unwind(5)]
    fn who_is_allowed_is_all_that_changes() {
        let (asked, channel_was) = permit(alone(), &[any_address()], kani::any());
        kani::cover!(asked && channel_was.is_none(), "a new channel");
        kani::cover!(asked && channel_was.is_some(), "one that goes on");
    }

    #[kani::proof]
    #[kani::stub(<Ipv4Addr as Same>::eq, same_v4)]
    #[kani::stub(<Ipv6Addr as Same>::eq, same_v6)]
    #[kani::unwind(5)]
    fn nobody_is_allowed_too_many() {
        let ((mut table, me), n) = (alone(), kani::any());
        let done = table.permit(&me, &[any_address()], n, now()).is_ok();
        check(&table, &me);
        kani::cover!(done && n.is_some());
        kani::cover!(!done);
    }

    static mut MAY: bool = false;

    /// In place of `Allocation::allow`: it's noted that these may be.
    fn noted<S>(
        _: &mut Allocation<S>,
        _: &TurnLimits,
        _: &[SocketAddr],
        _: Option<u16>,
        _: Instant,
    ) -> Result<(), (u16, &'static str)> {
        unsafe { MAY = true };
        Ok(())
    }

    #[kani::proof]
    #[kani::stub(<Ipv4Addr as Same>::eq, same_v4)]
    #[kani::stub(<Ipv6Addr as Same>::eq, same_v6)]
    #[kani::stub(Allocation::allow, noted)]
    #[kani::unwind(5)]
    fn if_one_may_not_be_none_is() {
        let ((mut table, me), peers) = (alone(), [any_address(), any_address()]);
        let done = table.permit(&me, &peers, None, now()).is_ok();
        let may = |a, peer: &SocketAddr| may_be_peer(&table.config, a, peer.ip());
        if let Some(a) = table.allocations.get(&me) {
            assert!(!done || may(a, &peers[0]) && may(a, &peers[1]));
        }
        assert!(done == unsafe { MAY });
        kani::cover!(done);
        kani::cover!(!done);
    }

    /// Otherwise all of them are, or there are too many, and nothing else changes.
    #[kani::proof]
    #[kani::stub(<Ipv4Addr as Same>::eq, same_v4)]
    #[kani::stub(<Ipv6Addr as Same>::eq, same_v6)]
    #[kani::unwind(5)]
    fn several_are_allowed_at_once() {
        let permission = || kani::any::<bool>().then(|| (any_ip(), now()));
        let permissions = [permission(), permission(), permission()];
        kani::assume(are_apart(&permissions));
        let (mut a, now) = (ManuallyDrop::new(one(0)), now());
        a.permissions = HashMap::of(permissions);
        a.channels = HashMap::new();
        let limits = TurnLimits {
            permissions_per_allocation: any_limit(),
            ..Default::default()
        };
        kani::assume(a.permissions.len() <= limits.permissions_per_allocation);
        let (ip, peers) = (any_ip(), [any_address(), any_address()]);
        let until = |a: &Allocation<u8>| {
            let its = a.permissions.get(&ip).copied();
            its.filter(|until| *until > now)
        };
        let was = until(&a);
        let done = a.allow(&limits, &peers, None, now).is_ok();
        let asked = done && (peers[0].ip() == ip || peers[1].ip() == ip);
        let anew = Some(now + PERMISSION_LIFETIME);
        assert!(until(&a) == if asked { anew } else { was });
        assert!(a.permissions.len() <= limits.permissions_per_allocation);
        assert!(a.channels.is_empty());
        kani::cover!(done && peers[0].ip() != peers[1].ip());
        kani::cover!(!done && was.is_some());
    }

    /// Never more than there may be: in all, for one account and for one network.
    #[kani::proof]
    #[kani::stub(<Ipv4Addr as Same>::eq, same_v4)]
    #[kani::stub(<Ipv6Addr as Same>::eq, same_v6)]
    #[kani::unwind(5)]
    fn nobody_has_too_many_addresses() {
        let ((mut table, me), now) = (any(), now());
        let account = any_account();
        let new = any_client();
        // One that has an address already gets that one again.
        kani::assume(table.get(&new, now).is_none());
        if !table.has_room(&new, &account, now) {
            kani::cover!(table.allocations.is_empty(), "none may");
            return;
        }
        let mut a = one(3);
        a.account = account.clone();
        table.insert(new, a);
        let limits = &table.config.limits;
        let all = table.allocations.each();
        let count = |is: &dyn Fn(&Client, &Allocation<u8>) -> bool| {
            all.iter().flatten().filter(|(c, a)| is(c, a)).count()
        };
        assert!(all.iter().flatten().count() <= limits.allocations);
        assert!(count(&|_, a| a.account == account) <= limits.allocations_per_user);
        let near = |c: &Client, _: &_| network(c.remote.ip()) == network(new.remote.ip());
        assert!(count(&near) <= limits.allocations_per_ip);
        kani::cover!(table.allocations.len() == 3);
    }

    /// One that's over can't be had back, and nobody else's changes.
    #[kani::proof]
    #[kani::stub(<Ipv4Addr as Same>::eq, same_v4)]
    #[kani::stub(<Ipv6Addr as Same>::eq, same_v6)]
    #[kani::unwind(5)]
    fn an_address_lasts_as_long_as_was_said() {
        let ((mut table, me), now) = (any(), now());
        let (by, lifetime, later) = (any_client(), kani::any(), now_or_later());
        let was = table.get(&me, now).map(|a| a.expires);
        let its = by == me;
        let done = table.refresh(&by, lifetime, now);
        check(&table, &me);
        let until = match was {
            Some(_) if its => (lifetime > 0).then(|| now + Duration::from_secs(lifetime.into())),
            was => was,
        };
        assert!(!its || done == was.is_some());
        let later = now + later;
        let is = table.get(&me, later).map(|a| a.expires);
        assert!(is == until.filter(|until| *until > later));
        kani::cover!(its && is.is_some());
        kani::cover!(done && !its);
        kani::cover!(done && its && lifetime == 0);
    }

    fn now_or_later() -> Duration {
        Duration::new(kani::any::<u32>().into(), 0)
    }
}
