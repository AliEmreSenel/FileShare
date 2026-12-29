//! Who has which address of a TURN server, and what's carried for them, without the sockets. Nothing
//! is used after its time, also if it's still there.

use super::{TurnConfig, TurnLimits};
use crate::{
    candidate::{ordinary_address, public_ip},
    stun::codec::TransactionId,
};
use fileshare_core::{engine::Bucket, interface::network};
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::time::Instant;

const PERMISSION_LIFETIME: Duration = Duration::from_secs(300);
const CHANNEL_LIFETIME: Duration = Duration::from_secs(600);

#[derive(Clone, Copy, Hash, Eq, PartialEq)]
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
