//! The machine's network interfaces, and sockets that stay on one of them:
//! how a transfer uses Ethernet and Wi-Fi side by side.

use std::net::IpAddr;

/// A network interface with an address peers or relays can be reached from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Interface {
    pub name: String,
    pub index: Option<u32>,
    pub ips: Vec<IpAddr>,
    /// Costs money by the byte. For whoever can ask the system to fill in:
    /// [`interfaces`] can't tell.
    pub metered: bool,
}

/// Whose address it is, as far as that can be told: with IPv6 everyone has a
/// whole /64 of them.
pub fn network(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6((v6.to_bits() & !u128::from(u64::MAX)).into()),
        v4 => v4,
    }
}

/// Whether an address is one of the internet's: the same everywhere.
pub fn public_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let [a, b, _, _] = ip.octets();
            a != 0
                && a < 224
                && !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_documentation()
                && (a != 100 || !(64..=127).contains(&b))
                && (a != 198 || !(18..=19).contains(&b))
                && (a != 192 || b != 0 || ip.octets()[2] != 0)
        }
        IpAddr::V6(ip) => {
            let bytes = ip.octets();
            // The currently assigned IPv6 global-unicast block. Exclude
            // documentation and transition prefixes.
            bytes[0] & 0xe0 == 0x20
                && bytes[..4] != [0x20, 1, 0x0d, 0xb8]
                && bytes[..4] != [0x20, 1, 0, 0]
                && bytes[..2] != [0x20, 2]
        }
    }
}

#[cfg(any(not(feature = "tcp"), target_os = "wasi"))]
pub fn interfaces() -> Vec<Interface> {
    Vec::new()
}

#[cfg(all(feature = "tcp", not(target_os = "wasi")))]
pub use with_sockets::{broadcasts, connect, interfaces, name_of, route_to};

#[cfg(all(feature = "tcp", not(target_os = "wasi")))]
mod with_sockets {
    use super::*;
    use socket2::{Domain, Socket, Type};
    use std::{
        io,
        net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    };
    use tokio::net::{lookup_host, TcpSocket, TcpStream, ToSocketAddrs};

    /// The interfaces to open paths over, the one the system prefers first.
    pub fn interfaces() -> Vec<Interface> {
        let all = if_addrs::get_if_addrs().unwrap_or_default();
        let internet = ["192.0.2.1:9", "[2001:db8::1]:9"].map(|a| a.parse().unwrap());
        let preferred: Vec<IpAddr> = internet.into_iter().filter_map(route_to).collect();
        let is_preferred = |ip: IpAddr| preferred.contains(&ip);
        let mut found: Vec<Interface> = Vec::new();
        for i in &all {
            if i.is_loopback()
                || i.is_link_local()
                || matches!(i.oper_status, if_addrs::IfOperStatus::Down)
            {
                continue;
            }
            match found.iter_mut().find(|f| f.name == i.name) {
                Some(f) => f.ips.push(i.ip()),
                None => found.push(Interface {
                    name: i.name.clone(),
                    index: i.index,
                    ips: vec![i.ip()],
                    metered: false,
                }),
            }
        }
        found.sort_by_key(|i| !i.ips.iter().any(|ip| is_preferred(*ip)));
        found
    }

    /// Our addresses in the networks around, and the one for all in each.
    pub fn broadcasts() -> Vec<(Ipv4Addr, Option<Ipv4Addr>)> {
        let all = if_addrs::get_if_addrs().unwrap_or_default().into_iter();
        let up = all.filter(|i| !matches!(i.oper_status, if_addrs::IfOperStatus::Down));
        up.filter_map(|i| match i.addr {
            if_addrs::IfAddr::V4(a) if !a.is_loopback() => Some((a.ip, a.broadcast)),
            _ => None,
        })
        .collect()
    }

    /// The address of ours that the system would reach `to` from. Nothing
    /// is sent.
    pub fn route_to(to: SocketAddr) -> Option<IpAddr> {
        let any: IpAddr = match to {
            SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
            SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
        };
        let s = UdpSocket::bind((any, 0)).ok()?;
        s.connect(to).ok()?;
        Some(s.local_addr().ok()?.ip())
    }

    /// The name of the interface that has the address `ip`.
    pub fn name_of(ip: IpAddr) -> Option<String> {
        let ip = ip.to_canonical();
        let all = if_addrs::get_if_addrs().ok()?;
        all.into_iter().find(|i| i.ip() == ip).map(|i| i.name)
    }

    impl Interface {
        /// A non-blocking socket to reach `target` with, over this interface
        /// whatever the system would choose.
        pub fn socket(&self, target: SocketAddr, ty: Type) -> io::Result<Socket> {
            let ip = self.ips.iter().find(|ip| ip.is_ipv4() == target.is_ipv4());
            let ip = *ip.ok_or(io::ErrorKind::AddrNotAvailable)?;
            let socket = Socket::new(Domain::for_address(target), ty, None)?;
            socket.set_nonblocking(true)?;
            self.hold(&socket, target)?;
            // Windows picks the interface by its address.
            let any = match ip {
                ip if cfg!(windows) => ip,
                IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
                IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
            };
            socket.bind(&SocketAddr::new(any, 0).into())?;
            Ok(socket)
        }

        #[cfg(any(target_os = "linux", target_os = "android"))]
        fn hold(&self, socket: &Socket, _: SocketAddr) -> io::Result<()> {
            socket.bind_device(Some(self.name.as_bytes()))
        }

        #[cfg(target_vendor = "apple")]
        fn hold(&self, socket: &Socket, target: SocketAddr) -> io::Result<()> {
            let index = self.index.and_then(std::num::NonZeroU32::new);
            index.ok_or(io::ErrorKind::NotFound)?;
            if target.is_ipv4() {
                socket.bind_device_by_index_v4(index)
            } else {
                socket.bind_device_by_index_v6(index)
            }
        }

        #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
        fn hold(&self, _: &Socket, _: SocketAddr) -> io::Result<()> {
            Ok(())
        }
    }

    /// Connect to `to`, over interface `from` if there is one. What's written
    /// is sent at once.
    pub async fn connect(
        to: impl ToSocketAddrs,
        from: Option<&Interface>,
    ) -> io::Result<TcpStream> {
        let stream = reach(to, from).await?;
        stream.set_nodelay(true)?;
        Ok(stream)
    }

    async fn reach(to: impl ToSocketAddrs, from: Option<&Interface>) -> io::Result<TcpStream> {
        let Some(from) = from else {
            return TcpStream::connect(to).await;
        };
        let mut last = io::ErrorKind::AddrNotAvailable.into();
        for a in lookup_host(to).await? {
            let made = from.socket(a, Type::STREAM);
            match made.map(|s| TcpSocket::from_std_stream(s.into())) {
                Ok(s) => match s.connect(a).await {
                    Ok(s) => return Ok(s),
                    Err(e) => last = e,
                },
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[tokio::test]
        async fn sockets_stay_on_their_interface() {
            for i in interfaces() {
                assert!(!i.ips.is_empty(), "{i:?}");
                assert_eq!(name_of(i.ips[0]).as_ref(), Some(&i.name));
                // The machine's own addresses are on the loopback interface
                // only: held to another one, there is no way there.
                #[cfg(target_os = "linux")]
                {
                    let listener = tokio::net::TcpListener::bind((i.ips[0], 0)).await;
                    let to = listener.unwrap().local_addr().unwrap();
                    let s = i.socket(to, Type::STREAM).unwrap();
                    assert_eq!(s.device().unwrap().unwrap(), i.name.as_bytes());
                }
            }
        }
    }
}
