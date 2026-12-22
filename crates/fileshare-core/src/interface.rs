//! The machine's network interfaces, and sockets that stay on one of them:
//! how a transfer uses Ethernet and Wi-Fi side by side.

use std::net::IpAddr;

/// A network interface with an address peers or relays can be reached from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Interface {
    pub name: String,
    pub index: Option<u32>,
    pub ips: Vec<IpAddr>,
    /// Costs money by the byte, as far as is known.
    pub metered: bool,
}

/// Whether `name` is mobile data.
fn is_cellular(name: &str) -> bool {
    ["pdp_ip", "rmnet", "ccmni", "wwan", "wwp"]
        .iter()
        .any(|p| name.starts_with(p))
}

/// Whether `ip` is one that iPhones, or older Android phones, give out on
/// their hotspots.
#[cfg(feature = "tcp")]
fn is_hotspot(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v4) if matches!(v4.octets(), [172, 20, 10, 0..16] | [192, 168, 43, _]))
}

/// Whether the interface is a VPN or another tunnel over the others.
pub fn is_tunnel(name: &str, point_to_point: bool) -> bool {
    let name = name.to_ascii_lowercase();
    let named = || {
        [
            "tun",
            "tap",
            "utun",
            "wg",
            "tailscale",
            "wireguard",
            "vpn",
            "zt",
            "ppp",
            "ipsec",
        ]
        .iter()
        .any(|p| name.starts_with(p))
    };
    !is_cellular(&name) && (point_to_point || named())
}

#[cfg(not(feature = "tcp"))]
pub fn interfaces() -> Vec<Interface> {
    Vec::new()
}

#[cfg(feature = "tcp")]
pub use with_sockets::{connect, interfaces, name_of, route_to};

#[cfg(feature = "tcp")]
mod with_sockets {
    use super::*;
    use socket2::{Domain, Socket, Type};
    use std::{
        io,
        net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    };
    use tokio::net::{lookup_host, TcpSocket, TcpStream, ToSocketAddrs};

    /// The interfaces to open paths over, the one the system prefers first.
    /// Tunnels aren't among them: they run over the others. With a VPN
    /// carrying everything there are none, so nothing goes around it.
    pub fn interfaces() -> Vec<Interface> {
        let all = if_addrs::get_if_addrs().unwrap_or_default();
        let internet = ["192.0.2.1:9", "[2001:db8::1]:9"].map(|a| a.parse().unwrap());
        let preferred: Vec<IpAddr> = internet.into_iter().filter_map(route_to).collect();
        let is_preferred = |ip: IpAddr| preferred.contains(&ip);
        if all
            .iter()
            .any(|i| is_preferred(i.ip()) && is_tunnel(&i.name, i.is_p2p()))
        {
            return Vec::new();
        }
        let mut found: Vec<Interface> = Vec::new();
        for i in &all {
            if i.is_loopback()
                || i.is_link_local()
                || matches!(i.oper_status, if_addrs::IfOperStatus::Down)
                || is_tunnel(&i.name, i.is_p2p())
            {
                continue;
            }
            let metered = is_cellular(&i.name) || is_hotspot(i.ip());
            match found.iter_mut().find(|f| f.name == i.name) {
                Some(f) => {
                    f.ips.push(i.ip());
                    f.metered |= metered;
                }
                None => found.push(Interface {
                    name: i.name.clone(),
                    index: i.index,
                    ips: vec![i.ip()],
                    metered,
                }),
            }
        }
        found.sort_by_key(|i| !i.ips.iter().any(|ip| is_preferred(*ip)));
        found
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

    /// Connect to `to`, over interface `from` if there is one.
    pub async fn connect(
        to: impl ToSocketAddrs,
        from: Option<&Interface>,
    ) -> io::Result<TcpStream> {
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

        #[test]
        fn tunnels_and_mobile_data() {
            assert!(is_tunnel("wg0", true) && is_tunnel("vpn0", false));
            assert!(is_tunnel("utun3", true) && !is_tunnel("en0", false));
            // Point-to-point on phones, and not a tunnel.
            assert!(!is_tunnel("pdp_ip0", true) && is_cellular("rmnet_data1"));
            assert!(is_hotspot([172, 20, 10, 3].into()) && !is_hotspot([172, 20, 11, 3].into()));
        }

        #[tokio::test]
        async fn sockets_stay_on_their_interface() {
            for i in interfaces() {
                assert!(!i.ips.is_empty(), "{i:?}");
                assert_eq!(name_of(i.ips[0]).as_ref(), Some(&i.name));
                let ip = i.ips[0];
                let listener = tokio::net::TcpListener::bind((ip, 0)).await.unwrap();
                let to = listener.local_addr().unwrap();
                // The machine's own addresses are on the loopback interface
                // only: held to another one, there is no way there.
                if cfg!(target_os = "linux") {
                    let s = i.socket(to, Type::STREAM).unwrap();
                    assert_eq!(s.device().unwrap().unwrap(), i.name.as_bytes());
                }
            }
        }
    }
}
