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
pub use with_sockets::{broadcasts, connect, first_of, interfaces, name_of, route_to};

#[cfg(all(feature = "tcp", not(target_os = "wasi")))]
mod with_sockets {
    use super::*;
    use futures::stream::{FuturesUnordered, StreamExt};
    use socket2::{Domain, Socket, Type};
    use std::{
        future::Future,
        io,
        net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
        sync::Arc,
        time::Duration,
    };
    use tokio::{
        net::{lookup_host, TcpSocket, TcpStream, ToSocketAddrs},
        sync::Notify,
    };

    /// How long one address of a name has before the next is tried as well.
    const NEXT_AFTER: Duration = Duration::from_millis(250);
    /// The same once it has answered, and there's more to say until it's of use.
    const ANSWERED: Duration = Duration::from_millis(1500);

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
        let one = |a, _| async move {
            match from {
                None => TcpStream::connect(a).await,
                Some(from) => {
                    let socket = from.socket(a, Type::STREAM)?;
                    TcpSocket::from_std_stream(socket.into()).connect(a).await
                }
            }
        };
        first_of(lookup_host(to).await?, one).await
    }

    /// The first of a name's addresses that `connect` gets to. A network may
    /// have IPv6 (or IPv4) that leads nowhere, without a word: each has only a
    /// moment before one of the other kind is tried at the same time. A bit more
    /// if it said on the way (`Notify`) that there's an answer.
    pub async fn first_of<T, E, F>(
        all: impl IntoIterator<Item = SocketAddr>,
        connect: impl Fn(SocketAddr, Arc<Notify>) -> F,
    ) -> Result<T, E>
    where
        E: From<io::Error>,
        F: Future<Output = Result<T, E>>,
    {
        let mut all = all.into_iter().peekable();
        let kind = all.peek().map(SocketAddr::is_ipv6);
        let (same, other): (Vec<_>, Vec<_>) = all.partition(|a| Some(a.is_ipv6()) == kind);
        let (mut same, mut other) = (same.into_iter(), other.into_iter());
        let mut next = move || {
            std::mem::swap(&mut same, &mut other);
            other.next().or_else(|| same.next())
        };
        let mut going = FuturesUnordered::new();
        let mut last = io::Error::from(io::ErrorKind::AddrNotAvailable).into();
        loop {
            let answered = Arc::new(Notify::new());
            let begun = next().map(|a| going.push(connect(a, answered.clone())));
            let more = begun.is_some();
            let mut wait = std::pin::pin!(tokio::time::sleep(NEXT_AFTER));
            loop {
                tokio::select! {
                    Some(done) = going.next() => match done {
                        Ok(done) => return Ok(done),
                        Err(e) => {
                            last = e;
                            break;
                        }
                    },
                    _ = &mut wait, if more => break,
                    _ = answered.notified(), if more => {
                        wait.as_mut().reset(tokio::time::Instant::now() + ANSWERED);
                    }
                    else => return Err(last),
                }
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// Whichever of a name's addresses lead nowhere, or fail: one that
        /// works is found soon, and if there's none, that's said.
        #[tokio::test(start_paused = true)]
        async fn one_that_works_is_found() {
            #[derive(Clone, Copy, PartialEq)]
            enum Way {
                Works,
                Fails,
                Silent,
            }
            use Way::*;
            let ways = [Works, Fails, Silent];
            for case in 0..81 * 16 {
                let (what, kinds) = (case / 16, case % 16);
                let all: Vec<_> = (0..4u16)
                    .map(|n| match kinds >> n & 1 {
                        0 => SocketAddr::new(Ipv4Addr::LOCALHOST.into(), n),
                        _ => SocketAddr::new(Ipv6Addr::LOCALHOST.into(), n),
                    })
                    .collect();
                let way = |a: SocketAddr| ways[what / 3usize.pow(a.port().into()) % 3];
                let connect = |a, _| async move {
                    match way(a) {
                        Works => Ok(a),
                        Fails => Err(io::Error::from(io::ErrorKind::ConnectionRefused)),
                        Silent => std::future::pending().await,
                    }
                };
                let began = tokio::time::Instant::now();
                let found = first_of(all.clone(), connect);
                let found = tokio::time::timeout(Duration::from_secs(60), found).await;
                let took = began.elapsed();
                let any = |way_: Way| all.iter().any(|a| way(*a) == way_);
                match found {
                    Ok(Ok(a)) => assert!(way(a) == Works && took < NEXT_AFTER * 4),
                    Ok(Err(e)) => {
                        assert!(!any(Works) && !any(Silent));
                        assert_eq!(e.kind(), io::ErrorKind::ConnectionRefused);
                    }
                    Err(_) => assert!(any(Silent) && !any(Works)),
                }
                // If all of one kind lead nowhere, one of the other is next.
                let first = all[0].is_ipv6();
                if let Some(other) = all.iter().find(|a| a.is_ipv6() != first) {
                    if way(*other) == Works {
                        assert!(took <= NEXT_AFTER, "{all:?} {what}");
                    }
                }
            }
            let none = first_of([], |_, _| async { Ok::<(), _>(()) }).await;
            let none: io::Error = none.unwrap_err();
            assert_eq!(none.kind(), io::ErrorKind::AddrNotAvailable);
        }

        /// One that's far away is asked once, and gone on from if it says no
        /// more.
        #[tokio::test(start_paused = true)]
        async fn who_answers_has_more_time() {
            let all = ["[::1]:1", "127.0.0.1:2"].map(|a| a.parse::<SocketAddr>().unwrap());
            for (whole, asked) in [(900, 1), (5_000, 2)] {
                let begun = std::sync::atomic::AtomicU32::new(0);
                let connect = |a: SocketAddr, answered: Arc<Notify>| {
                    let nth = begun.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    async move {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        answered.notify_one();
                        let rest = if nth == 0 { whole } else { 300 };
                        tokio::time::sleep(Duration::from_millis(rest)).await;
                        Ok::<_, io::Error>(a)
                    }
                };
                let found = first_of(all, connect).await.unwrap();
                assert_eq!(found, all[asked as usize - 1]);
                assert_eq!(begun.into_inner(), asked);
            }
        }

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
