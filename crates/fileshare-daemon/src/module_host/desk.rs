//! What a module asks FileShare for ([`Open`]), and whether it gets it.

use super::{files::Allowed, wasm::may_reach};
use crate::module::BackendSlot;
use fileshare_ipc::module::{doors, read_line, serve_fileshare, Manifest, Need, Open, Stream};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{copy_bidirectional, AsyncReadExt, AsyncWriteExt},
    net::{TcpSocket, TcpStream, UdpSocket},
    sync::oneshot,
    time::timeout,
};

/// For each address of a host.
const CONNECT_WITHIN: Duration = Duration::from_secs(10);

pub struct Desk {
    pub manifest: Manifest,
    /// The folder of its package.
    pub package: PathBuf,
    pub files: Allowed,
    pub backend: BackendSlot,
    /// Who waits for the stream for FileShare's calls.
    pub calls: Mutex<Option<oneshot::Sender<Stream>>>,
    /// FileShare's own, so that no module holds up what it's connected to.
    pub runtime: tokio::runtime::Handle,
}

async fn yes(stream: &mut Stream) -> io::Result<()> {
    stream.write_all(b"null\n").await
}

fn no(why: impl Into<String>) -> io::Error {
    io::Error::other(why.into())
}

impl Desk {
    pub fn attend(self: &Arc<Self>, mut stream: Stream) {
        let me = self.clone();
        self.runtime.spawn(async move {
            let asked = async {
                let line = read_line(&mut stream).await?;
                let what = serde_json::from_slice(&line);
                what.map_err(|e| no(format!("This FileShare doesn't know how to do that: {e}")))
            };
            let what = asked.await;
            let shown = format!("{what:?}");
            let done = match what {
                Ok(what) => me.give(what, stream).await,
                Err(e) => Err((e, Some(stream))),
            };
            if let Err((e, stream)) = done {
                tracing::debug!(module = me.manifest.id, "{shown}: {e}");
                if let (Some(mut stream), Ok(mut why)) =
                    (stream, serde_json::to_vec(&e.to_string()))
                {
                    why.push(b'\n');
                    let _ = stream.write_all(&why).await;
                }
            }
        });
    }

    fn needs(&self, need: Need) -> io::Result<()> {
        match self.manifest.needs.contains(&need) {
            true => Ok(()),
            false => Err(no(format!(
                "{} isn't allowed to do that.",
                self.manifest.name
            ))),
        }
    }

    /// The stream comes back if the module still has to be told what went
    /// wrong.
    async fn give(
        &self,
        what: Open,
        mut stream: Stream,
    ) -> Result<(), (io::Error, Option<Stream>)> {
        macro_rules! or_no {
            ($e:expr) => {
                match $e {
                    Ok(v) => v,
                    Err(e) => return Err((e.into(), Some(stream))),
                }
            };
        }
        let gone = |e: io::Error| (e, None);
        match what {
            Open::Calls => {
                let waiting = self.calls.lock().unwrap().take();
                let waiting = or_no!(waiting.ok_or_else(|| no("There's one of these already.")));
                yes(&mut stream).await.map_err(gone)?;
                let _ = waiting.send(stream);
            }
            Open::Fileshare => {
                // Modules start before FileShare is up.
                let backend = loop {
                    match self.backend.get() {
                        Some(b) => break b.upgrade(),
                        None => tokio::time::sleep(Duration::from_millis(50)).await,
                    }
                };
                let backend = or_no!(backend.ok_or_else(|| no("FileShare is closing.")));
                yes(&mut stream).await.map_err(gone)?;
                let served = serve_fileshare(stream, self.manifest.clone(), backend).await;
                served.map_err(|e| (io::Error::other(e), None))?;
            }
            Open::Door(door) => {
                yes(&mut stream).await.map_err(gone)?;
                doors::enter(&door, stream).map_err(gone)?;
            }
            Open::Connect {
                host,
                port,
                segment,
            } => {
                let mut there = or_no!(self.connect(&host, port, segment).await);
                yes(&mut stream).await.map_err(gone)?;
                let _ = copy_bidirectional(&mut stream, &mut there).await;
            }
            Open::Addresses => {
                or_no!(self.needs(Need::LocalNetwork));
                let any = SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0));
                let all = fileshare_core::transport::tcp::expand_unspecified(any);
                let all = all.iter().map(SocketAddr::ip);
                let all: Vec<_> = all.filter(|ip| !ip.is_loopback()).collect();
                let mut line = or_no!(serde_json::to_vec(&all));
                line.push(b'\n');
                yes(&mut stream).await.map_err(gone)?;
                stream.write_all(&line).await.map_err(gone)?;
            }
            Open::Service => {
                let mut there = or_no!(self.service().await);
                yes(&mut stream).await.map_err(gone)?;
                let _ = copy_bidirectional(&mut stream, &mut there).await;
            }
            Open::Setup => {
                or_no!(self.needs(Need::Administrator));
                yes(&mut stream).await.map_err(gone)?;
                self.set_up(stream).await.map_err(gone)?;
            }
            Open::Multicast {
                group,
                port,
                interface,
            } => {
                or_no!(self.needs(Need::LocalNetwork));
                let socket = or_no!(multicast(group, port, interface));
                yes(&mut stream).await.map_err(gone)?;
                let to = match group {
                    IpAddr::V4(ip) => SocketAddr::from((ip, port)),
                    IpAddr::V6(ip) => std::net::SocketAddrV6::new(ip, port, 0, interface).into(),
                };
                datagrams(stream, socket, to, interface)
                    .await
                    .map_err(gone)?;
            }
            Open::Advertise {
                company,
                data,
                interval_ms,
            } => {
                or_no!(self.needs(Need::Bluetooth));
                let _advert = or_no!(advertise(company, data, interval_ms).await);
                yes(&mut stream).await.map_err(gone)?;
                let _ = stream.read_u8().await;
            }
        }
        Ok(())
    }

    async fn connect(&self, host: &str, port: u16, segment: Option<u16>) -> io::Result<TcpStream> {
        let mut last = no(format!("{} may not connect to {host}.", self.manifest.name));
        for addr in tokio::net::lookup_host((host, port)).await? {
            if !may_reach(&self.manifest.needs, addr.ip()) {
                continue;
            }
            let socket = match addr {
                SocketAddr::V4(_) => TcpSocket::new_v4()?,
                SocketAddr::V6(_) => TcpSocket::new_v6()?,
            };
            #[cfg(unix)]
            if let Some(segment) = segment {
                socket2::SockRef::from(&socket).set_tcp_mss(segment.into())?;
            }
            #[cfg(not(unix))]
            let _ = segment;
            let _ = socket.set_nodelay(true);
            match timeout(CONNECT_WITHIN, socket.connect(addr)).await {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(e)) => last = e,
                Err(_) => last = io::ErrorKind::TimedOut.into(),
            }
        }
        Err(last)
    }

    #[cfg(unix)]
    async fn service(&self) -> io::Result<tokio::net::UnixStream> {
        self.needs(Need::Administrator)?;
        let name = &self.manifest.name;
        let service = self.manifest.service.as_ref();
        let service = service.ok_or_else(|| no(format!("{name} has no service.")))?;
        let there = tokio::net::UnixStream::connect(&service.socket).await;
        there.map_err(|e| match e.kind() {
            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
                no(format!("{name} isn't set up on this computer yet."))
            }
            io::ErrorKind::PermissionDenied => {
                no(format!("This account may not use {name}'s service."))
            }
            _ => e,
        })
    }

    #[cfg(not(unix))]
    async fn service(&self) -> io::Result<TcpStream> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Run the module's setup script as root, once the user has given their
    /// password.
    #[cfg(target_os = "linux")]
    async fn set_up(&self, mut stream: Stream) -> io::Result<()> {
        use tokio::io::{AsyncBufReadExt, BufReader};
        let service = self.manifest.service.as_ref();
        let service = service.ok_or(io::ErrorKind::NotFound)?;
        let script = self.package.join(&service.setup);
        if !script.is_file() {
            let why = format!(
                "This FileShare came without {}'s setup.",
                self.manifest.name
            );
            let mut last = serde_json::to_vec(&why)?;
            last.push(b'\n');
            return stream.write_all(&last).await;
        }
        // SAFETY: it can't fail.
        let user = unsafe { libc::getuid() };
        // systemd asks for the password itself. `pkexec` can't from here:
        // FileShare's service may not gain privileges.
        let run = tokio::process::Command::new("systemd-run")
            .args(["--quiet", "--wait", "--pipe", "--collect", "/bin/sh"])
            .arg(&script)
            .arg(user.to_string())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn();
        let by_hand = format!("Run this in a terminal: sudo sh '{}'", script.display());
        let why = match run {
            Ok(mut run) => {
                let out = run.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?;
                let mut lines = BufReader::new(out).lines();
                while let Some(line) = lines.next_line().await? {
                    stream.write_all(format!("{line}\n").as_bytes()).await?;
                }
                let out = run.wait_with_output().await?;
                let said = String::from_utf8_lossy(&out.stderr);
                (!out.status.success()).then(|| {
                    tracing::warn!(module = self.manifest.id, "{}: {said}", script.display());
                    let why = said.trim().lines().last().unwrap_or("it didn't work");
                    format!("{} wasn't set up: {why}. {by_hand}", self.manifest.name)
                })
            }
            Err(_) => Some(by_hand),
        };
        let mut last = serde_json::to_vec(&why)?;
        last.push(b'\n');
        stream.write_all(&last).await
    }

    #[cfg(not(target_os = "linux"))]
    async fn set_up(&self, mut stream: Stream) -> io::Result<()> {
        stream
            .write_all(b"\"It can't be set up on this system.\"\n")
            .await
    }
}

async fn advertise(
    company: u16,
    data: Vec<u8>,
    interval_ms: u32,
) -> io::Result<Box<dyn std::any::Any + Send + Sync>> {
    #[cfg(feature = "bluetooth")]
    return fileshare_bluetooth::advertise(company, data, interval_ms).await;
    #[cfg(not(feature = "bluetooth"))]
    {
        let _ = (company, data, interval_ms);
        Err(io::ErrorKind::Unsupported.into())
    }
}

fn multicast(group: IpAddr, port: u16, interface: u32) -> io::Result<UdpSocket> {
    use socket2::{Domain, InterfaceIndexOrAddress, Protocol, Socket, Type};
    if !group.is_multicast() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let any: IpAddr = match group {
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let at = SocketAddr::from((any, port));
    let socket = Socket::new(Domain::for_address(at), Type::DGRAM, Some(Protocol::UDP))?;
    if group.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    socket.set_reuse_port(true)?;
    socket.bind(&at.into())?;
    match group {
        IpAddr::V4(ip) => {
            let on = InterfaceIndexOrAddress::Index(interface);
            socket.join_multicast_v4_n(&ip, &on)?;
            socket.set_multicast_ttl_v4(255)?;
            socket.set_multicast_loop_v4(false)?;
        }
        IpAddr::V6(ip) => {
            socket.join_multicast_v6(&ip, interface)?;
            socket.set_multicast_if_v6(interface)?;
            socket.set_multicast_hops_v6(255)?;
            socket.set_multicast_loop_v6(false)?;
        }
    }
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket.into())
}

/// Datagrams both ways, each after its length, until the module is done.
async fn datagrams(
    stream: Stream,
    socket: UdpSocket,
    to: SocketAddr,
    interface: u32,
) -> io::Result<()> {
    let (mut from_module, mut to_module) = tokio::io::split(stream);
    let send = async {
        let mut buf = vec![0; usize::from(u16::MAX)];
        while let Ok(len) = from_module.read_u16().await {
            let data = &mut buf[..usize::from(len)];
            from_module.read_exact(data).await?;
            // The network may be down for a moment.
            let _ = socket.send_to(data, to).await;
        }
        Ok(())
    };
    let receive = async {
        let mut buf = vec![0; usize::from(u16::MAX)];
        loop {
            let (len, from) = match socket.recv_from(&mut buf).await {
                Ok(got) => got,
                Err(_) => {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
            };
            // The socket gets what arrives on any interface.
            if matches!(from, SocketAddr::V6(a) if a.scope_id() != interface) {
                continue;
            }
            to_module.write_u16(len as u16).await?;
            to_module.write_all(&buf[..len]).await?;
        }
    };
    tokio::select! {
        done = send => done,
        done = receive => done,
    }
}
