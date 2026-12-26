//! What a module asks FileShare for ([`Open`]), and whether it gets it.

use super::{files::Allowed, helper, wasm::may_reach, Modules};
use crate::module::BackendSlot;
use fileshare_core::engine::change::MADE;
use fileshare_ipc::{
    module::{
        doors, read_line, serve_fileshare, Manifest, Need, Open, ProgramSays, Stream, BUFFER,
    },
    SendParams,
};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    process::Stdio,
    sync::{Arc, Mutex, Weak},
    time::Duration,
};
use tokio::{
    io::{copy_bidirectional, AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::{TcpSocket, TcpStream, UdpSocket},
    sync::oneshot,
    time::timeout,
};

/// For each address of a host.
const CONNECT_WITHIN: Duration = Duration::from_secs(10);

pub struct Desk {
    /// With what it's allowed.
    pub manifest: Manifest,
    /// The folder of its package; none if it's compiled in.
    pub package: Option<PathBuf>,
    /// Its own folder.
    pub data: PathBuf,
    pub modules: Weak<Modules>,
    pub files: Arc<Allowed>,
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

    /// The stream comes back if the module still has to be told what went
    /// wrong.
    async fn give(
        self: &Arc<Self>,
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
        if !self.manifest.may_use(what.function()) {
            let why = format!("{} isn't allowed to do that.", self.manifest.name);
            return Err((no(why), Some(stream)));
        }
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
                let me = self.clone();
                let may_send = Box::new(move |p| me.may_send(p));
                let served = serve_fileshare(stream, self.manifest.clone(), backend, may_send);
                let served = served.await;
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
                let any = SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0));
                let all = fileshare_core::transport::tcp::expand_unspecified(any);
                let all = all.iter().map(SocketAddr::ip);
                let all: Vec<_> = all.filter(|ip| !ip.is_loopback()).collect();
                let mut line = or_no!(serde_json::to_vec(&all));
                line.push(b'\n');
                yes(&mut stream).await.map_err(gone)?;
                stream.write_all(&line).await.map_err(gone)?;
            }
            Open::Module { id, call } => {
                if !self.manifest.may_call(&id) {
                    let why = format!("{} may not use the module {id:?}.", self.manifest.name);
                    return Err((no(why), Some(stream)));
                }
                let modules = self.modules.upgrade();
                let modules = or_no!(modules.ok_or_else(|| no("FileShare is closing.")));
                let there = modules.stream(&id, &self.manifest.id, call).await;
                let mut there = or_no!(there.map_err(|e| no(e.to_string())));
                yes(&mut stream).await.map_err(gone)?;
                let _ = copy_bidirectional(&mut stream, &mut there).await;
            }
            Open::Run { program, args } => {
                let mut program = tokio::process::Command::new(program);
                let program = program.args(args).current_dir(&self.data);
                let program = program.stdin(Stdio::piped()).stdout(Stdio::piped());
                let program = program.stderr(Stdio::piped()).kill_on_drop(true);
                let running = or_no!(program.spawn());
                yes(&mut stream).await.map_err(gone)?;
                attend_program(stream, running).await.map_err(gone)?;
            }
            Open::Service => {
                let mut there = or_no!(self.service().await);
                yes(&mut stream).await.map_err(gone)?;
                let _ = copy_bidirectional(&mut stream, &mut there).await;
            }
            Open::Setup => {
                yes(&mut stream).await.map_err(gone)?;
                let package = self.package.as_deref().unwrap_or("".as_ref());
                let why = helper::run(&self.manifest, package, true, &mut stream).await;
                let mut last = or_no!(serde_json::to_vec(&why.map_err(gone)?));
                last.push(b'\n');
                stream.write_all(&last).await.map_err(gone)?;
            }
            Open::Multicast {
                group,
                port,
                interface,
            } => {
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
                let _advert = or_no!(advertise(company, data, interval_ms).await);
                yes(&mut stream).await.map_err(gone)?;
                let _ = stream.read_u8().await;
            }
        }
        Ok(())
    }

    /// It may have FileShare send what it has itself.
    fn may_send(&self, mut p: SendParams) -> fileshare_ipc::Result<SendParams> {
        let mut changed = false;
        for path in &mut p.paths {
            // Nothing holds back what's compiled in.
            if self.package.is_some() {
                *path = self.files.real(path, false).map_err(|e| {
                    let why = format!("{}: {}: {e}", self.manifest.name, path.display());
                    fileshare_ipc::IpcError::Protocol(why)
                })?;
            }
            changed |= path.iter().any(|part| part == MADE);
        }
        if let Some(modules) = self.modules.upgrade().filter(|_| changed) {
            // They did before the module got it.
            let changers = &modules.shared.changers;
            let mut left = p.modules.unwrap_or_else(|| changers.usual());
            left.retain(|name| changers.get(name).is_none_or(|c| !c.does().before));
            p.modules = Some(left);
        }
        Ok(p)
    }

    async fn connect(&self, host: &str, port: u16, segment: Option<u16>) -> io::Result<TcpStream> {
        let mut last = no(format!("{} may not connect to {host}.", self.manifest.name));
        if !self.manifest.needs.contains(&Need::Internet) && !stays_here(host) {
            return Err(last);
        }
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
        let name = &self.manifest.name;
        let service = self.manifest.service.as_ref();
        let service = service.ok_or_else(|| no(format!("{name} has no service.")))?;
        if !service.is_its_own() {
            return Err(no(format!(
                "{name} may not use {}.",
                service.socket.display()
            )));
        }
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
}

/// Whether looking up `host` tells nobody outside about it.
fn stays_here(host: &str) -> bool {
    let address = host.split('%').next().unwrap_or(host);
    address.parse::<IpAddr>().is_ok() || host.to_ascii_lowercase().ends_with(".local")
}

/// Pass on what a program says, and what it's told. It ends when the module
/// doesn't care anymore.
async fn attend_program(stream: Stream, mut program: tokio::process::Child) -> io::Result<()> {
    let (mut from_module, to_module) = tokio::io::split(stream);
    let to = Says(tokio::sync::Mutex::new(to_module));
    let input = program.stdin.take();
    let (out, err) = (program.stdout.take(), program.stderr.take());
    let feed = async {
        if let Some(mut input) = input {
            let _ = tokio::io::copy(&mut from_module, &mut input).await;
        }
        std::future::pending::<()>().await
    };
    let listen = async {
        let said = async { tokio::try_join!(to.pass(out, false), to.pass(err, true)) };
        let mut said = std::pin::pin!(said);
        let how = tokio::select! {
            said = &mut said => said.map(|_| None)?,
            how = program.wait() => Some(how?),
        };
        let how = match how {
            None => program.wait().await?,
            Some(how) => {
                // Something it started may hold on to its output.
                if let Ok(said) = timeout(Duration::from_secs(1), said).await {
                    said?;
                }
                how
            }
        };
        let code = how.code().map(i32::to_be_bytes);
        let code = code.as_ref().map_or(&[][..], |c| c);
        to.say(ProgramSays::Exit, code).await
    };
    // A program that's silent shows only this way that nobody listens.
    let still_there = async {
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            to.say(ProgramSays::Out, &[]).await?;
        }
    };
    tokio::select! {
        done = listen => done,
        done = still_there => done,
        () = feed => Ok(()),
    }
}

struct Says(tokio::sync::Mutex<tokio::io::WriteHalf<Stream>>);

impl Says {
    async fn say(&self, what: ProgramSays, data: &[u8]) -> io::Result<()> {
        let mut to = self.0.lock().await;
        to.write_u8(what as u8).await?;
        to.write_u32(data.len() as u32).await?;
        to.write_all(data).await
    }

    async fn pass(&self, from: Option<impl AsyncRead + Unpin>, err: bool) -> io::Result<()> {
        let what = match err {
            true => ProgramSays::Err,
            false => ProgramSays::Out,
        };
        let mut buf = vec![0; BUFFER / 4];
        let Some(mut from) = from else {
            return Ok(());
        };
        loop {
            match from.read(&mut buf).await? {
                0 => return Ok(()),
                n => self.say(what, &buf[..n]).await?,
            }
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use fileshare_ipc::module::Kind;

    /// Ideally one that may not reach the internet tells it nothing, not even
    /// what it looks for.
    #[tokio::test]
    async fn what_isnt_allowed_isnt_looked_up() {
        let ask = async |needs: &[Need], host: &str| {
            let mut manifest = Manifest::built_in("x", Kind::Service, "X", "", &[]);
            manifest.needs = needs.into();
            let desk = Arc::new(Desk {
                manifest,
                package: None,
                data: PathBuf::new(),
                modules: Weak::new(),
                files: Arc::default(),
                backend: BackendSlot::default(),
                calls: Mutex::new(None),
                runtime: tokio::runtime::Handle::current(),
            });
            let (mut ours, theirs) = tokio::io::duplex(1024);
            desk.attend(Box::new(theirs));
            let what = Open::Connect {
                host: host.into(),
                port: 9,
                segment: None,
            };
            let mut line = serde_json::to_vec(&what).unwrap();
            line.push(b'\n');
            ours.write_all(&line).await.unwrap();
            let mut why = String::new();
            ours.read_to_string(&mut why).await.unwrap();
            why
        };
        // A lookup of this fails with something else.
        let secret = "my-secret.example.invalid";
        for needs in [&[][..], &[Need::Programs], &[Need::Modules, Need::Disk]] {
            for host in [secret, "x.local", "1.1.1.1", "192.0.2.1"] {
                let why = ask(needs, host).await;
                assert!(why.contains("isn't allowed"), "{needs:?} {host}: {why}");
            }
        }
        for host in [
            secret,
            "1.1.1.1",
            "a.local.example.invalid",
            "1.1.1.1.invalid",
        ] {
            let why = ask(&[Need::LocalNetwork], host).await;
            assert!(why.contains("may not connect"), "{host}: {why}");
        }
        let why = ask(&[Need::Internet], secret).await;
        assert!(
            !why.contains("may not") && !why.contains("allowed"),
            "{why}"
        );
    }
}
