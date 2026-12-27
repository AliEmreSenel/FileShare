//! Runs added modules: WebAssembly programs, each on a thread of its own in
//! this process. They see nothing of the computer but what's given to them
//! here: a clock, random numbers, the network addresses and folders they're
//! allowed ([`super::files`]), and streams to FileShare ([`super::desk`]).

use super::{
    desk::Desk,
    files,
    running::{self, End, Running},
};
use bytes::Bytes;
use fileshare_core::store::write_atomic;
use fileshare_ipc::module::{Need, BUFFER, DATA, FILESHARE, SYSTEM};
use ring::aead::{self, LessSafeKey};
use std::{
    collections::{BTreeMap, HashMap},
    fs, io,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    pin::Pin,
    sync::{atomic::Ordering, Arc, Mutex, OnceLock},
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use wasmtime::{
    bail,
    component::{Component, HasSelf, Linker, Resource, ResourceTable, ResourceType},
    Config, Engine, ResourceLimiter, Store, StoreContextMut, UpdateDeadline,
};
use wasmtime_wasi::{
    cli::{IsTerminal, StdoutStream},
    p2::{
        bindings::{
            sockets::{
                network::{ErrorCode, IpSocketAddress, Network},
                tcp::{HostTcpSocket, ShutdownType},
            },
            Command,
        },
        DynInputStream, DynOutputStream, InputStream, OutputStream, Pollable, SocketResult,
        StreamError, StreamResult, TcpSocket,
    },
    sockets::{SocketAddrUse, WasiSocketsView},
    FsPerms, WasiCtx, WasiCtxView, WasiView,
};

mod wit {
    wasmtime::component::bindgen!({
        path: "../fileshare-module/wit",
        with: { "fileshare:module/crypto.key": super::Key },
        imports: { default: trappable },
    });
}
use wit::fileshare::module::crypto;

/// The module's program, in its package.
pub const PROGRAM: &str = "module.wasm";
const NETWORKS_FOR: Duration = Duration::from_secs(2);
/// More than any module needs; a phone would run out before it.
const MEMORY: usize = 1 << 30;

fn engine() -> &'static Engine {
    static ENGINE: OnceLock<Engine> = OnceLock::new();
    ENGINE.get_or_init(|| {
        let mut config = Config::new();
        // iPhones run only the machine code that came with an app, so there
        // modules are interpreted.
        #[cfg(target_os = "ios")]
        config.target("pulley64").expect("built with pulley");
        // How a module that doesn't stop is stopped.
        config.epoch_interruption(true);
        Engine::new(&config).expect("a valid configuration")
    })
}

/// The program in `package`, ready to run. That takes a second or so the
/// first time; the result is kept in `kept`.
pub fn prepare(package: &Path, kept: &Path, id: &str) -> wasmtime::Result<Component> {
    let code = fs::read(package.join(PROGRAM))?;
    let version = blake3::hash(&code).to_hex();
    let at = kept.join(format!("{id}.{}.ready", &version[..16]));
    // One that's switched off and on again may still be at it.
    static EACH: Mutex<BTreeMap<PathBuf, Arc<Mutex<()>>>> = Mutex::new(BTreeMap::new());
    let one = EACH.lock().unwrap().entry(at.clone()).or_default().clone();
    let _one = one.lock().unwrap_or_else(|e| e.into_inner());
    // SAFETY: FileShare wrote it, in a folder no module has access to. One
    // made by another version of FileShare is refused.
    if let Ok(ready) = unsafe { Component::deserialize_file(engine(), &at) } {
        return Ok(ready);
    }
    let ready = Component::new(engine(), &code)?;
    forget(kept, id);
    // All of it or nothing, as it's run as it is. If there's no room for it, it
    // takes as long the next time.
    if let Err(e) = write_atomic(&at, &ready.serialize()?) {
        tracing::warn!("{id} is made ready each time it starts: {e}");
    }
    Ok(ready)
}

/// Delete what [`prepare`] kept of a module.
pub fn forget(kept: &Path, id: &str) {
    for entry in fs::read_dir(kept).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let name = name.to_str().and_then(|n| n.strip_suffix(".ready"));
        if name
            .and_then(|n| n.split_once('.'))
            .is_some_and(|n| n.0 == id)
        {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// Have running modules notice that they're told to end.
pub fn interrupt() {
    engine().increment_epoch();
}

pub fn start(ready: Component, desk: Arc<Desk>, data: PathBuf) -> io::Result<Running> {
    let id = desk.manifest.id.clone();
    running::start(&id, None, move |end| async move {
        match run(&ready, desk, &data, end).await {
            Ok(Ok(())) => "it ended".into(),
            Ok(Err(())) => "it failed".into(),
            Err(e) => match e.downcast_ref::<wasmtime_wasi::I32Exit>() {
                Some(exit) => format!("exit code {}", exit.0),
                // The rest is where it was in its code.
                None => format!("it crashed: {}", e.root_cause()),
            },
        }
    })
}

async fn run(
    ready: &Component,
    desk: Arc<Desk>,
    data: &Path,
    end: Arc<End>,
) -> wasmtime::Result<Result<(), ()>> {
    static LINKER: OnceLock<Linker<State>> = OnceLock::new();
    let linker = match LINKER.get() {
        Some(l) => l,
        None => {
            let made = linker()?;
            LINKER.get_or_init(|| made)
        }
    };
    let allowed = desk.manifest.needs.clone();
    let package = desk.package.as_deref().expect("it comes from a package");
    let ctx = WasiCtx::builder()
        .stderr(Log(desk.manifest.id.clone()))
        .env(SYSTEM, std::env::consts::OS)
        // It has the thread to itself.
        .allow_blocking_current_thread(true)
        .preopened_dir(data, DATA, FsPerms::ReadWrite)?
        // Stands for the whole disk: see `files`.
        .preopened_dir(package, "/", FsPerms::ReadOnly)?
        .allow_tcp(true)
        .allow_udp(true)
        .socket_addr_check(move |addr, how| {
            let ok = may(&allowed, addr, how);
            Box::pin(async move { ok })
        })
        .build();
    let mut store = Store::new(
        engine(),
        State {
            ctx,
            table: ResourceTable::new(),
            limits: Limits(0),
            streams: HashMap::new(),
            root: None,
            desk,
        },
    );
    store.limiter(|s| &mut s.limits);
    store.set_epoch_deadline(1);
    store.epoch_deadline_callback(move |_| {
        if end.now.load(Ordering::Relaxed) {
            bail!("it was stopped");
        }
        Ok(UpdateDeadline::Continue(1))
    });
    let module = Command::instantiate_async(&mut store, ready, linker).await?;
    module.wasi_cli_run().call_run(&mut store).await
}

/// What a module may do on the network.
fn may(needs: &[Need], addr: SocketAddr, how: SocketAddrUse) -> bool {
    let has = |n| needs.contains(&n);
    match how {
        SocketAddrUse::TcpListen | SocketAddrUse::TcpAccept => has(Need::LocalNetwork),
        // On its own that reaches nobody.
        SocketAddrUse::TcpBind | SocketAddrUse::UdpBind => {
            has(Need::LocalNetwork) || has(Need::Internet)
        }
        _ => may_reach(needs, addr.ip()),
    }
}

pub fn may_reach(needs: &[Need], ip: IpAddr) -> bool {
    needs.contains(&takes(ip, &networks()))
}

/// What a module has to be allowed to reach `ip`, on a device in these
/// `networks`.
fn takes(ip: IpAddr, networks: &[(IpAddr, u8)]) -> Need {
    let ip = ip.to_canonical();
    // This device's own services are nobody's business, but for those who may
    // run its programs.
    if ip.is_loopback() || ip.is_unspecified() || networks.iter().any(|(own, _)| *own == ip) {
        return Need::Programs;
    }
    let private = match ip {
        IpAddr::V4(v4) => {
            // And what providers and VPNs number their own devices with.
            let shared = v4.octets()[0] == 100 && v4.octets()[1] & 0xc0 == 64;
            let near = v4.is_link_local() || v4.is_multicast() || v4.is_broadcast();
            v4.is_private() || shared || near
        }
        IpAddr::V6(v6) => v6.is_unique_local() || v6.is_unicast_link_local() || v6.is_multicast(),
    };
    // Those next to this one can have public addresses. Firewalls only keep
    // out who's elsewhere.
    match private || networks.iter().any(|(own, bits)| together(*own, ip, *bits)) {
        true => Need::LocalNetwork,
        false => Need::Internet,
    }
}

/// Whether the first `bits` of the two are the same.
fn together(a: IpAddr, b: IpAddr, bits: u8) -> bool {
    let same = match (a, b) {
        (IpAddr::V4(a), IpAddr::V4(b)) => (a.to_bits() ^ b.to_bits()).leading_zeros(),
        (IpAddr::V6(a), IpAddr::V6(b)) => (a.to_bits() ^ b.to_bits()).leading_zeros(),
        _ => return false,
    };
    // Some tunnels claim to be everything.
    bits > 0 && same >= bits.into()
}

/// Asked for each datagram, so it's looked up only now and then.
fn networks() -> Arc<[(IpAddr, u8)]> {
    static LAST: Mutex<Option<(Instant, Arc<[(IpAddr, u8)]>)>> = Mutex::new(None);
    let mut last = LAST.lock().unwrap();
    match &*last {
        Some((at, all)) if at.elapsed() < NETWORKS_FOR => all.clone(),
        _ => {
            let all: Arc<[_]> = fileshare_core::transport::tcp::networks().into();
            *last = Some((Instant::now(), all.clone()));
            all
        }
    }
}

/// Counts all memory a module takes. None of it is given back before its end.
struct Limits(usize);

impl Limits {
    fn take(&mut self, more: usize) -> bool {
        let all = self.0.saturating_add(more);
        if all <= MEMORY {
            self.0 = all;
        }
        all <= MEMORY
    }
}

impl ResourceLimiter for Limits {
    fn memory_growing(
        &mut self,
        now: usize,
        then: usize,
        _: Option<usize>,
    ) -> wasmtime::Result<bool> {
        Ok(self.take(then.saturating_sub(now)))
    }

    fn table_growing(
        &mut self,
        now: usize,
        then: usize,
        _: Option<usize>,
    ) -> wasmtime::Result<bool> {
        // Each entry is a pointer and what comes with it.
        Ok(self.take(then.saturating_sub(now).saturating_mul(16)))
    }
}

pub struct State {
    ctx: WasiCtx,
    pub table: ResourceTable,
    limits: Limits,
    /// Sockets that are connected to FileShare, by their handle, and what
    /// the module writes to them.
    streams: HashMap<u32, Option<ToFileShare>>,
    /// The handle of the folder that stands for the whole disk.
    pub root: Option<u32>,
    pub desk: Arc<Desk>,
}

impl WasiView for State {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.ctx,
            table: &mut self.table,
        }
    }
}

fn linker() -> wasmtime::Result<Linker<State>> {
    let mut l = Linker::new(engine());
    wasmtime_wasi::p2::add_to_linker_async(&mut l)?;
    crypto::add_to_linker::<_, HasSelf<State>>(&mut l, |s| s)?;
    l.allow_shadowing(true);
    files::add_to_linker(&mut l)?;
    add_streams(&mut l)?;
    Ok(l)
}

// ---- streams to FileShare --------------------------------------------------

/// Connections to [`FILESHARE`] don't become network connections.
fn add_streams(l: &mut Linker<State>) -> wasmtime::Result<()> {
    type Socket = Resource<TcpSocket>;
    type Answer<T> = wasmtime::Result<(Result<T, ErrorCode>,)>;
    fn answer<T>(r: SocketResult<T>) -> Answer<T> {
        Ok((match r {
            Ok(v) => Ok(v),
            Err(e) => Err(e.downcast()?),
        },))
    }

    let mut tcp = l.instance("wasi:sockets/tcp@0.2.12")?;
    tcp.func_wrap(
        "[method]tcp-socket.start-connect",
        |mut c: StoreContextMut<State>,
         (this, network, to): (Socket, Resource<Network>, IpSocketAddress)| {
            let s = c.data_mut();
            if SocketAddr::from(to) == FILESHARE {
                s.streams.insert(this.rep(), None);
                return Ok((Ok(()),));
            }
            answer(s.sockets().start_connect(this, network, to))
        },
    )?;
    tcp.func_wrap(
        "[method]tcp-socket.finish-connect",
        |mut c: StoreContextMut<State>, (this,): (Socket,)| {
            let s = c.data_mut();
            let Some(stream @ None) = s.streams.get_mut(&this.rep()) else {
                return answer(s.sockets().finish_connect(this));
            };
            let (ours, theirs) = tokio::io::duplex(BUFFER);
            let (from, to) = tokio::io::split(ours);
            let to = ToFileShare::new(to, s.desk.runtime.clone());
            *stream = Some(to.clone());
            s.desk.attend(Box::new(theirs));
            let input: DynInputStream = Box::new(FromFileShare::new(from));
            let output: DynOutputStream = Box::new(to);
            let input = s.table.push_child(input, &this)?;
            Ok((Ok((input, s.table.push_child(output, &this)?)),))
        },
    )?;
    tcp.func_wrap(
        "[method]tcp-socket.shutdown",
        |mut c: StoreContextMut<State>, (this, how): (Socket, ShutdownType)| {
            let s = c.data_mut();
            let Some(Some(to)) = s.streams.get(&this.rep()) else {
                return answer(s.sockets().shutdown(this, how));
            };
            if !matches!(how, ShutdownType::Receive) {
                to.0.lock().unwrap().finish();
            }
            Ok((Ok(()),))
        },
    )?;
    let dropped = |mut c: StoreContextMut<State>, rep| {
        let s = c.data_mut();
        s.streams.remove(&rep);
        s.table.delete(Socket::new_own(rep))?;
        Ok(())
    };
    tcp.resource("tcp-socket", ResourceType::host::<TcpSocket>(), dropped)?;
    Ok(())
}

struct FromFileShare {
    from: ReadHalf<tokio::io::DuplexStream>,
    /// Read, and not asked for yet.
    buf: Box<[u8]>,
    have: std::ops::Range<usize>,
    ended: bool,
}

impl FromFileShare {
    fn new(from: ReadHalf<tokio::io::DuplexStream>) -> Self {
        Self {
            from,
            buf: vec![0; 64 << 10].into(),
            have: 0..0,
            ended: false,
        }
    }

    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if self.ended || !self.have.is_empty() {
            return Poll::Ready(());
        }
        let mut buf = ReadBuf::new(&mut self.buf);
        let read = std::task::ready!(Pin::new(&mut self.from).poll_read(cx, &mut buf));
        self.have = 0..buf.filled().len();
        self.ended = read.is_err() || self.have.is_empty();
        Poll::Ready(())
    }
}

#[wasmtime_wasi::async_trait]
impl Pollable for FromFileShare {
    async fn ready(&mut self) {
        std::future::poll_fn(|cx| self.poll_fill(cx)).await;
    }
}

#[wasmtime_wasi::async_trait]
impl InputStream for FromFileShare {
    fn read(&mut self, size: usize) -> StreamResult<Bytes> {
        let _ = self.poll_fill(&mut Context::from_waker(Waker::noop()));
        if self.have.is_empty() && self.ended {
            return Err(StreamError::Closed);
        }
        let n = size.min(self.have.len());
        let got = Bytes::copy_from_slice(&self.buf[self.have.start..self.have.start + n]);
        self.have.start += n;
        Ok(got)
    }
}

#[derive(Clone)]
struct ToFileShare(Arc<Mutex<Outgoing>>);

struct Outgoing {
    /// `None` once it failed or everything's been said.
    to: Option<WriteHalf<tokio::io::DuplexStream>>,
    waiting: Bytes,
    /// Where the last of it is sent from, when the module may be gone.
    after: tokio::runtime::Handle,
}

impl Outgoing {
    /// Ready when there's room for more.
    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        while let (Some(to), false) = (&mut self.to, self.waiting.is_empty()) {
            match std::task::ready!(Pin::new(to).poll_write(cx, &self.waiting)) {
                Ok(n) if n > 0 => drop(self.waiting.split_to(n)),
                _ => self.to = None,
            }
        }
        Poll::Ready(())
    }

    /// Nothing more is coming.
    fn finish(&mut self) {
        if let Some(mut to) = self.to.take() {
            let waiting = std::mem::take(&mut self.waiting);
            self.after.spawn(async move {
                let _ = to.write_all(&waiting).await;
                let _ = to.shutdown().await;
            });
        }
    }
}

impl Drop for Outgoing {
    fn drop(&mut self) {
        self.finish();
    }
}

impl ToFileShare {
    fn new(to: WriteHalf<tokio::io::DuplexStream>, after: tokio::runtime::Handle) -> Self {
        Self(Arc::new(Mutex::new(Outgoing {
            to: Some(to),
            waiting: Bytes::new(),
            after,
        })))
    }
}

#[wasmtime_wasi::async_trait]
impl Pollable for ToFileShare {
    async fn ready(&mut self) {
        std::future::poll_fn(|cx| self.0.lock().unwrap().poll_send(cx)).await;
    }
}

#[wasmtime_wasi::async_trait]
impl OutputStream for ToFileShare {
    fn write(&mut self, bytes: Bytes) -> StreamResult<()> {
        let mut out = self.0.lock().unwrap();
        if out.to.is_none() {
            return Err(StreamError::Closed);
        }
        out.waiting = bytes;
        let _ = out.poll_send(&mut Context::from_waker(Waker::noop()));
        Ok(())
    }

    fn flush(&mut self) -> StreamResult<()> {
        Ok(())
    }

    fn check_write(&mut self) -> StreamResult<usize> {
        let mut out = self.0.lock().unwrap();
        match out.poll_send(&mut Context::from_waker(Waker::noop())) {
            Poll::Pending => Ok(0),
            Poll::Ready(()) if out.to.is_none() => Err(StreamError::Closed),
            Poll::Ready(()) => Ok(BUFFER),
        }
    }
}

// ---- encryption --------------------------------------------------------------

pub struct Key(LessSafeKey);

impl crypto::Host for State {}

impl crypto::HostKey for State {
    fn make(
        &mut self,
        cipher: crypto::Cipher,
        key: Vec<u8>,
    ) -> wasmtime::Result<Option<Resource<Key>>> {
        let cipher = match cipher {
            crypto::Cipher::Aes128Gcm => &aead::AES_128_GCM,
            crypto::Cipher::Aes256Gcm => &aead::AES_256_GCM,
            crypto::Cipher::Chacha20Poly1305 => &aead::CHACHA20_POLY1305,
        };
        let key = aead::UnboundKey::new(cipher, &key).ok();
        let key = key.map(|k| self.table.push(Key(LessSafeKey::new(k))));
        Ok(key.transpose()?)
    }

    fn seal(
        &mut self,
        key: Resource<Key>,
        nonce: Vec<u8>,
        aad: Vec<u8>,
        mut data: Vec<u8>,
    ) -> wasmtime::Result<Option<Vec<u8>>> {
        let Key(key) = self.table.get(&key)?;
        let sealed = aead::Nonce::try_assume_unique_for_key(&nonce)
            .and_then(|nonce| key.seal_in_place_append_tag(nonce, aead::Aad::from(aad), &mut data));
        Ok(sealed.is_ok().then_some(data))
    }

    fn open(
        &mut self,
        key: Resource<Key>,
        nonce: Vec<u8>,
        aad: Vec<u8>,
        mut data: Vec<u8>,
    ) -> wasmtime::Result<Option<Vec<u8>>> {
        let Key(key) = self.table.get(&key)?;
        let opened = aead::Nonce::try_assume_unique_for_key(&nonce)
            .and_then(|nonce| key.open_in_place(nonce, aead::Aad::from(aad), &mut data));
        let Ok(len) = opened.map(|d| d.len()) else {
            return Ok(None);
        };
        data.truncate(len);
        Ok(Some(data))
    }

    fn drop(&mut self, key: Resource<Key>) -> wasmtime::Result<()> {
        self.table.delete(key)?;
        Ok(())
    }
}

// ---- its log -------------------------------------------------------------------

/// What a module prints goes to FileShare's log.
struct Log(String);

impl IsTerminal for Log {
    fn is_terminal(&self) -> bool {
        false
    }
}

impl StdoutStream for Log {
    fn async_stream(&self) -> Box<dyn AsyncWrite + Send + Sync> {
        Box::new(Lines(self.0.clone(), Vec::new()))
    }
}

struct Lines(String, Vec<u8>);

impl AsyncWrite for Lines {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        text: &[u8],
    ) -> Poll<io::Result<usize>> {
        for part in text.split_inclusive(|b| *b == b'\n') {
            self.1.extend_from_slice(part);
            // A module that never ends its line doesn't fill our memory.
            if part.ends_with(b"\n") || self.1.len() > 4096 {
                let line = std::mem::take(&mut self.1);
                let line = String::from_utf8_lossy(&line);
                tracing::info!(module = self.0, "{}", line.trim_end());
            }
        }
        Poll::Ready(Ok(text.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// As when a module is switched off and on again while it's got ready.
    #[test]
    fn the_same_can_be_prepared_twice_at_once() {
        let dir = tempfile::tempdir().unwrap();
        // The smallest there is: a component with nothing in it.
        fs::write(dir.path().join(PROGRAM), b"\0asm\x0d\0\x01\0").unwrap();
        for _ in 0..20 {
            forget(dir.path(), "x");
            std::thread::scope(|s| {
                let one = || prepare(dir.path(), dir.path(), "x").map(|_| ());
                let all = [0; 4].map(|_| s.spawn(one));
                all.into_iter().for_each(|t| t.join().unwrap().unwrap());
            });
        }
    }

    /// Ideally the internet alone leads to nothing at home: not to this device,
    /// and to none next to it, whatever addresses they have.
    #[test]
    fn the_internet_is_what_isnt_here() {
        let networks = [
            ("192.168.1.7", 24),
            ("fe80::7", 64),
            // Public ones: most homes with IPv6 have them.
            ("2a02:ff0:12:3400::7", 64),
            ("203.0.113.70", 28),
            // One that claims to be everything.
            ("198.51.100.1", 0),
        ];
        let networks = networks.map(|(ip, bits)| (ip.parse().unwrap(), bits));
        let all = |need, those: &[&str]| {
            for ip in those {
                assert_eq!(takes(ip.parse().unwrap(), &networks), need, "{ip}");
            }
        };
        let this_device = [
            "127.0.0.1",
            "127.8.8.8",
            "::1",
            "::ffff:127.0.0.1",
            "0.0.0.0",
            "::",
            "192.168.1.7",
            "::ffff:192.168.1.7",
            "2a02:ff0:12:3400::7",
            "203.0.113.70",
        ];
        all(Need::Programs, &this_device);
        let nearby = [
            "192.168.1.1",
            "::ffff:192.168.1.1",
            "10.1.2.3",
            "172.31.255.255",
            "169.254.1.1",
            "100.64.0.1",
            "100.127.255.255",
            "224.0.0.251",
            "255.255.255.255",
            "fe80::1",
            "fd00::1",
            "ff02::fb",
            "2a02:ff0:12:3400:ffff::1",
            "203.0.113.65",
        ];
        all(Need::LocalNetwork, &nearby);
        let elsewhere = [
            "1.1.1.1",
            "172.32.0.1",
            "100.63.255.255",
            "100.128.0.0",
            "203.0.113.80",
            "2a02:ff0:12:3401::7",
            "2606:4700::1111",
        ];
        all(Need::Internet, &elsewhere);
    }
}
