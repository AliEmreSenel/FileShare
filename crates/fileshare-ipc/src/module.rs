//! Modules: other kinds of transfers than FileShare's own. This is what a
//! module and FileShare say to each other (`docs/MODULES.md`), the same
//! whether it's built in or was added.
//!
//! An added module is a WebAssembly program that FileShare runs inside
//! itself. It [`open`]s streams to FileShare: one for FileShare's calls
//! ([`serve`] on its end, [`GuestLink`] on FileShare's), and others for what
//! WebAssembly has no way to do itself ([`Open`]).

use crate::{
    backend::{dispatch_inner, parse_params},
    client::Conn,
    codes,
    protocol::{methods, AcceptParams, SendParams, TransferIdParams},
    server::{serve_stream, Service},
    Backend, IpcError, Result, RpcRequest, TransferBridge,
};
use async_trait::async_trait;
use fileshare_core::{
    engine::Event,
    transport::{AsyncLink, Link},
    Error as CoreError, PeerId,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    io,
    net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6},
    path::PathBuf,
    sync::{
        atomic::{AtomicI64, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{broadcast, watch},
};

/// The newest version of all this that this FileShare knows. It runs modules
/// made for any version up to it, so what's here only ever grows.
pub const INTERFACE: u32 = 1;
/// Set for a module: see [`system`].
pub const SYSTEM: &str = "FILESHARE_SYSTEM";
/// The module's own folder, as it sees it.
pub const DATA: &str = "/data";
/// Where a module finds FileShare: connections to this address, which no
/// network has (RFC 6666), don't leave the process.
pub const FILESHARE: SocketAddr = SocketAddr::V6(SocketAddrV6::new(
    Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 0xf5),
    1,
    0,
    0,
));

/// What a module needs to know: sent before anything else, and again
/// whenever it changes.
pub const CONFIGURE: &str = "module.configure";
/// What the module shows now ([`View`]).
pub const VIEW: &str = "module.view";
/// The user used one of its [`Action`]s ([`Act`]).
pub const ACT: &str = "module.act";

/// Connect to `module://<id>/...`, for FileShare ([`Dial`] to [`Dialed`]).
pub const DIAL: &str = "module.dial";
/// Asked by a module: sign something with this device's key ([`Sign`]; the
/// answer is what [`signed`] gives, signed).
pub const SIGN: &str = "module.sign";
/// Asked by a module: where to hand over a connection ([`Incoming`] to
/// [`Door`]).
pub const LINK: &str = "module.link";

/// `module.json`, at the top of a module's package. The program is
/// `module.wasm` next to it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    /// Lowercase letters, digits and dashes. Its transfers go to `<id>://...`.
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub homepage: Option<String>,
    /// Its transfers can be paused.
    #[serde(default)]
    pub pauses: bool,
    /// The [`INTERFACE`] it was made for.
    pub interface: u32,
    /// What it's allowed to do. It always gets the files it's asked to send
    /// and the folder for received ones, and a folder of its own.
    #[serde(default)]
    pub needs: Vec<Need>,
    /// A part of it that runs outside FileShare, as administrator.
    #[serde(default)]
    pub service: Option<Outside>,
}

/// What the user allows a module when adding it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Need {
    /// Connect to servers on the internet.
    Internet,
    /// Connect to devices on the local network, and be reached by them.
    LocalNetwork,
    Bluetooth,
    /// See and add devices FileShare knows, see its transfers and send with
    /// it.
    Fileshare,
    /// Set up and use [`Manifest::service`].
    Administrator,
}

impl Need {
    /// What the user is asked to allow.
    pub fn says(self) -> &'static str {
        match self {
            Need::Internet => "Connect to the internet",
            Need::LocalNetwork => "Connect to devices on your network",
            Need::Bluetooth => "Use Bluetooth",
            Need::Fileshare => "See your devices and transfers, and send to your devices",
            Need::Administrator => {
                "Set up a program that runs as administrator, once you give your password. \
                 It can do anything on this computer"
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outside {
    /// The script in the package that installs it. It's run as root by
    /// `/bin/sh`, with the ID of the user who'll use it.
    pub setup: PathBuf,
    /// The Unix socket it listens on.
    pub socket: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleSettings {
    /// What this computer goes by.
    pub name: String,
    /// Where accepted files go unless the user picks another folder.
    pub download_dir: PathBuf,
}

/// What a module shows in FileShare's apps.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct View {
    /// Why it can't be used now.
    pub problem: Option<String>,
    pub note: Option<String>,
    /// Whom files can be sent to.
    pub people: Vec<Person>,
    pub actions: Vec<Action>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Person {
    /// The `send` target, `<id>://...`.
    pub to: String,
    pub name: String,
    pub detail: String,
    pub online: bool,
    /// The user knows them: listed with FileShare's own contacts instead of
    /// under the module's name.
    pub contact: bool,
    /// Their devices that run FileShare, which aren't listed again.
    pub peers: Vec<PeerId>,
    /// What can be done about them, besides sending.
    pub actions: Vec<Action>,
}

/// Something the user can do.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Action {
    pub id: String,
    pub title: String,
    pub detail: String,
    /// It's happening now; the view will change soon.
    pub busy: bool,
    /// Shown in the settings, not next to the people.
    pub settings: bool,
    /// A switch, on or off.
    pub on: Option<bool>,
    /// Needs a line of text. An action without this or `on` is a button.
    pub input: Option<Input>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Input {
    pub hint: String,
    pub kind: InputKind,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InputKind {
    #[default]
    Text,
    Email,
    /// Digits, sent to the user some other way.
    Code,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Act {
    pub action: String,
    /// What a switch should be.
    pub on: Option<bool>,
    /// What was typed.
    pub text: Option<String>,
}

/// Something a module asks FileShare for. The first line on the stream is
/// this, as JSON; the answer is a line with `null`, or with what went wrong.
/// What follows is up to what was asked for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Open {
    /// FileShare's calls, to be [`serve`]d. The module ends when this does.
    Calls,
    /// FileShare itself, as its other clients have it ([`Need::Fileshare`]).
    Fileshare,
    /// One end of a connection between two FileShares.
    Door(Door),
    /// TCP to a host by its name, whichever of its addresses answers, or by
    /// its address (`fe80::1%3` for one on the third interface).
    Connect {
        host: String,
        port: u16,
        /// Send no more than this many bytes in a packet.
        #[serde(default)]
        segment: Option<u16>,
    },
    /// The addresses other devices may find this one at: a line with a list
    /// of them ([`Need::LocalNetwork`]).
    Addresses,
    /// The module's [`Manifest::service`].
    Service,
    /// Run [`Outside::setup`], once the user has given their password. What
    /// it prints, then a line with `null` or why it didn't work.
    Setup,
    /// UDP to and from a multicast group: each datagram is its length (two
    /// bytes, big-endian), then the datagram.
    Multicast {
        group: IpAddr,
        port: u16,
        /// The network interface's index.
        interface: u32,
    },
    /// A Bluetooth LE advertisement with a manufacturer's data, for as long
    /// as the stream is open.
    Advertise {
        company: u16,
        data: Vec<u8>,
        interval_ms: u32,
    },
}

pub type Stream = Box<dyn AsyncLink>;

/// Ask FileShare for something, from inside a module.
#[cfg(target_os = "wasi")]
pub async fn open(what: &Open) -> io::Result<Stream> {
    let mut stream = tokio::net::TcpStream::connect(FILESHARE).await?;
    ask(&mut stream, what).await?;
    Ok(Box::new(stream))
}

/// See [`Open::Addresses`].
pub async fn addresses() -> io::Result<Vec<IpAddr>> {
    let line = read_line(&mut open(&Open::Addresses).await?).await?;
    Ok(serde_json::from_slice(&line)?)
}

/// The system FileShare runs on, as in [`std::env::consts::OS`], which in a
/// module is only `wasi`.
pub fn system() -> String {
    std::env::var(SYSTEM).unwrap_or_else(|_| std::env::consts::OS.into())
}

/// Outside a module, as in its tests, there are only doors and connections.
#[cfg(not(target_os = "wasi"))]
pub async fn open(what: &Open) -> io::Result<Stream> {
    match what {
        Open::Door(door) => {
            let (ours, theirs) = tokio::io::duplex(BUFFER);
            doors::enter(door, Box::new(theirs))?;
            Ok(Box::new(ours))
        }
        Open::Connect { host, port, .. } => {
            let stream = tokio::net::TcpStream::connect((host.as_str(), *port)).await?;
            stream.set_nodelay(true)?;
            Ok(Box::new(stream))
        }
        _ => Err(io::ErrorKind::Unsupported.into()),
    }
}

/// The module's half of opening a stream.
pub async fn ask(stream: &mut (impl AsyncLink + ?Sized), what: &Open) -> io::Result<()> {
    let mut line = serde_json::to_vec(what)?;
    line.push(b'\n');
    stream.write_all(&line).await?;
    match serde_json::from_slice(&read_line(stream).await?)? {
        None => Ok(()),
        Some(why) => Err(io::Error::other::<String>(why)),
    }
}

/// A line of at most 64 KiB, and nothing of what's after it.
pub async fn read_line(stream: &mut (impl AsyncLink + ?Sized)) -> io::Result<Vec<u8>> {
    let mut line = Vec::new();
    loop {
        match stream.read_u8().await? {
            b'\n' => return Ok(line),
            _ if line.len() == 64 << 10 => return Err(io::ErrorKind::InvalidData.into()),
            b => line.push(b),
        }
    }
}

/// Do something that takes the processor or a disk a while. In a module
/// nothing else goes on meanwhile, as it has a single thread.
pub async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> io::Result<T> {
    #[cfg(target_os = "wasi")]
    return Ok(work());
    #[cfg(not(target_os = "wasi"))]
    tokio::task::spawn_blocking(work)
        .await
        .map_err(io::Error::other)
}

/// Where FileShare takes one connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Door(String);

/// The connections FileShare expects from modules.
#[cfg(not(target_os = "wasi"))]
pub mod doors {
    use super::{Door, Stream};
    use fileshare_core::manifest::TransferId;
    use std::{collections::HashMap, io, sync::Mutex, time::Duration};
    use tokio::sync::oneshot;

    const COME_WITHIN: Duration = Duration::from_secs(10);
    static EXPECTED: Mutex<Option<HashMap<String, oneshot::Sender<Stream>>>> = Mutex::new(None);

    pub struct Arrival(oneshot::Receiver<Stream>);

    pub fn expect() -> (Door, Arrival) {
        let (tx, rx) = oneshot::channel();
        let name = TransferId::random().to_string();
        let mut all = EXPECTED.lock().unwrap();
        let all = all.get_or_insert_default();
        all.retain(|_, tx| !tx.is_closed());
        all.insert(name.clone(), tx);
        (Door(name), Arrival(rx))
    }

    /// Bring the connection someone waits for behind `door`.
    pub fn enter(door: &Door, connection: Stream) -> io::Result<()> {
        let mut all = EXPECTED.lock().unwrap();
        let there = all.as_mut().and_then(|all| all.remove(&door.0));
        let gone = || io::Error::from(io::ErrorKind::ConnectionRefused);
        let there = there.ok_or_else(gone)?;
        there.send(connection).map_err(|_| gone())
    }

    impl Arrival {
        pub async fn come(self) -> io::Result<Stream> {
            match tokio::time::timeout(COME_WITHIN, self.0).await {
                Ok(Ok(stream)) => Ok(stream),
                _ => Err(io::ErrorKind::TimedOut.into()),
            }
        }
    }
}

/// What a stream between FileShare and a module holds.
pub const BUFFER: usize = 256 << 10;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dial {
    /// What follows `module://<id>/`.
    pub to: String,
    /// Where to bring the connection.
    pub door: Door,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dialed {
    /// It goes through someone else's server.
    pub relayed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Incoming {
    /// The module's id.
    pub id: String,
    /// The other end, as in [`Dial::to`].
    pub from: String,
    pub relayed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sign {
    /// The module's id.
    pub id: String,
    pub data: Vec<u8>,
}

/// What [`SIGN`] really signs, so that it can't pass for anything FileShare
/// or another module signs.
pub fn signed(id: &str, data: &[u8]) -> Vec<u8> {
    [b"fileshare module\0", id.as_bytes(), b"\0", data].concat()
}

/// Let FileShare take a connection module `id` got from the FileShare at
/// `from`, until it ends.
pub async fn hand_over(fileshare: &dyn Backend, id: &str, from: &str, link: Link) -> Result<()> {
    let incoming = Incoming {
        id: id.into(),
        from: from.into(),
        relayed: link.info.relayed,
    };
    let door = fileshare.call_ext(LINK, serde_json::to_value(incoming)?);
    let door: Door = serde_json::from_value(door.await?)?;
    let (mut io, mut there) = (link.io, open(&Open::Door(door)).await?);
    tokio::io::copy_bidirectional(&mut io, &mut there).await?;
    Ok(())
}

/// A module, as [`serve`] offers it to FileShare. Of [`TransferBridge`],
/// `owns` and `list` aren't used: FileShare keeps track of a module's
/// transfers by its events.
#[async_trait]
pub trait Guest: TransferBridge {
    fn configure(&self, settings: ModuleSettings);
    async fn view(&self) -> View;
    /// Return soon: what takes longer shows as `busy` in the view.
    async fn act(&self, act: Act) -> Result<()>;
    /// Connect to a FileShare device that can be reached through this
    /// module (`module://<id>/<to>`).
    async fn dial(&self, _to: &str) -> Result<Link> {
        let why = format!("{} can't connect FileShare devices", self.name());
        Err(CoreError::Unsupported(why).into())
    }
}

/// Answer FileShare until it's done with us.
pub async fn serve<S>(module: Arc<dyn Guest>, stream: S) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (_never, shutdown) = watch::channel(false);
    serve_stream(stream, module, shutdown).await
}

#[async_trait]
impl Service for dyn Guest {
    async fn subscribe(&self) -> Result<broadcast::Receiver<Event>> {
        Ok(TransferBridge::subscribe(self))
    }

    async fn dispatch(&self, req: &RpcRequest) -> Result<serde_json::Value> {
        let id = || parse_params::<TransferIdParams>(&req.params).map(|p| p.id);
        match req.method.as_str() {
            CONFIGURE => self.configure(parse_params(&req.params)?),
            VIEW => return Ok(serde_json::to_value(self.view().await)?),
            ACT => self.act(parse_params(&req.params)?).await?,
            DIAL => {
                let p: Dial = parse_params(&req.params)?;
                let mut link = self.dial(&p.to).await?;
                let mut there = open(&Open::Door(p.door)).await?;
                let relayed = link.info.relayed;
                tokio::spawn(async move {
                    let _ = tokio::io::copy_bidirectional(&mut link.io, &mut there).await;
                });
                return Ok(serde_json::to_value(Dialed { relayed })?);
            }
            methods::SEND => {
                let p: SendParams = parse_params(&req.params)?;
                let id = self.send(p.to, p.paths).await?;
                return Ok(serde_json::to_value(self.get(id).await?)?);
            }
            methods::ACCEPT => {
                let p: AcceptParams = parse_params(&req.params)?;
                self.accept(p.id, p.dest_dir).await?;
            }
            methods::REJECT => self.reject(id()?).await?,
            methods::CANCEL => self.cancel(id()?).await?,
            methods::PAUSE => self.pause(id()?).await?,
            methods::RESUME => self.resume(id()?).await?,
            methods::RETRY => self.retry(id()?).await?,
            methods::REMOVE => self.remove(id()?).await?,
            other => {
                return Err(IpcError::Rpc {
                    code: codes::METHOD_NOT_FOUND,
                    message: format!("unknown method {other:?}"),
                })
            }
        }
        Ok(serde_json::Value::Bool(true))
    }
}

/// What a module may do with FileShare: no more than sending with it takes.
const ALLOWED: [&str; 9] = [
    methods::STATUS,
    methods::PEERS_LIST,
    methods::PEERS_ADD,
    methods::SEND,
    methods::TRANSFERS_LIST,
    methods::TRANSFERS_GET,
    methods::CANCEL,
    methods::REMOVE,
    methods::RETRY,
];

/// FileShare's end of [`Open::Fileshare`].
pub async fn serve_fileshare(stream: Stream, id: &str, backend: Arc<dyn Backend>) -> Result<()> {
    let id = id.to_string();
    let (_never, shutdown) = watch::channel(false);
    serve_stream(stream, Arc::new(Limited { id, backend }), shutdown).await
}

struct Limited {
    /// The module's.
    id: String,
    backend: Arc<dyn Backend>,
}

#[async_trait]
impl Service for Limited {
    async fn subscribe(&self) -> Result<broadcast::Receiver<Event>> {
        self.backend.subscribe().await
    }

    async fn dispatch(&self, req: &RpcRequest) -> Result<serde_json::Value> {
        let method = req.method.as_str();
        // In its own name only.
        let own = || req.params.get("id").and_then(|id| id.as_str()) == Some(&*self.id);
        if ALLOWED.contains(&method) || ([SIGN, LINK].contains(&method) && own()) {
            return dispatch_inner(&*self.backend, req).await;
        }
        Err(IpcError::Rpc {
            code: codes::METHOD_NOT_FOUND,
            message: format!("not for modules: {method:?}"),
        })
    }
}

/// The daemon's end of a running module.
pub struct GuestLink {
    conn: Conn,
    next_id: AtomicI64,
}

impl GuestLink {
    /// Talk to the module on `stream`; what happens to its transfers goes to
    /// `events`.
    pub async fn open<S>(
        stream: S,
        events: broadcast::Sender<Event>,
        settings: &ModuleSettings,
    ) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let link = Self {
            conn: Conn::start(stream, events),
            next_id: AtomicI64::new(1),
        };
        link.call::<bool>(CONFIGURE, settings).await?;
        link.call::<bool>(methods::SUBSCRIBE, ()).await?;
        Ok(link)
    }

    pub async fn call<R: DeserializeOwned>(
        &self,
        method: &str,
        params: impl Serialize,
    ) -> Result<R> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let params = serde_json::to_value(params)?;
        let within = Duration::from_secs(30);
        let answer = self.conn.call_value(id.into(), method, params, within);
        Ok(serde_json::from_value(answer.await?)?)
    }

    /// Returns once the module is gone.
    pub async fn closed(&self) {
        let _ = self.conn.closed.clone().wait_for(|gone| *gone).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ledger, Ledger};
    use fileshare_core::{engine::TransferSummary, manifest::TransferId, store::Status};

    /// Sends arrive at once.
    struct Echo(Ledger, std::sync::Mutex<Option<ModuleSettings>>);

    #[async_trait]
    impl TransferBridge for Echo {
        fn name(&self) -> &'static str {
            "Echo"
        }
        fn handles(&self, to: &str) -> bool {
            to.starts_with("echo://")
        }
        fn owns(&self, id: TransferId) -> bool {
            self.0.owns(id)
        }
        fn subscribe(&self) -> broadcast::Receiver<Event> {
            self.0.subscribe()
        }
        async fn list(&self) -> Result<Vec<TransferSummary>> {
            Ok(self.0.list())
        }
        async fn get(&self, id: TransferId) -> Result<TransferSummary> {
            self.0.get(id)
        }
        async fn send(&self, to: String, paths: Vec<PathBuf>) -> Result<TransferId> {
            let id = TransferId::random();
            let to = to.trim_start_matches("echo://");
            let files = vec![ledger::file(0, "a.txt", 3, None)];
            let _ = self.0.sending(id, to, None, files, (to.to_string(), paths));
            self.0.finish(id, Status::Completed);
            Ok(id)
        }
        async fn accept(&self, _: TransferId, _: Option<PathBuf>) -> Result<()> {
            Ok(())
        }
        async fn reject(&self, _: TransferId) -> Result<()> {
            Ok(())
        }
        async fn cancel(&self, id: TransferId) -> Result<()> {
            self.0.cancel(id)
        }
        async fn remove(&self, id: TransferId) -> Result<()> {
            self.0.remove(id)
        }
    }

    #[async_trait]
    impl Guest for Echo {
        fn configure(&self, settings: ModuleSettings) {
            *self.1.lock().unwrap() = Some(settings);
        }
        async fn view(&self) -> View {
            View {
                note: self.1.lock().unwrap().as_ref().map(|s| s.name.clone()),
                ..View::default()
            }
        }
        async fn act(&self, act: Act) -> Result<()> {
            Err(IpcError::InvalidParams(format!("no {}", act.action)))
        }
        async fn dial(&self, to: &str) -> Result<Link> {
            let (ours, mut theirs) = tokio::io::duplex(1024);
            theirs.write_all(to.as_bytes()).await?;
            Ok(Link {
                io: Box::new(ours),
                info: fileshare_core::transport::LinkInfo {
                    transport: "echo".into(),
                    remote: to.into(),
                    relayed: true,
                    via: None,
                },
            })
        }
    }

    #[tokio::test]
    async fn a_module_and_the_daemon_understand_each_other() {
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        let module = Arc::new(Echo(Ledger::new("echo://"), Default::default()));
        let served = tokio::spawn(serve(module, theirs));
        let (tx, mut events) = broadcast::channel(16);
        let settings = ModuleSettings {
            name: "Laptop".into(),
            download_dir: "/tmp".into(),
        };
        let link = GuestLink::open(ours, tx, &settings).await.unwrap();

        let view: View = link.call(VIEW, ()).await.unwrap();
        assert_eq!(view.note.as_deref(), Some("Laptop"));

        let send = SendParams {
            to: "echo://me".into(),
            paths: vec!["/a.txt".into()],
            message: None,
            from_identity: None,
        };
        let sent: TransferSummary = link.call(methods::SEND, send).await.unwrap();
        assert_eq!(sent.peer_fingerprint, "echo://me");
        assert_eq!(sent.status, Status::Completed);
        let Event::TransferUpdated { transfer } = events.recv().await.unwrap() else {
            panic!("the send wasn't announced");
        };
        assert_eq!(transfer.id, sent.id);

        // What goes wrong there reads the same here.
        let act = Act {
            action: "dance".into(),
            ..Act::default()
        };
        let e = link.call::<bool>(ACT, act).await.unwrap_err();
        assert_eq!(e.to_string(), "no dance");
        let id = TransferIdParams { id: sent.id };
        let e = link.call::<bool>(methods::RETRY, id).await.unwrap_err();
        assert_eq!(
            e.to_string(),
            "unsupported: Echo transfers don't support retrying"
        );

        // A connection it makes for FileShare comes to the door.
        let (door, arrival) = doors::expect();
        let to = "someone".into();
        let dialed: Dialed = link.call(DIAL, Dial { to, door }).await.unwrap();
        assert!(dialed.relayed);
        let mut said = String::new();
        let mut stream = arrival.come().await.unwrap();
        stream.read_to_string(&mut said).await.unwrap();
        assert_eq!(said, "someone");

        // The module stops when the daemon goes away.
        drop(link);
        served.await.unwrap().unwrap();
    }
}
