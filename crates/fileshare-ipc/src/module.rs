//! Modules: other kinds of transfers than FileShare's own. This is what a
//! module and FileShare say to each other (`docs/MODULES.md`), the same
//! whether it's built in or was added.
//!
//! A module is a program of its own that FileShare runs inside itself: from
//! WebAssembly, or compiled in. It [`open`]s streams to FileShare: one for
//! FileShare's calls ([`serve`] on its end, [`GuestLink`] on FileShare's), and
//! others for what it has no way to do itself ([`Open`]).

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
    discovery::{Discovery, SignedPeerRecord},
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
/// The own folder of a module that's WebAssembly, as it sees it ([`data`]).
pub const DATA: &str = "/data";
/// Where a module finds FileShare: connections to this address, which no
/// network has (RFC 6666), don't leave the process.
pub const FILESHARE: SocketAddr = SocketAddr::V6(SocketAddrV6::new(
    Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 0xf5),
    1,
    0,
    0,
));

/// What FileShare and the module can do for each other ([`Side`], both ways):
/// sent before anything else.
pub const HELLO: &str = "module.hello";
/// What a module needs to know: sent next, and again whenever it changes.
pub const CONFIGURE: &str = "module.configure";
/// What the module shows now ([`View`]).
pub const VIEW: &str = "module.view";
/// The user used one of its [`Action`]s ([`Act`]).
pub const ACT: &str = "module.act";

/// Connect to `module://<id>/...`, for FileShare ([`Dial`] to [`Dialed`]).
pub const DIAL: &str = "module.dial";
/// One of the module's own methods ([`Call`]): asked by FileShare, for a
/// program that knows it, and by other modules.
pub const CALL: &str = "module.call";

/// For those that find devices ([`Discovery`]).
pub const PUBLISH: &str = "discovery.publish";
pub const LOOKUP: &str = "discovery.lookup";
pub const NEARBY: &str = "discovery.nearby";
pub const HANDLE: &str = "discovery.handle";
pub const CLAIM_NAMEPLATE: &str = "discovery.nameplate.claim";
pub const PUBLISH_NAMEPLATE: &str = "discovery.nameplate.publish";
pub const LOOKUP_NAMEPLATE: &str = "discovery.nameplate.lookup";
pub const RELEASE_NAMEPLATE: &str = "discovery.nameplate.release";

/// Asked by a module: sign something with this device's key ([`Sign`]; the
/// answer is what [`signed`] gives, signed).
pub const SIGN: &str = "module.sign";
/// Asked by a module: where to hand over a connection ([`Incoming`] to
/// [`Door`]).
pub const LINK: &str = "module.link";
/// Asked by a module: this device can be reached through it ([`Reachable`]).
pub const REACHABLE: &str = "module.reachable";

/// What a module is. For an added one it's `module.json`, at the top of its
/// package; the program is `module.wasm` next to it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    /// Lowercase letters, digits and dashes. Its transfers go to `<id>://...`.
    pub id: String,
    #[serde(rename = "type")]
    pub kind: Kind,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub homepage: Option<String>,
    /// The [`INTERFACE`] it was made for.
    pub interface: u32,
    /// FileShare asks no more of it than this takes.
    #[serde(default)]
    pub capabilities: Vec<Capability>,
    /// What it's allowed to do. It always gets the files it's asked to send
    /// and the folder for received ones, and a folder of its own.
    #[serde(default)]
    pub needs: Vec<Need>,
    /// A part of it that runs outside FileShare, as administrator.
    #[serde(default)]
    pub service: Option<Outside>,
}

impl Manifest {
    /// One that's part of FileShare.
    pub fn built_in(
        id: &str,
        kind: Kind,
        name: &str,
        description: &str,
        capabilities: &[Capability],
    ) -> Self {
        Self {
            id: id.into(),
            kind,
            name: name.into(),
            version: env!("CARGO_PKG_VERSION").into(),
            description: description.into(),
            homepage: None,
            interface: INTERFACE,
            capabilities: capabilities.into(),
            needs: Vec::new(),
            service: None,
        }
    }

    pub fn can(&self, what: Capability) -> bool {
        self.capabilities.contains(&what)
    }

    /// Whether this module may use one of FileShare's functions.
    pub fn may_use(&self, f: &Function) -> bool {
        f.of != Of::Module
            && f.capability.is_none_or(|c| self.can(c))
            && (f.needs.is_empty() || f.needs.iter().any(|need| self.needs.contains(need)))
    }

    /// What FileShare offers this module.
    pub fn offers(&self) -> Side {
        Side::with(FUNCTIONS.iter().filter(|f| self.may_use(f)))
    }

    /// Why this module can't be used, going by what its program answered to
    /// [`HELLO`]: that may be older or newer than this description of it.
    pub fn mismatch(&self, program: &Side) -> Option<String> {
        if program.interface > INTERFACE {
            return Some("it needs a newer FileShare".into());
        }
        let missing = FUNCTIONS.iter().find(|f| {
            f.of == Of::Module
                && f.since <= self.interface
                && f.capability.is_none_or(|c| self.can(c))
                && !program.functions.iter().any(|have| have == f.name)
        })?;
        Some(format!("its program has no `{}`", missing.name))
    }
}

/// What FileShare has a module for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// Moves files to and from something that isn't FileShare.
    Transfer,
    /// Connects FileShare devices.
    Transport,
    /// Finds FileShare devices.
    Discovery,
    /// Works in the background, for this device or for others.
    Service,
}

impl Kind {
    pub const ALL: [Self; 4] = [
        Self::Transfer,
        Self::Transport,
        Self::Discovery,
        Self::Service,
    ];

    pub fn says(self) -> &'static str {
        match self {
            Self::Transfer => "Moves files to and from something that isn't FileShare",
            Self::Transport => "Connects FileShare devices",
            Self::Discovery => "Finds FileShare devices",
            Self::Service => "Works in the background, for this device or for others",
        }
    }
}

/// What a module can do. Those of one type differ in this.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Capability {
    Send,
    Receive,
    /// Pause its transfers and go on later.
    Pause,
    /// Send again what failed.
    Retry,
    /// Connect to a FileShare device.
    Connect,
    /// Find FileShare devices.
    Discover,
    /// Has methods of its own, for programs and modules that know them.
    Methods,
}

impl Capability {
    pub const ALL: [Self; 7] = [
        Self::Send,
        Self::Receive,
        Self::Pause,
        Self::Retry,
        Self::Connect,
        Self::Discover,
        Self::Methods,
    ];

    pub fn says(self) -> &'static str {
        match self {
            Self::Send => "Send files",
            Self::Receive => "Receive files",
            Self::Pause => "Pause transfers and go on later",
            Self::Retry => "Send again what failed",
            Self::Connect => "Connect FileShare devices",
            Self::Discover => "Find FileShare devices",
            Self::Methods => "Answer programs and modules that know its own methods",
        }
    }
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
    /// Call the methods of other modules.
    Modules,
    /// Set up and use [`Manifest::service`].
    Administrator,
}

impl Need {
    pub const ALL: [Self; 6] = [
        Self::Internet,
        Self::LocalNetwork,
        Self::Bluetooth,
        Self::Fileshare,
        Self::Modules,
        Self::Administrator,
    ];

    /// What the user is asked to allow.
    pub fn says(self) -> &'static str {
        match self {
            Need::Internet => "Connect to the internet",
            Need::LocalNetwork => "Connect to devices on your network",
            Need::Bluetooth => "Use Bluetooth",
            Need::Fileshare => "See your devices and transfers, and send to your devices",
            Need::Modules => "Use your other modules",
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

/// What one of the two, FileShare or a module, has for the other. Both ask
/// for no more than the other has, so either can be newer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Side {
    /// The newest [`INTERFACE`] it knows.
    pub interface: u32,
    /// The [`FUNCTIONS`] it answers.
    pub functions: Vec<String>,
}

impl Side {
    fn with<'a>(functions: impl Iterator<Item = &'a Function>) -> Self {
        Self {
            interface: INTERFACE,
            functions: functions.map(|f| f.name.to_string()).collect(),
        }
    }

    /// What this version of [`serve`] answers.
    pub fn of_module() -> Self {
        Self::with(FUNCTIONS.iter().filter(|f| f.of == Of::Module))
    }

    pub fn has(&self, function: &str) -> bool {
        self.functions.iter().any(|f| f == function)
    }
}

/// Who answers a [`Function`], and how it's reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Of {
    /// The module: a call by FileShare.
    Module,
    /// FileShare: a call by a module, on [`Open::Fileshare`].
    Fileshare,
    /// FileShare: a stream a module [`open`]s.
    Open,
    /// FileShare: a function in the module's program (`wit/module.wit`).
    Crypto,
}

/// A function of the interface between FileShare and its modules.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Function {
    pub of: Of,
    pub name: &'static str,
    pub params: &'static str,
    pub result: &'static str,
    pub says: &'static str,
    /// Only for modules that can do this; for all, without one.
    pub capability: Option<Capability>,
    /// Only for modules that are allowed one of these; for all, without any.
    pub needs: &'static [Need],
    /// The version of the interface it came with.
    pub since: u32,
}

const fn function(
    of: Of,
    name: &'static str,
    params: &'static str,
    result: &'static str,
    says: &'static str,
) -> Function {
    Function {
        of,
        name,
        params,
        result,
        says,
        capability: None,
        needs: &[],
        since: 1,
    }
}

impl Function {
    const fn can(mut self, what: Capability) -> Self {
        self.capability = Some(what);
        self
    }
    const fn may(mut self, needs: &'static [Need]) -> Self {
        self.needs = needs;
        self
    }
}

/// All of the interface. What isn't here, neither side answers.
pub const FUNCTIONS: &[Function] = {
    use Of::{Crypto, Fileshare, Module, Open};
    const ID: &str = "{id}";
    const TRUE: &str = "true";
    const NETWORK: &[Need] = &[Need::Internet, Need::LocalNetwork];
    const FILESHARE: &[Need] = &[Need::Fileshare];
    #[rustfmt::skip]
    const ALL: &[Function] = &[
        function(Module, HELLO, "{interface, functions}", "{interface, functions}", "What each can do for the other. The first call"),
        function(Module, CONFIGURE, "{name, download_dir}", TRUE, "This device's name and folder. The second call, and again when they change"),
        function(Module, methods::SUBSCRIBE, "–", TRUE, "From here on, tell what happens to transfers, as `event` notifications"),
        function(Module, VIEW, "–", "View", "What to show in FileShare's apps now: people, buttons, switches"),
        function(Module, ACT, "{action, on?, text?}", TRUE, "The user used a button or switch, or typed something. Answered soon: what takes longer shows as `busy`"),
        function(Module, methods::CANCEL, ID, TRUE, "Stop a transfer"),
        function(Module, methods::REMOVE, ID, TRUE, "Forget a transfer that's over"),
        function(Module, methods::SEND, "{to, paths}", "TransferSummary", "Send files to `<id>://...`").can(Capability::Send),
        function(Module, methods::ACCEPT, "{id, dest_dir?}", TRUE, "Take what's offered").can(Capability::Receive),
        function(Module, methods::REJECT, ID, TRUE, "Turn down what's offered").can(Capability::Receive),
        function(Module, methods::PAUSE, ID, TRUE, "Pause a transfer").can(Capability::Pause),
        function(Module, methods::RESUME, ID, TRUE, "Go on with a paused transfer").can(Capability::Pause),
        function(Module, methods::RETRY, ID, TRUE, "Send again what failed").can(Capability::Retry),
        function(Module, DIAL, "{to, door}", "{relayed}", "Connect to the FileShare device at `module://<id>/<to>`, and bring the connection to `door`").can(Capability::Connect),
        function(Module, PUBLISH, "{record}", TRUE, "Let others find this device: its signed ID and addresses. Again every so often, and when they change").can(Capability::Discover),
        function(Module, LOOKUP, "{peer}", "[record]", "Find a device by its ID").can(Capability::Discover),
        function(Module, NEARBY, "–", "[record]", "The devices nearby").can(Capability::Discover),
        function(Module, HANDLE, "{handle}", "[record]", "Find someone's devices by a name, an account's say").can(Capability::Discover),
        function(Module, CLAIM_NAMEPLATE, "{record}", "nameplate", "Choose the public half of a pairing code, and let others find this device by it").can(Capability::Discover),
        function(Module, PUBLISH_NAMEPLATE, "{nameplate, record}", TRUE, "Let others find this device by one").can(Capability::Discover),
        function(Module, LOOKUP_NAMEPLATE, "{nameplate}", "[record]", "Find a device by one").can(Capability::Discover),
        function(Module, RELEASE_NAMEPLATE, "{nameplate}", TRUE, "It was used, or isn't anymore").can(Capability::Discover),
        function(Module, CALL, "{method, params}", "anything", "One of its own methods, for a program or module that knows it").can(Capability::Methods),
        function(Fileshare, methods::STATUS, "–", "Status", "This device: its name, ID, version").may(FILESHARE),
        function(Fileshare, methods::SUBSCRIBE, "–", TRUE, "From here on, hear of FileShare's transfers and devices, as `event` notifications").may(FILESHARE),
        function(Fileshare, methods::PEERS_LIST, "–", "[PeerEntry]", "The devices FileShare knows").may(FILESHARE),
        function(Fileshare, methods::PEERS_ADD, "{peer, addresses, name?}", TRUE, "Add a device the module found").may(FILESHARE),
        function(Fileshare, methods::SEND, "{to, paths}", "TransferSummary", "Send files with FileShare").may(FILESHARE),
        function(Fileshare, methods::TRANSFERS_LIST, "–", "[TransferSummary]", "FileShare's transfers").may(FILESHARE),
        function(Fileshare, methods::TRANSFERS_GET, ID, "TransferSummary", "One of them").may(FILESHARE),
        function(Fileshare, methods::CANCEL, ID, TRUE, "Stop one").may(FILESHARE),
        function(Fileshare, methods::REMOVE, ID, TRUE, "Forget one that's over").may(FILESHARE),
        function(Fileshare, methods::RETRY, ID, TRUE, "Send one again").may(FILESHARE),
        function(Fileshare, SIGN, "{id, data}", "signature", "Sign `\"fileshare module\\0\" id \"\\0\" data` with this device's key").may(FILESHARE),
        function(Fileshare, LINK, "{id, from, relayed}", "door", "Where to hand over a connection from another FileShare device").can(Capability::Connect),
        function(Fileshare, REACHABLE, "{id, at}", TRUE, "This device can be reached at `module://<id>/<at>`, for each of the list `at`: tell others. Replaces what was said before").can(Capability::Connect),
        function(Fileshare, CALL, "{id, method, params}", "anything", "Call a method of the module `id`").may(&[Need::Modules]),
        function(Open, "calls", "–", "stream", "The stream for the calls above. The module ends when it does"),
        function(Open, "door", "door", "stream", "One end of a connection between two FileShare devices"),
        function(Open, "connect", "{host, port, segment?}", "stream", "TCP to a host by its name or address").may(NETWORK),
        function(Open, "addresses", "–", "[address]", "The addresses others may find this device at").may(&[Need::LocalNetwork]),
        function(Open, "multicast", "{group, port, interface}", "stream of datagrams", "UDP to and from a multicast group").may(&[Need::LocalNetwork]),
        function(Open, "advertise", "{company, data, interval_ms}", "stream", "A Bluetooth LE advertisement, for as long as the stream is open").may(&[Need::Bluetooth]),
        function(Open, "fileshare", "–", "stream", "The stream for calls to FileShare"),
        function(Open, "setup", "–", "stream of text", "Run the package's setup script as administrator, once the user gave their password").may(&[Need::Administrator]),
        function(Open, "service", "–", "stream", "The socket of the service that script set up").may(&[Need::Administrator]),
        function(Crypto, "key.make", "cipher, key", "key", "A key for AES-128-GCM, AES-256-GCM or ChaCha20-Poly1305"),
        function(Crypto, "key.seal", "nonce, aad, data", "data", "Encrypt"),
        function(Crypto, "key.open", "nonce, aad, data", "data", "Decrypt, if nothing was changed"),
    ];
    ALL
};

/// The interface, for people and programs to read (`module.interface`).
pub fn interface() -> serde_json::Value {
    use serde_json::json;
    json!({
        "version": INTERFACE,
        "types": Kind::ALL.map(|k| json!({ "name": k, "says": k.says() })),
        "capabilities": Capability::ALL.map(|c| json!({ "name": c, "says": c.says() })),
        "needs": Need::ALL.map(|n| json!({ "name": n, "says": n.says() })),
        "functions": FUNCTIONS,
    })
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
    /// FileShare itself, as its other clients have it, for what the module may
    /// ask of it.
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

/// The module's own folder, to keep things in.
pub fn data() -> PathBuf {
    #[cfg(not(target_os = "wasi"))]
    if let Some(around) = around() {
        return around.data;
    }
    DATA.into()
}

/// What a module that's compiled in has around it. Each runs on threads of
/// its own, and that's how [`open`] knows who asks.
#[cfg(not(target_os = "wasi"))]
#[derive(Clone)]
pub struct Around {
    /// Takes the other ends of the streams it opens.
    pub attend: Arc<dyn Fn(Stream) + Send + Sync>,
    pub data: PathBuf,
}

#[cfg(not(target_os = "wasi"))]
thread_local! {
    static AROUND: std::cell::RefCell<Option<Around>> = const { std::cell::RefCell::new(None) };
}

#[cfg(not(target_os = "wasi"))]
impl Around {
    /// This thread is the module's from here on.
    pub fn enter(self) {
        AROUND.set(Some(self));
    }
}

#[cfg(not(target_os = "wasi"))]
fn around() -> Option<Around> {
    AROUND.with_borrow(Clone::clone)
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

/// Ask FileShare for something, from inside a module. Outside one, as in its
/// tests, there are only doors and connections.
#[cfg(not(target_os = "wasi"))]
pub async fn open(what: &Open) -> io::Result<Stream> {
    if let Some(around) = around() {
        let (mut ours, theirs) = tokio::io::duplex(BUFFER);
        (around.attend)(Box::new(theirs));
        ask(&mut ours, what).await?;
        return Ok(Box::new(ours));
    }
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
pub struct Reachable {
    /// The module's id.
    pub id: String,
    /// As in [`Dial::to`].
    pub at: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Call {
    pub method: String,
    #[serde(default)]
    pub params: serde_json::Value,
}

/// What the calls for finding devices have; each uses some of it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Find {
    pub record: Option<SignedPeerRecord>,
    pub peer: Option<PeerId>,
    pub handle: Option<String>,
    pub nameplate: Option<String>,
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
    /// What this FileShare has for the module, before anything else.
    fn hello(&self, _fileshare: Side) {}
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
    /// Finds FileShare devices, as the built-in ones do. What comes from here
    /// is checked: records are signed by the device they're about.
    fn discovery(&self) -> Option<&dyn Discovery> {
        None
    }
    /// One of the module's own methods.
    async fn call(&self, method: &str, _params: serde_json::Value) -> Result<serde_json::Value> {
        Err(unknown(method))
    }
}

fn unknown(method: &str) -> IpcError {
    IpcError::Rpc {
        code: codes::METHOD_NOT_FOUND,
        message: format!("unknown method {method:?}"),
    }
}

/// Answer one of the calls for finding devices.
async fn find(d: &dyn Discovery, method: &str, p: Find) -> Result<serde_json::Value> {
    let lacks = |what: &str| IpcError::InvalidParams(format!("{what} is missing"));
    let record = || p.record.as_ref().ok_or_else(|| lacks("record"));
    let nameplate = || p.nameplate.as_deref().ok_or_else(|| lacks("nameplate"));
    let found = match method {
        LOOKUP => d.lookup(&p.peer.ok_or_else(|| lacks("peer"))?).await?,
        NEARBY => d.nearby().await?,
        HANDLE => {
            let handle = p.handle.as_deref().ok_or_else(|| lacks("handle"))?;
            d.resolve_handle(handle).await?
        }
        LOOKUP_NAMEPLATE => d.lookup_nameplate(nameplate()?).await?,
        CLAIM_NAMEPLATE => return Ok(d.claim_nameplate(record()?).await?.into()),
        PUBLISH => {
            d.publish(record()?).await?;
            return Ok(true.into());
        }
        PUBLISH_NAMEPLATE => {
            d.publish_nameplate(nameplate()?, record()?).await?;
            return Ok(true.into());
        }
        RELEASE_NAMEPLATE => {
            d.release_nameplate(nameplate()?).await;
            return Ok(true.into());
        }
        other => return Err(unknown(other)),
    };
    Ok(serde_json::to_value(found)?)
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
            HELLO => {
                self.hello(parse_params(&req.params)?);
                return Ok(serde_json::to_value(Side::of_module())?);
            }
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
            CALL => {
                let Call { method, params } = parse_params(&req.params)?;
                return self.call(&method, params).await;
            }
            other => {
                let finds = self.discovery().filter(|_| other.starts_with("discovery."));
                let finds = finds.ok_or_else(|| unknown(other))?;
                return find(finds, other, parse_params(&req.params)?).await;
            }
        }
        Ok(serde_json::Value::Bool(true))
    }
}

/// FileShare's end of [`Open::Fileshare`], for the module `about`.
pub async fn serve_fileshare(
    stream: Stream,
    about: Manifest,
    backend: Arc<dyn Backend>,
) -> Result<()> {
    let (_never, shutdown) = watch::channel(false);
    serve_stream(stream, Arc::new(Limited { about, backend }), shutdown).await
}

struct Limited {
    about: Manifest,
    backend: Arc<dyn Backend>,
}

impl Limited {
    fn check(&self, method: &str) -> Result<()> {
        let is = |f: &Function| f.of == Of::Fileshare && f.name == method && self.about.may_use(f);
        match FUNCTIONS.iter().any(is) {
            true => Ok(()),
            false => Err(IpcError::Rpc {
                code: codes::METHOD_NOT_FOUND,
                message: format!("not for this module: {method:?}"),
            }),
        }
    }
}

#[async_trait]
impl Service for Limited {
    async fn subscribe(&self) -> Result<broadcast::Receiver<Event>> {
        self.check(methods::SUBSCRIBE)?;
        self.backend.subscribe().await
    }

    async fn dispatch(&self, req: &RpcRequest) -> Result<serde_json::Value> {
        let method = req.method.as_str();
        self.check(method)?;
        // In its own name only.
        let id = req.params.get("id").and_then(|id| id.as_str());
        if [SIGN, LINK, REACHABLE].contains(&method) && id != Some(&*self.about.id) {
            return Err(IpcError::InvalidParams("that's another module's id".into()));
        }
        dispatch_inner(&*self.backend, req).await
    }
}

/// The daemon's end of a running module.
pub struct GuestLink {
    conn: Conn,
    next_id: AtomicI64,
    about: Manifest,
}

impl GuestLink {
    /// Talk to the module on `stream`, if it's what `manifest` says; what
    /// happens to its transfers goes to `events`.
    pub async fn open<S>(
        stream: S,
        events: broadcast::Sender<Event>,
        manifest: &Manifest,
        settings: &ModuleSettings,
    ) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let link = Self {
            conn: Conn::start(stream, events),
            next_id: AtomicI64::new(1),
            about: manifest.clone(),
        };
        let program: Side = link.call(HELLO, manifest.offers()).await?;
        if let Some(why) = manifest.mismatch(&program) {
            return Err(IpcError::Protocol(why));
        }
        link.call::<bool>(CONFIGURE, settings).await?;
        link.call::<bool>(methods::SUBSCRIBE, ()).await?;
        Ok(link)
    }

    pub async fn call<R: DeserializeOwned>(
        &self,
        method: &str,
        params: impl Serialize,
    ) -> Result<R> {
        let asks = |f: &&Function| f.of == Of::Module && f.name == method;
        let takes = FUNCTIONS.iter().find(asks).and_then(|f| f.capability);
        if let Some(what) = takes.filter(|c| !self.about.can(*c)) {
            let (first, rest) = what.says().split_at(1);
            let why = format!("{} can't {}{rest}.", self.about.name, first.to_lowercase());
            return Err(IpcError::Protocol(why));
        }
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

    /// It finds nobody.
    #[async_trait]
    impl Discovery for Echo {
        fn name(&self) -> &'static str {
            "echo"
        }
        async fn publish(&self, _: &SignedPeerRecord) -> fileshare_core::Result<()> {
            Ok(())
        }
        async fn lookup(&self, _: &PeerId) -> fileshare_core::Result<Vec<SignedPeerRecord>> {
            Ok(Vec::new())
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
        fn discovery(&self) -> Option<&dyn Discovery> {
            Some(self)
        }
        async fn call(&self, method: &str, params: serde_json::Value) -> Result<serde_json::Value> {
            Ok(serde_json::json!([method, params]))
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

    /// The table is what both sides go by, so it has to be true.
    #[tokio::test]
    async fn every_function_listed_is_answered_and_described() {
        let docs = include_str!("../../../docs/MODULES.md");
        let echo: Arc<dyn Guest> = Arc::new(Echo(Ledger::new("echo://"), Default::default()));
        for f in FUNCTIONS {
            let row = format!("| `{}` |", f.name);
            assert!(
                docs.contains(&row),
                "docs/MODULES.md doesn't have {}",
                f.name
            );
            if f.of == Of::Module && f.name != methods::SUBSCRIBE {
                // Everything any of them needs, but not what it asks for.
                let all = serde_json::json!({ "method": "count", "nameplate": "7" });
                let ask = RpcRequest::new(1i64, f.name, all);
                let unknown = matches!(echo.dispatch(&ask).await,
                    Err(IpcError::Rpc { code, .. }) if code == codes::METHOD_NOT_FOUND);
                assert!(!unknown, "{} isn't answered", f.name);
            }
            if f.of == Of::Open {
                let plain = serde_json::from_value::<Open>(f.name.into());
                let unknown = |e: &serde_json::Error| e.to_string().contains("unknown variant");
                assert!(!plain.as_ref().is_err_and(unknown), "{plain:?}");
            }
        }
        let named = |v: serde_json::Value| format!("| `{}` |", v.as_str().unwrap());
        let kinds = Kind::ALL.map(|k| serde_json::json!(k));
        let can = Capability::ALL.map(|c| serde_json::json!(c));
        let needs = Need::ALL.map(|n| serde_json::json!(n));
        for v in kinds.into_iter().chain(can).chain(needs) {
            let row = named(v);
            assert!(docs.contains(&row), "docs/MODULES.md doesn't have {row}");
        }
    }

    #[test]
    fn either_side_may_be_newer() {
        let about = |can: &[Capability]| Manifest::built_in("x", Kind::Transfer, "X", "", can);
        let mut program = Side::of_module();
        assert_eq!(about(&Capability::ALL).mismatch(&program), None);
        program.functions.push("module.dance".into());
        assert_eq!(about(&Capability::ALL).mismatch(&program), None);
        program.functions.retain(|f| f != methods::PAUSE);
        assert_eq!(about(&[Capability::Send]).mismatch(&program), None);
        let why = about(&[Capability::Pause]).mismatch(&program).unwrap();
        assert!(why.contains("`pause`"), "{why}");
        program.interface = INTERFACE + 1;
        assert!(about(&[]).mismatch(&program).unwrap().contains("newer"));

        // It's offered what it may use.
        let mut some = about(&[]);
        some.needs = vec![Need::LocalNetwork];
        let offers = some.offers();
        assert!(offers.has("connect") && offers.has("multicast"));
        assert!(!offers.has("advertise") && !offers.has(SIGN) && !offers.has(VIEW));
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
        let can = [Capability::Send, Capability::Connect];
        let about = Manifest::built_in("echo", Kind::Transfer, "Echo", "", &can);
        let link = GuestLink::open(ours, tx, &about, &settings).await.unwrap();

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
        assert!(e.to_string().contains("Echo can't send again"), "{e}");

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
