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
    engine::{
        change::{About, Changer, Does, Piece, SourceFile},
        Event,
    },
    manifest::Hash,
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

/// The version of all this. While the first number stays, things are only
/// added, or marked as [`Function::deprecated`]. With a new one, anything may
/// change or go, except for what tells versions apart: [`HELLO`], and `id`
/// and `interface` in `module.json`.
pub const INTERFACE: Version = Version(2, 0);
/// The first number of the oldest version whose modules still run.
pub const OLDEST: u32 = 2;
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
/// Another module wants a stream to this one ([`Streamed`]).
pub const STREAM: &str = "module.stream";

/// For those that change files ([`Changer`]).
pub const PREPARE: &str = "files.prepare";
pub const FINISH: &str = "files.finish";
/// Which transfers it changes on their way ([`About`]).
pub const BEGIN: &str = "chunks.begin";
/// Where to take FileShare's [`ChunkCall`]s ([`Door`] to [`Opened`]).
pub const CHUNKS: &str = "chunks.open";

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

/// A version of the interface: `1.0` in JSON.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Version(pub u32, pub u32);

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", self.0, self.1)
    }
}

impl From<Version> for String {
    fn from(v: Version) -> Self {
        v.to_string()
    }
}

impl TryFrom<String> for Version {
    type Error = String;
    fn try_from(s: String) -> std::result::Result<Self, String> {
        let numbers = s.split_once('.');
        let numbers = numbers.and_then(|(a, b)| Some(Self(a.parse().ok()?, b.parse().ok()?)));
        numbers.ok_or_else(|| format!("{s:?} isn't a version like \"{INTERFACE}\""))
    }
}

impl Version {
    /// Why modules made for this version don't run here.
    pub fn refused(self) -> Option<&'static str> {
        if self > INTERFACE {
            Some("it needs a newer version of FileShare")
        } else if self.0 < OLDEST {
            Some("it was made for an older FileShare, and has to be updated")
        } else {
            None
        }
    }
}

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
    /// The oldest [`INTERFACE`] that has all it can't do without.
    pub interface: Version,
    /// FileShare asks no more of it than this takes.
    #[serde(default)]
    pub capabilities: Vec<Capability>,
    /// The connections it makes go straight to the other device: FileShare
    /// tries them along with its own. Others wait until nothing better works.
    #[serde(default)]
    pub direct: bool,
    /// What it's allowed to do. It always gets the files it's asked to send
    /// and the folder for received ones, and a folder of its own.
    #[serde(default)]
    pub needs: Vec<Need>,
    /// A part of it that runs outside FileShare, as administrator.
    #[serde(default)]
    pub service: Option<Outside>,
    /// The modules it works with: they're added together, and it may call
    /// them.
    #[serde(default)]
    pub uses: Vec<Uses>,
}

/// A module that another needs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Uses {
    pub id: String,
    /// Where to get it, unless it's there: a GitHub project (`owner/name`) or
    /// an https:// link. A module that's part of FileShare has none.
    #[serde(default)]
    pub from: Option<String>,
    /// The oldest version that will do. A later one does as well, as long as
    /// it has the same first number.
    #[serde(default)]
    pub version: Option<String>,
    /// It works without, only less well.
    #[serde(default)]
    pub optional: bool,
}

fn numbers(version: &str) -> Vec<u64> {
    let parts = version.split(|c: char| !c.is_ascii_digit());
    let mut all: Vec<u64> = parts.filter_map(|n| n.parse().ok()).collect();
    while all.last() == Some(&0) {
        all.pop();
    }
    all
}

/// Whether version `a` is older than `b`, going by their numbers.
pub fn older(a: &str, b: &str) -> bool {
    numbers(a) < numbers(b)
}

impl Uses {
    /// Whether this version of the module will do.
    pub fn takes(&self, version: &str) -> bool {
        let first = |v| numbers(v).first().copied().unwrap_or(0);
        let wanted = self.version.as_deref();
        wanted.is_none_or(|v| !older(version, v) && first(version) == first(v))
    }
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
            direct: false,
            needs: Vec::new(),
            service: None,
            uses: Vec::new(),
        }
    }

    pub fn can(&self, what: Capability) -> bool {
        self.capabilities.contains(&what)
    }

    fn takes_part(&self, f: &Function) -> bool {
        f.capabilities.is_empty() || f.capabilities.iter().any(|c| self.can(*c))
    }

    /// Whether it may call the module `id`.
    pub fn may_call(&self, id: &str) -> bool {
        self.needs.contains(&Need::Modules) || self.uses.iter().any(|u| u.id == id)
    }

    /// Whether it may ask for `method` in the name of the module `id`, or of
    /// it: only its own to sign, to connect and to be reached.
    fn may_name(&self, method: &str, id: Option<&str>) -> bool {
        match method {
            SIGN | LINK | REACHABLE => id == Some(&self.id),
            CALL => self.may_call(id.unwrap_or_default()),
            _ => true,
        }
    }

    /// What it does to files that FileShare sends and receives.
    pub fn changes(&self) -> Does {
        Does {
            before: self.can(Capability::Prepare),
            after: self.can(Capability::Finish),
            pack: self.can(Capability::Pack),
            keep: self.can(Capability::Keep),
        }
    }

    /// Whether this module may use one of FileShare's functions.
    pub fn may_use(&self, f: &Function) -> bool {
        f.of != Of::Module
            && self.takes_part(f)
            && (f.needs.is_empty()
                || f.needs.iter().any(|need| self.needs.contains(need))
                || (f.needs == [Need::Modules] && !self.uses.is_empty()))
    }

    /// What FileShare offers this module.
    pub fn offers(&self) -> Side {
        Side::with(FUNCTIONS.iter().filter(|f| self.may_use(f)))
    }

    /// Why this module can't be used, going by what its program answered to
    /// [`HELLO`]: that may be older or newer than this description of it.
    pub fn mismatch(&self, program: &Side) -> Option<String> {
        let (made, says) = (program.interface, self.interface);
        if made.0 != says.0 {
            return Some(format!(
                "its program is for version {made} of the interface, not {says}"
            ));
        }
        let missing = FUNCTIONS.iter().find(|f| {
            f.of == Of::Module
                && f.since <= self.interface
                && self.takes_part(f)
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
    /// Changes files that FileShare sends or receives, or spares sending them.
    Change,
    /// Works in the background, for this device or for others.
    Service,
}

impl Kind {
    pub const ALL: [Self; 5] = [
        Self::Transfer,
        Self::Transport,
        Self::Discovery,
        Self::Change,
        Self::Service,
    ];

    pub fn says(self) -> &'static str {
        match self {
            Self::Transfer => "Moves files to and from something that isn't FileShare",
            Self::Transport => "Connects FileShare devices",
            Self::Discovery => "Finds FileShare devices",
            Self::Change => "Changes files that are sent or received, or spares sending them",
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
    /// Connect to a FileShare device.
    Connect,
    /// Find FileShare devices.
    Discover,
    /// Change files before they're sent.
    Prepare,
    /// Change files that arrived.
    Finish,
    /// Change chunks of files on their way to a device that has it too.
    Pack,
    /// Keep chunks of files, so that they needn't be sent again.
    Keep,
    /// Has methods of its own, for programs and modules that know them.
    Methods,
}

impl Capability {
    pub const ALL: [Self; 10] = [
        Self::Send,
        Self::Receive,
        Self::Pause,
        Self::Connect,
        Self::Discover,
        Self::Prepare,
        Self::Finish,
        Self::Pack,
        Self::Keep,
        Self::Methods,
    ];

    pub fn says(self) -> &'static str {
        match self {
            Self::Send => "Send files",
            Self::Receive => "Receive files",
            Self::Pause => "Pause transfers and go on later",
            Self::Connect => "Connect FileShare devices",
            Self::Discover => "Find FileShare devices",
            Self::Prepare => "Change files before they're sent",
            Self::Finish => "Change files that arrived",
            Self::Pack => "Change files on their way to a device that has it too",
            Self::Keep => "Keep parts of files, so that they aren't sent again",
            Self::Methods => "Answer calls to methods of its own",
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
    /// Call the methods of any other module, not only those it
    /// [`uses`](Manifest::uses).
    Modules,
    /// See and change what FileShare sends and receives. Whatever changes
    /// files needs this.
    Files,
    /// Use the folders the user picks for it.
    Folders,
    /// Use all of the user's files.
    Disk,
    /// Run programs, which can do whatever the user can.
    Programs,
    /// Set up and use [`Manifest::service`].
    Administrator,
}

impl Need {
    pub const ALL: [Self; 10] = [
        Self::Internet,
        Self::LocalNetwork,
        Self::Bluetooth,
        Self::Fileshare,
        Self::Modules,
        Self::Files,
        Self::Folders,
        Self::Disk,
        Self::Programs,
        Self::Administrator,
    ];

    /// What the user is asked to allow.
    pub fn says(self) -> &'static str {
        match self {
            Need::Internet => "Connect to the internet",
            Need::LocalNetwork => "Connect to devices on your network",
            Need::Bluetooth => "Use Bluetooth",
            Need::Fileshare => "See your devices and transfers, and send to your devices",
            Need::Modules => "Use all your other modules",
            Need::Files => "See and change the files you send and receive",
            Need::Folders => "Use the folders you choose for it",
            Need::Disk => "See and change all your files",
            Need::Programs => "Run other programs. They can do anything you can on this device",
            Need::Administrator => {
                "Set up a program that runs as administrator, once you give your password. \
                 It can do anything on this computer"
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outside {
    /// What it's there for and what it changes on the computer, for the user
    /// to read before it's set up.
    #[serde(default)]
    pub says: String,
    /// The script in the package that installs it. It's run as root by
    /// `/bin/sh`, with the ID of the user who'll use it, or with `--remove`
    /// to undo all it did.
    pub setup: PathBuf,
    /// The Unix socket it listens on: `/run/fileshare-NAME.sock`.
    pub socket: PathBuf,
}

impl Outside {
    /// Only root makes something there. So the user gave their password for
    /// it, and it isn't what another program listens on for its own.
    pub fn is_its_own(&self) -> bool {
        let at = self.socket.to_str();
        let name = at.and_then(|at| at.strip_prefix("/run/fileshare-"));
        name.and_then(|n| n.strip_suffix(".sock"))
            .is_some_and(|n| !n.is_empty() && !n.contains('/'))
    }
}

/// What one of the two, FileShare or a module, has for the other. Both ask
/// for no more than the other has, so either can be newer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Side {
    /// The newest [`INTERFACE`] it knows.
    pub interface: Version,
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
    /// The module: a [`ChunkCall`] by FileShare, on the stream it gets with
    /// [`CHUNKS`].
    Chunks,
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
    /// Only for modules that can do one of these; for all, without any.
    pub capabilities: &'static [Capability],
    /// Only for modules that are allowed one of these; for all, without any.
    pub needs: &'static [Need],
    /// The version of the interface it came with.
    pub since: Version,
    /// What to use instead. It goes on working until the first number of the
    /// version changes, and may be gone then.
    pub deprecated: Option<&'static str>,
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
        capabilities: &[],
        needs: &[],
        since: Version(2, 0),
        deprecated: None,
    }
}

impl Function {
    const fn can(mut self, any: &'static [Capability]) -> Self {
        self.capabilities = any;
        self
    }
    const fn may(mut self, needs: &'static [Need]) -> Self {
        self.needs = needs;
        self
    }
    /// Mark the Rust side of it `#[deprecated]` as well.
    pub const fn deprecated(mut self, instead: &'static str) -> Self {
        self.deprecated = Some(instead);
        self
    }
}

/// All of the interface. What isn't here, neither side answers.
pub const FUNCTIONS: &[Function] = {
    use Of::{Chunks, Crypto, Fileshare, Module, Open};
    const PACK: &[Capability] = &[Capability::Pack];
    const KEEP: &[Capability] = &[Capability::Keep];
    const ID: &str = "{id}";
    const TRUE: &str = "true";
    const NETWORK: &[Need] = &[Need::Internet, Need::LocalNetwork];
    const FILESHARE: &[Need] = &[Need::Fileshare];
    #[rustfmt::skip]
    const ALL: &[Function] = &[
        function(Module, HELLO, "{interface, functions}", "{interface, functions}", "What each can do for the other. The first call"),
        function(Module, CONFIGURE, "{name, download_dir, folders}", TRUE, "This device's name, and the folder for received files if it can `receive`. The second call, and again when they change"),
        function(Module, methods::SUBSCRIBE, "–", TRUE, "From here on, tell what happens to transfers, as `event` notifications"),
        function(Module, VIEW, "–", "View", "What to show in FileShare's apps now: people, buttons, switches"),
        function(Module, ACT, "{action, on?, text?}", TRUE, "The user used a button or switch, or typed something. Answered soon: what takes longer shows as `busy`"),
        function(Module, methods::CANCEL, ID, TRUE, "Stop a transfer"),
        function(Module, methods::REMOVE, ID, TRUE, "Forget a transfer that's over"),
        function(Module, methods::SEND, "{to, paths}", "TransferSummary", "Send files to `<id>://...`").can(&[Capability::Send]),
        function(Module, methods::ACCEPT, "{id, dest_dir?}", TRUE, "Take what's offered").can(&[Capability::Receive]),
        function(Module, methods::REJECT, ID, TRUE, "Turn down what's offered").can(&[Capability::Receive]),
        function(Module, methods::PAUSE, ID, TRUE, "Pause a transfer").can(&[Capability::Pause]),
        function(Module, methods::RESUME, ID, TRUE, "Go on with a paused transfer").can(&[Capability::Pause]),
        function(Module, DIAL, "{to, door}", "{relayed}", "Connect to the FileShare device at `module://<id>/<to>`, and bring the connection to `door`").can(&[Capability::Connect]),
        function(Module, PUBLISH, "{record}", TRUE, "Let others find this device: its signed ID and addresses. Again every so often, and when they change").can(&[Capability::Discover]),
        function(Module, LOOKUP, "{peer}", "[record]", "Find a device by its ID").can(&[Capability::Discover]),
        function(Module, NEARBY, "–", "[record]", "The devices nearby").can(&[Capability::Discover]),
        function(Module, HANDLE, "{handle}", "[record]", "Find someone's devices by a name, an account's say").can(&[Capability::Discover]),
        function(Module, CLAIM_NAMEPLATE, "{record}", "nameplate", "Choose the public half of a pairing code, and let others find this device by it").can(&[Capability::Discover]),
        function(Module, PUBLISH_NAMEPLATE, "{nameplate, record}", TRUE, "Let others find this device by one").can(&[Capability::Discover]),
        function(Module, LOOKUP_NAMEPLATE, "{nameplate}", "[record]", "Find a device by one").can(&[Capability::Discover]),
        function(Module, RELEASE_NAMEPLATE, "{nameplate}", TRUE, "It was used, or isn't anymore").can(&[Capability::Discover]),
        function(Module, PREPARE, "{about, files, out}", "[{name, path}]", "Change files before they're sent: which to send instead of `files`, each a `{name, path}`. New ones go into the folder `out`").can(&[Capability::Prepare]),
        function(Module, FINISH, "{about, files, out}", "[path]", "Files arrived, and are the module's to change. For each, the one there should be now: the same, or one in the folder `out` that takes its place. What else is in `out` is put next to them").can(&[Capability::Finish]),
        function(Module, CHUNKS, "door", "{says, order}", "Take the calls for chunks at `door`. What the same module on other devices is told, and when its turn is: FileShare's compression is 0, what encrypts comes later").can(&[Capability::Pack, Capability::Keep]),
        function(Module, BEGIN, "About", "true or false", "Whether to change the chunks of a transfer. `about.theirs` is what the module says on the other device, or `null` if it isn't there. An error ends the transfer").can(PACK),
        function(Chunks, "chunk.pack", "Piece; the chunk", "the new one, or none", "Change a chunk that's being sent").can(PACK),
        function(Chunks, "chunk.unpack", "Piece; the changed chunk", "the chunk", "Undo it. FileShare checks the result").can(PACK),
        function(Chunks, "chunk.find", "hashes of chunks", "a byte for each, 1 or 0", "Which of these it has").can(KEEP),
        function(Chunks, "chunk.read", "a chunk's hash", "the chunk, or none", "Instead of having it sent").can(KEEP),
        function(Chunks, "chunk.stored", "{path}; for each chunk its place, length and hash", "none", "A file arrived").can(KEEP),
        function(Module, CALL, "{method, params, from?}", "anything", "One of its own methods, for a program or the module `from`").can(&[Capability::Methods]),
        function(Module, STREAM, "{method, params, from, door}", TRUE, "The same, but with a stream: the other end is at `door`").can(&[Capability::Methods]),
        function(Fileshare, methods::STATUS, "–", "Status", "This device: its name, ID, version").may(FILESHARE),
        function(Fileshare, methods::SUBSCRIBE, "–", TRUE, "From here on, hear of FileShare's transfers and devices, as `event` notifications").may(FILESHARE),
        function(Fileshare, methods::PEERS_LIST, "–", "[PeerEntry]", "The devices FileShare knows").may(FILESHARE),
        function(Fileshare, methods::PEERS_ADD, "{peer, addresses, name?}", TRUE, "Add a device the module found").may(FILESHARE),
        function(Fileshare, methods::SEND, "{to, paths}", "TransferSummary", "Send files with FileShare").may(FILESHARE),
        function(Fileshare, methods::TRANSFERS_LIST, "–", "[TransferSummary]", "FileShare's transfers").may(FILESHARE),
        function(Fileshare, methods::TRANSFERS_GET, ID, "TransferSummary", "One of them").may(FILESHARE),
        function(Fileshare, methods::TRANSFERS_FILES, "{id, from?, most?}", "[FileSummary]", "Its files, as `transfers.get` only has the first").may(FILESHARE),
        function(Fileshare, methods::CANCEL, "{id, delete?}", TRUE, "Stop one, and `delete` what came of it").may(FILESHARE),
        function(Fileshare, methods::REMOVE, ID, TRUE, "Forget one that's over").may(FILESHARE),
        function(Fileshare, methods::RETRY, ID, ID, "Send one again: the new transfer").may(FILESHARE),
        function(Fileshare, SIGN, "{id, data}", "signature", "Sign `\"fileshare module\\0\" id \"\\0\" data` with this device's key").may(FILESHARE),
        function(Fileshare, LINK, "{id, from, relayed}", "door", "Where to hand over a connection from another FileShare device").can(&[Capability::Connect]),
        function(Fileshare, REACHABLE, "{id, at}", TRUE, "This device can be reached at `module://<id>/<at>`, for each of the list `at`: tell others. Replaces what was said before").can(&[Capability::Connect]),
        function(Fileshare, CALL, "{id, method, params}", "anything", "Call a method of the module `id`, one it names or any if it's allowed. If that's starting, it waits").may(&[Need::Modules]),
        function(Open, "calls", "–", "stream", "The stream for the calls above. The module ends when it does"),
        function(Open, "door", "door", "stream", "One end of a connection between two FileShare devices"),
        function(Open, "connect", "{host, port, segment?}", "stream", "TCP to a host by its name or address. With `local-network` alone: names that end in `.local`").may(NETWORK),
        function(Open, "addresses", "–", "[address]", "The addresses others may find this device at").may(&[Need::LocalNetwork]),
        function(Open, "multicast", "{group, port, interface}", "stream of datagrams", "UDP to and from a multicast group").may(&[Need::LocalNetwork]),
        function(Open, "advertise", "{company, data, interval_ms}", "stream", "A Bluetooth LE advertisement, for as long as the stream is open").may(&[Need::Bluetooth]),
        function(Open, "module", "{id, method, params}", "stream", "A stream to the module `id`, one it names or any if it's allowed").may(&[Need::Modules]),
        function(Open, "run", "{program, args}", "stream of output", "Run a program of the user's, in the module's own folder").may(&[Need::Programs]),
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

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleSettings {
    /// What this computer goes by.
    pub name: String,
    /// Where accepted files go unless the user picks another folder. Empty for
    /// a module that can't [`Capability::Receive`].
    pub download_dir: PathBuf,
    /// The folders the user picked for the module ([`Need::Folders`]).
    #[serde(default)]
    pub folders: Vec<PathBuf>,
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
    /// its address (`fe80::1%3` for one on the third interface). Names other
    /// than those that end in `.local` take [`Need::Internet`]: asking for one
    /// tells the internet about it.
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
    /// Another module's [`Streamed`].
    Module {
        id: String,
        #[serde(flatten)]
        call: Call,
    },
    /// Run a program. What's written to the stream is its input; what comes
    /// back is [`ProgramSays`], one after the other ([`run_program`]).
    Run { program: String, args: Vec<String> },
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

impl Open {
    /// What it is in the list of [`FUNCTIONS`], which says who may.
    pub fn function(&self) -> &'static Function {
        let name = match self {
            Self::Calls => "calls",
            Self::Fileshare => "fileshare",
            Self::Door(_) => "door",
            Self::Connect { .. } => "connect",
            Self::Addresses => "addresses",
            Self::Module { .. } => "module",
            Self::Run { .. } => "run",
            Self::Service => "service",
            Self::Setup => "setup",
            Self::Multicast { .. } => "multicast",
            Self::Advertise { .. } => "advertise",
        };
        let mut all = FUNCTIONS.iter().filter(|f| f.of == Of::Open);
        all.find(|f| f.name == name).expect("it's listed")
    }
}

pub type Stream = Box<dyn AsyncLink>;

/// Ask FileShare for something, from inside a module.
#[cfg(target_env = "p2")]
pub async fn open(what: &Open) -> io::Result<Stream> {
    let mut stream = tokio::net::TcpStream::connect(FILESHARE).await?;
    ask(&mut stream, what).await?;
    Ok(Box::new(stream))
}

/// The module's own folder, to keep things in.
pub fn data() -> PathBuf {
    #[cfg(not(target_env = "p2"))]
    if let Some(around) = around() {
        return around.data;
    }
    DATA.into()
}

/// What a module that's compiled in has around it. Each runs on threads of
/// its own, and that's how [`open`] knows who asks.
#[cfg(not(target_env = "p2"))]
#[derive(Clone)]
pub struct Around {
    /// Takes the other ends of the streams it opens.
    pub attend: Arc<dyn Fn(Stream) + Send + Sync>,
    pub data: PathBuf,
}

#[cfg(not(target_env = "p2"))]
thread_local! {
    static AROUND: std::cell::RefCell<Option<Around>> = const { std::cell::RefCell::new(None) };
}

#[cfg(not(target_env = "p2"))]
impl Around {
    /// This thread is the module's from here on.
    pub fn enter(self) {
        AROUND.set(Some(self));
    }
}

#[cfg(not(target_env = "p2"))]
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
#[cfg(not(target_env = "p2"))]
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
        #[cfg(not(target_os = "wasi"))]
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

/// What a module says at once. Files go over streams of their own; the longest
/// is a transfer with very many of them.
const LONGEST_LINE: usize = 64 << 20;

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
    #[cfg(target_env = "p2")]
    return Ok(work());
    #[cfg(not(target_env = "p2"))]
    tokio::task::spawn_blocking(work)
        .await
        .map_err(io::Error::other)
}

/// Where FileShare takes one connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Door(String);

/// The connections FileShare expects from modules.
#[cfg(not(target_env = "p2"))]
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Call {
    pub method: String,
    #[serde(default)]
    pub params: serde_json::Value,
    /// The module that calls; none for a program or the user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Streamed {
    #[serde(flatten)]
    pub call: Call,
    pub door: Door,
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

/// What [`SIGN`] really signs, for [`Purpose::Module`](fileshare_core::Purpose), so that it can't
/// pass for anything another module signs.
pub fn signed(id: &str, data: &[u8]) -> Vec<u8> {
    [id.as_bytes(), b"\0", data].concat()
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
    /// The same, for those who care which module calls.
    async fn call_from(&self, call: Call) -> Result<serde_json::Value> {
        self.call(&call.method, call.params).await
    }
    /// Another module opened a stream to this one.
    async fn stream(&self, call: Call, _stream: Stream) -> Result<()> {
        Err(unknown(&call.method))
    }
    /// Changes the files FileShare sends and receives, as its own compression
    /// does. Which of its functions are used goes by what the module can do.
    fn changer(&self) -> Option<Arc<dyn Changer>> {
        None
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

/// A file and what it's called when it's sent, its folders included.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Named {
    pub name: String,
    pub path: PathBuf,
}

impl From<SourceFile> for Named {
    fn from(f: SourceFile) -> Self {
        Self {
            name: f.rel,
            path: f.path,
        }
    }
}

impl From<Named> for SourceFile {
    fn from(f: Named) -> Self {
        Self {
            rel: f.name,
            path: f.path,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Prepare {
    pub about: About,
    pub files: Vec<Named>,
    pub out: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finish {
    pub about: About,
    pub files: Vec<PathBuf>,
    pub out: PathBuf,
}

/// See [`Changer::says`] and [`Changer::order`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Opened {
    pub says: String,
    pub order: i32,
}

async fn change(
    changer: Arc<dyn Changer>,
    method: &str,
    params: &serde_json::Value,
) -> Result<serde_json::Value> {
    Ok(match method {
        PREPARE => {
            let p: Prepare = parse_params(params)?;
            let files = p.files.into_iter().map(SourceFile::from).collect();
            let new = changer.before(&p.about, files, &p.out).await?;
            serde_json::to_value(new.into_iter().map(Named::from).collect::<Vec<_>>())?
        }
        FINISH => {
            let p: Finish = parse_params(params)?;
            serde_json::to_value(changer.after(&p.about, p.files, &p.out).await?)?
        }
        BEGIN => changer.begin(&parse_params(params)?).await?.into(),
        _ => {
            let door = parse_params(params)?;
            let opened = Opened {
                says: changer.says(),
                order: changer.order(),
            };
            let stream = open(&Open::Door(door)).await?;
            tokio::spawn(async move {
                if let Err(e) = chunks::serve(stream, changer).await {
                    tracing::debug!("no more chunks: {e}");
                }
            });
            serde_json::to_value(opened)?
        }
    })
}

/// The calls for chunks, which are too much for JSON. FileShare writes a
/// [`ChunkCall`] and bytes, the module a [`ChunkAnswer`] and bytes, and so on.
/// Each of the two is its length (four bytes, big-endian), then as many bytes;
/// the call and the answer are JSON.
pub mod chunks {
    use super::*;

    /// More than any chunk, and than what's asked of the chunks of a large file at
    /// once.
    const MAX: usize = 256 << 20;
    /// A place, a length and a hash.
    const ENTRY: usize = 8 + 4 + 32;

    pub async fn write(stream: &mut Stream, head: &impl Serialize, data: &[u8]) -> io::Result<()> {
        for part in [&serde_json::to_vec(head)?[..], data] {
            stream.write_all(&(part.len() as u32).to_be_bytes()).await?;
            stream.write_all(part).await?;
        }
        stream.flush().await
    }

    pub async fn read<T: DeserializeOwned>(stream: &mut Stream) -> io::Result<(T, Vec<u8>)> {
        let mut parts = [Vec::new(), Vec::new()];
        for part in &mut parts {
            let len = stream.read_u32().await? as usize;
            if len > MAX {
                return Err(io::ErrorKind::InvalidData.into());
            }
            part.resize(len, 0);
            stream.read_exact(part).await?;
        }
        let [head, data] = parts;
        Ok((serde_json::from_slice(&head)?, data))
    }

    /// The data of [`ChunkCall::Stored`].
    pub fn list(all: &[(u64, u32, Hash)]) -> Vec<u8> {
        let mut out = Vec::with_capacity(all.len() * ENTRY);
        for (at, len, hash) in all {
            out.extend(at.to_be_bytes());
            out.extend(len.to_be_bytes());
            out.extend(hash);
        }
        out
    }

    fn unlist(data: &[u8]) -> Vec<(u64, u32, Hash)> {
        let entry = |e: &[u8; ENTRY]| {
            let at = u64::from_be_bytes(e[..8].try_into().unwrap());
            let len = u32::from_be_bytes(e[8..12].try_into().unwrap());
            (at, len, e[12..].try_into().unwrap())
        };
        data.as_chunks().0.iter().map(entry).collect()
    }

    /// The module's side.
    pub(super) async fn serve(mut stream: Stream, changer: Arc<dyn Changer>) -> io::Result<()> {
        loop {
            let (call, data) = read::<ChunkCall>(&mut stream).await?;
            let answer = match call {
                ChunkCall::Pack(piece) => changer.pack(&piece, &data).await,
                ChunkCall::Unpack(piece) => changer.unpack(&piece, &data).await.map(Some),
                ChunkCall::Find => {
                    let found = changer.find(data.as_chunks().0).await;
                    found.map(|all| Some(all.into_iter().map(u8::from).collect()))
                }
                ChunkCall::Read => match data[..].try_into() {
                    Ok(hash) => changer.read(&hash).await,
                    Err(_) => Err(CoreError::malformed("not a hash")),
                },
                ChunkCall::Stored { path } => {
                    let stored = changer.stored(&path, &unlist(&data)).await;
                    stored.map(|()| None)
                }
            };
            match answer {
                Ok(Some(data)) => write(&mut stream, &ChunkAnswer::Data, &data).await?,
                Ok(None) => write(&mut stream, &ChunkAnswer::None, &[]).await?,
                Err(e) => write(&mut stream, &ChunkAnswer::Error(e.to_string()), &[]).await?,
            }
        }
    }

    /// FileShare's side.
    pub async fn ask(
        stream: &mut Stream,
        call: &ChunkCall,
        data: &[u8],
    ) -> io::Result<std::result::Result<Option<Vec<u8>>, String>> {
        write(stream, call, data).await?;
        let (answer, data) = read(stream).await?;
        Ok(match answer {
            ChunkAnswer::Data => Ok(Some(data)),
            ChunkAnswer::None => Ok(None),
            ChunkAnswer::Error(why) => Err(why),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChunkCall {
    #[serde(rename = "chunk.pack")]
    Pack(Piece),
    #[serde(rename = "chunk.unpack")]
    Unpack(Piece),
    #[serde(rename = "chunk.find")]
    Find,
    #[serde(rename = "chunk.read")]
    Read,
    #[serde(rename = "chunk.stored")]
    Stored { path: PathBuf },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChunkAnswer {
    /// It's what follows.
    Data,
    None,
    Error(String),
}

/// What a program says: one of these bytes, how long it is (four bytes,
/// big-endian), and that.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ProgramSays {
    Out = 1,
    Err = 2,
    /// The last: its exit code (four bytes, big-endian), or nothing if it was
    /// killed.
    Exit = 3,
}

/// Run a program of the user's with `input`, and wait for it. It starts in the
/// module's own folder; the files the module has are where they are for it
/// too.
pub async fn run_program(program: &str, args: &[&str], input: &[u8]) -> io::Result<ProgramRan> {
    let what = Open::Run {
        program: program.into(),
        args: args.iter().map(|a| a.to_string()).collect(),
    };
    let (mut from, mut to) = tokio::io::split(open(&what).await?);
    let feed = async {
        // It may not want all of it.
        let _ = to.write_all(input).await;
        let _ = to.shutdown().await;
        std::future::pending::<()>().await
    };
    let listen = async {
        let mut ran = ProgramRan::default();
        loop {
            let kind = from.read_u8().await?;
            let mut said = vec![0; from.read_u32().await? as usize];
            from.read_exact(&mut said).await?;
            match kind {
                k if k == ProgramSays::Out as u8 => ran.out.extend(said),
                k if k == ProgramSays::Err as u8 => ran.err.extend(said),
                _ => {
                    ran.code = said[..].try_into().ok().map(i32::from_be_bytes);
                    return Ok(ran);
                }
            }
        }
    };
    tokio::select! {
        ran = listen => ran,
        () = feed => unreachable!(),
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProgramRan {
    /// None if it was killed.
    pub code: Option<i32>,
    pub out: Vec<u8>,
    pub err: Vec<u8>,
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
            methods::REMOVE => self.remove(id()?).await?,
            CALL => return self.call_from(parse_params(&req.params)?).await,
            STREAM => {
                let Streamed { call, door } = parse_params(&req.params)?;
                self.stream(call, open(&Open::Door(door)).await?).await?;
            }
            method @ (PREPARE | FINISH | BEGIN | CHUNKS) => {
                let changer = self.changer().ok_or_else(|| unknown(method))?;
                return change(changer, method, &req.params).await;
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

/// Whether a module may send this, with where its files really are.
pub type MaySend = Box<dyn Fn(SendParams) -> Result<SendParams> + Send + Sync>;

/// FileShare's end of [`Open::Fileshare`], for the module `about`.
pub async fn serve_fileshare(
    stream: Stream,
    about: Manifest,
    backend: Arc<dyn Backend>,
    may_send: MaySend,
) -> Result<()> {
    let (_never, shutdown) = watch::channel(false);
    let limited = Limited {
        about,
        backend,
        may_send,
    };
    serve_stream(stream, Arc::new(limited), shutdown).await
}

struct Limited {
    about: Manifest,
    backend: Arc<dyn Backend>,
    may_send: MaySend,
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
        let id = req.params.get("id").and_then(|id| id.as_str());
        if !self.about.may_name(method, id) {
            let (name, id) = (&self.about.name, id.unwrap_or_default());
            let why = format!("{name} may not use {method:?} with the module {id:?}");
            return Err(IpcError::Protocol(why));
        }
        if method == CALL {
            let mut req = req.clone();
            req.params["from"] = self.about.id.clone().into();
            return dispatch_inner(&*self.backend, &req).await;
        }
        if method == methods::SEND {
            let mut req = req.clone();
            let what = (self.may_send)(parse_params(&req.params)?)?;
            req.params = serde_json::to_value(what)?;
            return dispatch_inner(&*self.backend, &req).await;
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
            conn: Conn::start(stream, events, LONGEST_LINE),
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
        self.call_within(Duration::from_secs(30), method, params)
            .await
    }

    /// [`Self::call`] for what may take longer.
    pub async fn call_within<R: DeserializeOwned>(
        &self,
        within: Duration,
        method: &str,
        params: impl Serialize,
    ) -> Result<R> {
        let asks = |f: &&Function| f.of == Of::Module && f.name == method;
        let f = FUNCTIONS.iter().find(asks);
        if let Some(what) = f
            .filter(|f| !self.about.takes_part(f))
            .and_then(|f| f.capabilities.first())
        {
            let (first, rest) = what.says().split_at(1);
            let why = format!("{} can't {}{rest}.", self.about.name, first.to_lowercase());
            return Err(IpcError::Protocol(why));
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let params = serde_json::to_value(params)?;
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
    use fileshare_core::{
        engine::{Status, TransferSummary},
        manifest::TransferId,
    };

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
            let files = vec![ledger::file(0, "a.txt", 3)];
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
        fn changer(&self) -> Option<Arc<dyn Changer>> {
            Some(Arc::new(fileshare_core::engine::change::Zstd))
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

    /// Ideally a module can do what the user was told when they allowed it, and
    /// no more. So for all sets of permissions: this is what each stands for.
    #[test]
    fn a_module_can_do_what_the_user_was_told_and_no_more() {
        let told = |need: Need| -> &[&str] {
            match need {
                Need::Internet => &["connect"],
                Need::LocalNetwork => &["connect", "addresses", "multicast"],
                Need::Bluetooth => &["advertise"],
                Need::Fileshare => &[
                    "status",
                    "subscribe",
                    "peers.list",
                    "peers.add",
                    "send",
                    "transfers.list",
                    "transfers.get",
                    "transfers.files",
                    "cancel",
                    "remove",
                    "retry",
                    "module.sign",
                ],
                Need::Modules => &["module.call", "module"],
                Need::Programs => &["run"],
                Need::Administrator => &["setup", "service"],
                // Which files it has is up to `module_host::files`.
                Need::Files | Need::Folders | Need::Disk => &[],
            }
        };
        // Nobody has to be asked for these: they lead to FileShare, which
        // checks what comes, or nowhere.
        let harmless = [
            "calls",
            "door",
            "fileshare",
            "module.link",
            "module.reachable",
            "key.make",
            "key.seal",
            "key.open",
        ];
        let mut m = Manifest::built_in("x", Kind::Service, "X", "", &Capability::ALL);
        for set in 0..1 << Need::ALL.len() {
            let has = |i: &usize| set >> i & 1 == 1;
            let needs = (0..Need::ALL.len()).filter(has).map(|i| Need::ALL[i]);
            m.needs = needs.collect();
            for f in FUNCTIONS
                .iter()
                .filter(|f| !matches!(f.of, Of::Module | Of::Chunks))
            {
                let ideally = harmless.contains(&f.name)
                    || m.needs.iter().any(|need| told(*need).contains(&f.name));
                assert_eq!(m.may_use(f), ideally, "{} with {:?}", f.name, m.needs);
            }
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
            let unknown = |e: serde_json::Error| e.to_string().contains("unknown variant");
            let known = match f.of {
                Of::Open => serde_json::from_value::<Open>(f.name.into()).err(),
                Of::Chunks => serde_json::from_value::<ChunkCall>(f.name.into()).err(),
                _ => None,
            };
            assert!(!known.is_some_and(unknown), "{} isn't known", f.name);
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
    fn versions_with_another_first_number_are_different_things() {
        let refused = |v: &str| Version::try_from(v.to_string()).unwrap().refused();
        assert_eq!(refused(&INTERFACE.to_string()), None);
        for newer in [
            Version(INTERFACE.0, INTERFACE.1 + 1),
            Version(INTERFACE.0 + 1, 0),
        ] {
            assert!(newer
                .refused()
                .unwrap()
                .contains("newer version of FileShare"));
        }
        assert!(refused("0.9").unwrap().contains("has to be updated"));
        assert!(Version(1, 10) > Version(1, 9));
        for no in ["1", "", "1.x", "1.0.0"] {
            assert!(Version::try_from(no.to_string()).is_err(), "{no}");
        }

        let takes = |wanted: &str, there: &str| {
            let version = Some(wanted.to_string());
            let (id, from, optional) = ("x".into(), None, false);
            let uses = Uses {
                id,
                from,
                version,
                optional,
            };
            uses.takes(there)
        };
        assert!(takes("1.2", "1.2") && takes("1.2", "v1.10.3") && takes("1", "1.0"));
        assert!(!takes("1.2", "1.1") && !takes("1.2", "2.0") && !takes("0.3", "1.0"));
    }

    #[test]
    fn a_module_acts_only_in_its_own_name() {
        let mut m = Manifest::built_in("x", Kind::Service, "X", "", &[]);
        for method in [SIGN, LINK, REACHABLE] {
            assert!(m.may_name(method, Some("x")));
            assert!(!m.may_name(method, Some("xy")) && !m.may_name(method, None));
        }
        assert!(!m.may_name(CALL, Some("y")));
        let uses = |id: &str| Uses {
            id: id.into(),
            from: None,
            version: None,
            optional: false,
        };
        m.uses = vec![uses("y")];
        assert!(m.may_name(CALL, Some("y")) && !m.may_name(CALL, Some("z")));
        m.needs = vec![Need::Modules];
        assert!(m.may_name(CALL, Some("z")) && !m.may_name(SIGN, Some("y")));
        // Of whom it is and what it says are told apart.
        assert_ne!(signed("a", b"b"), signed("ab", b""));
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
        program.interface.1 += 1;
        assert_eq!(about(&[]).mismatch(&program), None);
        program.interface = Version(INTERFACE.0 + 1, 0);
        let ours = format!("not {INTERFACE}");
        assert!(about(&[]).mismatch(&program).unwrap().contains(&ours));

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
            folders: Vec::new(),
        };
        let can = [Capability::Send, Capability::Connect];
        let about = Manifest::built_in("echo", Kind::Transfer, "Echo", "", &can);
        let link = GuestLink::open(ours, tx, &about, &settings).await.unwrap();

        let view: View = link.call(VIEW, ()).await.unwrap();
        assert_eq!(view.note.as_deref(), Some("Laptop"));

        let send = SendParams {
            to: "echo://me".into(),
            paths: vec!["/a.txt".into()],
            ..SendParams::default()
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
        let e = link.call::<bool>(methods::PAUSE, id).await.unwrap_err();
        assert!(e.to_string().contains("Echo can't pause"), "{e}");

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
