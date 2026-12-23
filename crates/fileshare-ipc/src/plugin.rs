//! Plugins: other kinds of transfers than FileShare's own. The daemon talks
//! to each over a stream (a program's stdin and stdout, for those the user
//! installs) in the protocol its own clients speak (`docs/PLUGINS.md`). This
//! is both ends of that: [`serve`] for the plugin, [`PluginLink`] for the
//! daemon.
//!
//! A plugin that also uses FileShare itself is a client of the daemon like
//! any other ([`SOCKET`]), and has two more things to ask it for: a signature
//! with this device's key ([`SIGN`]), and to take a connection the plugin
//! made as one between two FileShares ([`hand_over`]).

use crate::{
    backend::parse_params,
    client::Conn,
    codes,
    protocol::{methods, AcceptParams, SendParams, TransferIdParams},
    server::{serve_stream, Service},
    Backend, IpcError, Result, RpcRequest, TransferBridge,
};
use async_trait::async_trait;
use fileshare_core::{engine::Event, transport::Link, Error as CoreError, PeerId};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    net::Ipv4Addr,
    path::PathBuf,
    sync::{
        atomic::{AtomicI64, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    sync::{broadcast, watch},
};

/// What a plugin needs to know: sent before anything else, and again
/// whenever it changes.
pub const CONFIGURE: &str = "plugin.configure";
/// What the plugin shows now ([`View`]).
pub const VIEW: &str = "plugin.view";
/// The user used one of its [`Action`]s ([`Act`]).
pub const ACT: &str = "plugin.act";

/// Connect to `plugin://<id>/...`, for FileShare ([`Dial`] to [`Dialed`]).
pub const DIAL: &str = "plugin.dial";
/// Asked by a plugin: sign something with this device's key ([`Sign`]; the
/// answer is what [`signed`] gives, signed).
pub const SIGN: &str = "plugin.sign";
/// Asked by a plugin: where to hand over a connection ([`Incoming`] to
/// [`Door`]).
pub const LINK: &str = "plugin.link";

/// The environment variable with the folder a plugin may keep things in.
pub const DATA_DIR: &str = "FILESHARE_PLUGIN_DATA";
/// The environment variable with the daemon's own endpoint.
pub const SOCKET: &str = "FILESHARE_SOCKET";

/// `plugin.json`, at the top of a plugin's package.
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
    /// The program to run, relative to `plugin.json`.
    pub program: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginSettings {
    /// What this computer goes by.
    pub name: String,
    /// Where accepted files go unless the user picks another folder.
    pub download_dir: PathBuf,
}

/// What a plugin shows in FileShare's apps.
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
    /// under the plugin's name.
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

/// Where the daemon takes one connection: on this port of this machine, from
/// whoever says `token` first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Door {
    pub port: u16,
    pub token: String,
}

impl Door {
    async fn open(&self) -> std::io::Result<TcpStream> {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port)).await?;
        stream.set_nodelay(true)?;
        stream.write_all(self.token.as_bytes()).await?;
        Ok(stream)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dial {
    /// What follows `plugin://<id>/`.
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
    /// The plugin's id.
    pub id: String,
    /// The other end, as in [`Dial::to`].
    pub from: String,
    pub relayed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sign {
    /// The plugin's id.
    pub id: String,
    pub data: Vec<u8>,
}

/// What [`SIGN`] really signs, so that it can't pass for anything FileShare
/// or another plugin signs.
pub fn signed(id: &str, data: &[u8]) -> Vec<u8> {
    [b"fileshare plugin\0", id.as_bytes(), b"\0", data].concat()
}

/// Let FileShare take a connection plugin `id` got from the FileShare at
/// `from`, until it ends.
pub async fn hand_over(fileshare: &dyn Backend, id: &str, from: &str, link: Link) -> Result<()> {
    let incoming = Incoming {
        id: id.into(),
        from: from.into(),
        relayed: link.info.relayed,
    };
    let door = fileshare.call_ext(LINK, serde_json::to_value(incoming)?);
    let door: Door = serde_json::from_value(door.await?)?;
    let (mut io, mut there) = (link.io, door.open().await?);
    tokio::io::copy_bidirectional(&mut io, &mut there).await?;
    Ok(())
}

/// A plugin, as [`serve`] offers it to FileShare. Of [`TransferBridge`],
/// `owns` and `list` aren't used: FileShare keeps track of a plugin's
/// transfers by its events.
#[async_trait]
pub trait Plugin: TransferBridge {
    fn configure(&self, settings: PluginSettings);
    async fn view(&self) -> View;
    /// Return soon: what takes longer shows as `busy` in the view.
    async fn act(&self, act: Act) -> Result<()>;
    /// Connect to a FileShare device that can be reached through this
    /// plugin (`plugin://<id>/<to>`).
    async fn dial(&self, _to: &str) -> Result<Link> {
        let why = format!("{} can't connect FileShare devices", self.name());
        Err(CoreError::Unsupported(why).into())
    }
}

/// Serve FileShare on stdin and stdout until it's done with us. Nothing else
/// may be printed; stderr goes to FileShare's log.
pub async fn serve_stdio(plugin: Arc<dyn Plugin>) -> Result<()> {
    serve(
        plugin,
        tokio::io::join(tokio::io::stdin(), tokio::io::stdout()),
    )
    .await
}

pub async fn serve<S>(plugin: Arc<dyn Plugin>, stream: S) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (_never, shutdown) = watch::channel(false);
    serve_stream(stream, plugin, shutdown).await
}

#[async_trait]
impl Service for dyn Plugin {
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
                let mut there = p.door.open().await?;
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

/// The daemon's end of a running plugin.
pub struct PluginLink {
    conn: Conn,
    next_id: AtomicI64,
}

impl PluginLink {
    /// Talk to the plugin on `stream`; what happens to its transfers goes to
    /// `events`.
    pub async fn open<S>(
        stream: S,
        events: broadcast::Sender<Event>,
        settings: &PluginSettings,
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

    /// Returns once the plugin is gone.
    pub async fn closed(&self) {
        let _ = self.conn.closed.clone().wait_for(|gone| *gone).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ledger, Ledger};
    use fileshare_core::{engine::TransferSummary, manifest::TransferId, store::Status};
    use tokio::io::AsyncReadExt;

    /// Sends arrive at once.
    struct Echo(Ledger, std::sync::Mutex<Option<PluginSettings>>);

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
    impl Plugin for Echo {
        fn configure(&self, settings: PluginSettings) {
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
    async fn a_plugin_and_the_daemon_understand_each_other() {
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        let plugin = Arc::new(Echo(Ledger::new("echo://"), Default::default()));
        let served = tokio::spawn(serve(plugin, theirs));
        let (tx, mut events) = broadcast::channel(16);
        let settings = PluginSettings {
            name: "Laptop".into(),
            download_dir: "/tmp".into(),
        };
        let link = PluginLink::open(ours, tx, &settings).await.unwrap();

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
        let hall = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0));
        let hall = hall.await.unwrap();
        let door = Door {
            port: hall.local_addr().unwrap().port(),
            token: "sesame".into(),
        };
        let to = "someone".into();
        let dialed: Dialed = link.call(DIAL, Dial { to, door }).await.unwrap();
        assert!(dialed.relayed);
        let mut said = String::new();
        let (mut stream, _) = hall.accept().await.unwrap();
        stream.read_to_string(&mut said).await.unwrap();
        assert_eq!(said, "sesamesomeone");

        // The plugin stops when the daemon goes away.
        drop(link);
        served.await.unwrap().unwrap();
    }
}
