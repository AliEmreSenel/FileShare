//! A small module: "sends" files by copying them into the folder for
//! received ones, connects FileShare devices to themselves, finds the one it
//! runs on, and has methods of its own. FileShare's tests run it, as
//! WebAssembly (`crates/fileshare-daemon/tests/modules`) and compiled in.

use fileshare_module::{
    blocking, data,
    ipc::{
        ledger::{self, Ledger},
        module::REACHABLE,
        Backend, IpcError, Result, TransferBridge,
    },
    run, Act, Action, Guest, ModuleSettings, View,
};
use std::{
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock},
};
use tokio::sync::watch;

// What a module needs of FileShare's own types.
use fileshare_module::core::{
    discovery::{Discovery, SignedPeerRecord},
    engine::{Event, TransferSummary},
    manifest::TransferId,
    store::Status,
    transport::{Link, LinkInfo},
    PeerId,
};

struct Echo {
    ledger: Ledger,
    settings: Mutex<Option<ModuleSettings>>,
    /// How often it was started, by its own count.
    runs: usize,
    fileshare: OnceLock<Arc<dyn Backend>>,
    published: Published,
}

/// What this device let others know of itself.
#[derive(Default)]
struct Published(Mutex<Option<SignedPeerRecord>>);

type Found = fileshare_module::core::Result<Vec<SignedPeerRecord>>;

#[async_trait::async_trait]
impl Discovery for Published {
    fn name(&self) -> &'static str {
        "echo"
    }
    async fn publish(&self, record: &SignedPeerRecord) -> fileshare_module::core::Result<()> {
        *self.0.lock().unwrap() = Some(record.clone());
        Ok(())
    }
    async fn lookup(&self, _: &PeerId) -> Found {
        self.nearby().await
    }
    async fn nearby(&self) -> Found {
        Ok(self.0.lock().unwrap().iter().cloned().collect())
    }
}

/// Encryption of the module's own, in the module.
fn sealed(text: &str) -> Option<Vec<u8>> {
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &[7; 32]).ok()?);
    let nonce = || Nonce::assume_unique_for_key([1; 12]);
    let mut data = text.as_bytes().to_vec();
    key.seal_in_place_append_tag(nonce(), Aad::empty(), &mut data)
        .ok()?;
    Some(data)
}

fn copy(paths: Vec<PathBuf>, to: PathBuf) -> std::io::Result<u64> {
    let mut total = 0;
    for path in paths {
        let name = path.file_name().unwrap_or_default();
        total += std::fs::copy(&path, to.join(name))?;
    }
    Ok(total)
}

#[async_trait::async_trait]
impl TransferBridge for Echo {
    fn name(&self) -> &'static str {
        "Echo"
    }
    fn handles(&self, to: &str) -> bool {
        to.starts_with("echo://")
    }
    fn owns(&self, id: TransferId) -> bool {
        self.ledger.owns(id)
    }
    fn subscribe(&self) -> tokio::sync::broadcast::Receiver<Event> {
        self.ledger.subscribe()
    }
    async fn list(&self) -> Result<Vec<TransferSummary>> {
        Ok(self.ledger.list())
    }
    async fn get(&self, id: TransferId) -> Result<TransferSummary> {
        self.ledger.get(id)
    }
    async fn send(&self, to: String, paths: Vec<PathBuf>) -> Result<TransferId> {
        let settings = self.settings.lock().unwrap().clone();
        let into = settings.expect("told before anything else").download_dir;
        let id = TransferId::random();
        let first = paths.first().and_then(|p| p.file_name());
        let name = first.unwrap_or_default().to_string_lossy();
        let size = std::fs::metadata(&paths[0])?.len();
        let files = vec![ledger::file(0, &name, size, None)];
        let to = to.trim_start_matches("echo://");
        let resend = (to.to_string(), paths.clone());
        let _ = self.ledger.sending(id, to, None, files, resend);
        let copied = blocking(move || copy(paths, into)).await?;
        let status = match copied {
            Ok(_) => Status::Completed,
            Err(e) => Status::Failed {
                reason: e.to_string(),
            },
        };
        self.ledger.finish(id, status);
        Ok(id)
    }
    async fn accept(&self, _: TransferId, _: Option<PathBuf>) -> Result<()> {
        Err(IpcError::Protocol("nothing comes in".into()))
    }
    async fn reject(&self, _: TransferId) -> Result<()> {
        Err(IpcError::Protocol("nothing comes in".into()))
    }
    async fn cancel(&self, id: TransferId) -> Result<()> {
        self.ledger.cancel(id)
    }
    async fn remove(&self, id: TransferId) -> Result<()> {
        self.ledger.remove(id)
    }
}

#[async_trait::async_trait]
impl Guest for Echo {
    fn configure(&self, settings: ModuleSettings) {
        *self.settings.lock().unwrap() = Some(settings);
    }

    async fn view(&self) -> View {
        let button = |id: &str| Action {
            id: id.into(),
            title: id.into(),
            ..Action::default()
        };
        View {
            note: Some(format!("{} runs", self.runs)),
            actions: ["exit", "hang", "look", "ask"].map(button).into(),
            ..View::default()
        }
    }

    async fn act(&self, act: Act) -> Result<()> {
        let text = act.text.unwrap_or_default();
        match act.action.as_str() {
            "exit" => std::process::exit(3),
            #[allow(clippy::empty_loop)]
            "hang" => loop {},
            // What it can see and reach, for the tests.
            "look" => {
                std::fs::metadata(&text)?;
                Ok(())
            }
            "reach" => {
                let connect = tokio::net::TcpStream::connect::<std::net::SocketAddr>(
                    text.parse().map_err(std::io::Error::other)?,
                );
                connect.await?;
                Ok(())
            }
            "ask" => {
                let fileshare = self.fileshare.get();
                let fileshare = fileshare.ok_or(IpcError::Closed)?;
                let asked = fileshare.call_ext(text.leak(), serde_json::Value::Null);
                asked.await.map(drop)
            }
            other => Err(IpcError::InvalidParams(format!("no {other}"))),
        }
    }

    fn discovery(&self) -> Option<&dyn Discovery> {
        Some(&self.published)
    }

    async fn call(&self, method: &str, params: serde_json::Value) -> Result<serde_json::Value> {
        match method {
            "seal" => Ok(serde_json::to_value(sealed(params.as_str().unwrap_or("")))?),
            other => Err(IpcError::InvalidParams(format!("no {other}"))),
        }
    }

    /// The other end says what it was called, then repeats what it hears.
    async fn dial(&self, to: &str) -> Result<Link> {
        let (ours, theirs) = tokio::io::duplex(1 << 16);
        let remote = to.to_string();
        let fileshare = self.fileshare.get().cloned().ok_or(IpcError::Closed)?;
        let info = |from: String| LinkInfo {
            transport: "echo".into(),
            remote: from,
            relayed: true,
            via: None,
        };
        let other = Link {
            io: Box::new(theirs),
            info: info("me".into()),
        };
        tokio::spawn(async move {
            let _ = fileshare_module::hand_over(&*fileshare, "echo", "me", other).await;
        });
        Ok(Link {
            io: Box::new(ours),
            info: info(remote),
        })
    }
}

async fn work(echo: Arc<Echo>, mut stop: watch::Receiver<bool>) {
    let known = async {
        let fileshare = fileshare_module::fileshare().await?;
        let at = serde_json::json!({ "id": "echo", "at": ["me"] });
        fileshare.call_ext(REACHABLE, at).await?;
        let _ = echo.fileshare.set(Arc::new(fileshare));
        Ok::<_, IpcError>(())
    };
    tokio::select! {
        known = known => if let Err(e) = known {
            eprintln!("no FileShare: {e}");
        },
        _ = stop.wait_for(|s| *s) => return,
    }
    let _ = stop.wait_for(|s| *s).await;
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    echo().await
}

pub async fn echo() -> Result<()> {
    let count = data().join("runs");
    let before = std::fs::read_to_string(&count).unwrap_or_default();
    let runs = before.parse().unwrap_or(0) + 1;
    if let Err(e) = std::fs::write(&count, runs.to_string()) {
        eprintln!("can't count: {e}");
    }
    let echo = Echo {
        ledger: Ledger::new("echo://"),
        settings: Mutex::default(),
        runs,
        fileshare: OnceLock::new(),
        published: Published::default(),
    };
    run(Arc::new(echo), work).await
}
