//! A small module that does a little of everything. It "sends" files by
//! copying them into the folder for received ones, connects FileShare devices
//! to themselves, finds the one it runs on, signs texts that are sent and
//! received, scrambles them on their way, and has methods of its own.
//! FileShare's tests run it, as WebAssembly
//! (`crates/fileshare-daemon/tests/modules`) and compiled in.

use fileshare_module::{
    blocking, data,
    ipc::{
        ledger::{self, Ledger},
        module::REACHABLE,
        Backend, IpcError, Result, TransferBridge,
    },
    open, run, run_program, Act, Action, Call, Guest, ModuleSettings, Open, Stream, View,
};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::watch,
};

// What a module needs of FileShare's own types.
use fileshare_module::core::{
    discovery::{Discovery, SignedPeerRecord},
    engine::{
        change::{About, Changer, Does, Piece},
        Event, TransferSummary,
    },
    manifest::{Hash, SourceFile, TransferId},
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
    signs: Arc<Signs>,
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

/// Changes files between FileShare devices.
#[derive(Default)]
struct Signs {
    /// Chunks it has seen, which aren't sent again.
    kept: Mutex<HashMap<Hash, Vec<u8>>>,
}

type Done<T> = fileshare_module::core::Result<T>;

fn scrambled(data: &[u8]) -> Vec<u8> {
    data.iter().map(|b| b ^ 0x55).collect()
}

#[async_trait::async_trait]
impl Changer for Signs {
    fn name(&self) -> &str {
        "echo"
    }
    // What `module.json` says counts.
    fn does(&self) -> Does {
        Does::default()
    }
    fn says(&self) -> String {
        "0x55".into()
    }
    fn order(&self) -> i32 {
        10
    }
    async fn before(&self, _: &About, files: Vec<SourceFile>, out: &Path) -> Done<Vec<SourceFile>> {
        let sign = |mut f: SourceFile| {
            if f.rel.ends_with(".txt") {
                let text = std::fs::read_to_string(&f.path)?;
                f.path = out.join(f.rel.replace('/', "-"));
                std::fs::write(&f.path, text + ", sent")?;
            }
            Ok(f)
        };
        files.into_iter().map(sign).collect()
    }
    async fn after(&self, _: &About, files: Vec<PathBuf>, _: &Path) -> Done<Vec<PathBuf>> {
        for f in files
            .iter()
            .filter(|f| f.extension() == Some("txt".as_ref()))
        {
            let text = std::fs::read_to_string(f)?;
            std::fs::write(f, text + ", received")?;
        }
        Ok(files)
    }
    async fn begin(&self, about: &About) -> Done<bool> {
        Ok(about.theirs.as_deref() == Some("0x55"))
    }
    async fn pack(&self, _: &Piece, data: &[u8]) -> Done<Option<Vec<u8>>> {
        Ok(Some(scrambled(data)))
    }
    async fn unpack(&self, _: &Piece, data: &[u8]) -> Done<Vec<u8>> {
        Ok(scrambled(data))
    }
    async fn find(&self, chunks: &[Hash]) -> Done<Vec<bool>> {
        let kept = self.kept.lock().unwrap();
        Ok(chunks.iter().map(|c| kept.contains_key(c)).collect())
    }
    async fn read(&self, chunk: &Hash) -> Done<Option<Vec<u8>>> {
        Ok(self.kept.lock().unwrap().get(chunk).cloned())
    }
    async fn stored(&self, file: &Path, chunks: &[(u64, u32, Hash)]) -> Done<()> {
        let data = std::fs::read(file)?;
        let mut kept = self.kept.lock().unwrap();
        for &(at, len, hash) in chunks {
            kept.insert(hash, data[at as usize..][..len as usize].to_vec());
        }
        Ok(())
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

    async fn call_from(&self, call: Call) -> Result<serde_json::Value> {
        let text = call.params.as_str().unwrap_or("");
        match call.method.as_str() {
            "seal" => Ok(serde_json::to_value(sealed(text))?),
            "who" => Ok(call.from.into()),
            "run" => {
                let ran = run_program(text, &[], b"hello").await?;
                Ok(String::from_utf8_lossy(&ran.out).into())
            }
            // Of another module: who it says we are, and what it says when
            // we talk to it.
            "meet" => {
                let fileshare = self.fileshare.get().ok_or(IpcError::Closed)?;
                let ask = serde_json::json!({ "id": text, "method": "who" });
                let who = fileshare.call_ext("module.call", ask).await?;
                let talk = Open::Module {
                    id: text.into(),
                    call: Call {
                        method: "shout".into(),
                        params: serde_json::Value::Null,
                        from: None,
                    },
                };
                let mut there = open(&talk).await?;
                there.write_all(b"hello").await?;
                there.shutdown().await?;
                let mut said = String::new();
                there.read_to_string(&mut said).await?;
                Ok(serde_json::json!([who, said]))
            }
            other => Err(IpcError::InvalidParams(format!("no {other}"))),
        }
    }

    async fn stream(&self, call: Call, mut stream: Stream) -> Result<()> {
        if call.method != "shout" {
            return Err(IpcError::InvalidParams(format!("no {}", call.method)));
        }
        let mut heard = String::new();
        stream.read_to_string(&mut heard).await?;
        stream.write_all(heard.to_uppercase().as_bytes()).await?;
        stream.shutdown().await?;
        Ok(())
    }

    fn changer(&self) -> Option<Arc<dyn Changer>> {
        Some(self.signs.clone())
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
        let fileshare = Arc::new(fileshare_module::fileshare().await?);
        let _ = echo.fileshare.set(fileshare.clone());
        let at = serde_json::json!({ "id": "echo", "at": ["me"] });
        fileshare.call_ext(REACHABLE, at).await?;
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
        signs: Arc::default(),
    };
    run(Arc::new(echo), work).await
}
