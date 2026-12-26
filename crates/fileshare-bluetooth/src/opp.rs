//! Bluetooth file transfer with any device (OBEX Object Push), shown and
//! controlled like FileShare's own transfers (a [`TransferBridge`]). What
//! else the module shows and does is in `module.rs`.
//!
//! Sending: one OBEX session per transfer, one object per file. Receiving:
//! the first object of a session is an offer the user accepts or declines;
//! once accepted, the rest of that session's objects join the same transfer.
//! Bluetooth has no authentication beyond pairing, so incoming files are
//! never accepted without the user saying so.

use crate::{
    ble::BleDiscovery,
    module::Looked,
    obex::{self, Client, ObexError, Server},
    Device, Radio,
};
use async_trait::async_trait;
use fileshare_core::{
    engine::{place, Event, FileSummary, TransferSummary},
    manifest::{collect_sources, storable, SourceFile, TransferId},
    store::Status,
};
use fileshare_ipc::{
    ledger::{self, cancelled},
    Decision, IpcError, Ledger, Result, TransferBridge,
};
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::{BufReader, BufWriter},
    sync::{broadcast, mpsc, watch},
};

/// How long an incoming offer waits for an answer before it is declined.
/// Senders give up after a minute or two.
const ANSWER_WITHIN: Duration = Duration::from_secs(100);
pub(crate) const SCHEME: &str = "bluetooth://";
/// The folder next to received files where they are until they're whole.
const HALF: &str = ".fileshare-bluetooth";

/// What the daemon's configuration says, read whenever it matters.
#[derive(Clone, Debug)]
pub struct Settings {
    /// Take files other devices send over Bluetooth (as offers).
    pub receive: bool,
    /// Be visible to, and look for, FileShare devices over Bluetooth LE.
    pub discover: bool,
    /// Where accepted files go unless the user picks another folder.
    pub download_dir: PathBuf,
}

/// What the user can switch in [`Settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Switch {
    Receive,
    Discover,
}

/// What a sender has for us, once the user has said yes.
struct Session {
    id: TransferId,
    dir: PathBuf,
    /// Changes when the user has had enough.
    stop: watch::Receiver<bool>,
}

/// Resolves when the user stops the session, if there is one.
async fn stopped(session: &mut Option<Session>) {
    match session {
        Some(s) => {
            let _ = s.stop.wait_for(|stop| *stop).await;
        }
        None => std::future::pending().await,
    }
}

pub struct Bluetooth {
    /// Ourselves, for work that outlives a call through `&self`.
    me: std::sync::Weak<Bluetooth>,
    pub(crate) radio: Option<Arc<dyn Radio>>,
    pub(crate) ble: Option<Arc<BleDiscovery>>,
    pub(crate) settings: Box<dyn Fn() -> Settings + Send + Sync>,
    pub(crate) set: Box<dyn Fn(Switch, bool) -> Result<()> + Send + Sync>,
    pub(crate) ledger: Ledger,
    pub(crate) looked: Mutex<Looked>,
    /// Why receiving is off although it should be on.
    problem: Mutex<Option<String>>,
    receiving: Mutex<bool>,
    /// Devices take one transfer at a time: whose turn it is, by address.
    turns: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

impl Bluetooth {
    /// `radio` and `ble` are what this platform has; `set` changes `settings`.
    pub fn new(
        radio: Option<Arc<dyn Radio>>,
        ble: Option<Arc<BleDiscovery>>,
        settings: impl Fn() -> Settings + Send + Sync + 'static,
        set: impl Fn(Switch, bool) -> Result<()> + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new_cyclic(|me| Self {
            me: me.clone(),
            radio,
            ble,
            settings: Box::new(settings),
            set: Box::new(set),
            ledger: Ledger::new(SCHEME),
            looked: Mutex::default(),
            problem: Mutex::new(None),
            receiving: Mutex::new(false),
            turns: Mutex::default(),
        })
    }

    /// Whether incoming files are being taken, and if not although they
    /// should be, why.
    pub fn receiving(&self) -> (bool, Option<String>) {
        (
            *self.receiving.lock().unwrap(),
            self.problem.lock().unwrap().clone(),
        )
    }

    /// Take incoming connections while the settings say so, until `shut`.
    pub async fn run(self: Arc<Self>, mut shut: watch::Receiver<bool>) {
        let Some(radio) = &self.radio else { return };
        // Of transfers that were cut short.
        let half = (self.settings)().download_dir.join(HALF);
        let _ = tokio::fs::remove_dir_all(half).await;
        let (tx, mut rx) = mpsc::channel(8);
        let mut listening = None;
        let mut service = None;
        let mut tick = tokio::time::interval(Duration::from_secs(3));
        loop {
            tokio::select! {
                _ = shut.changed() => break,
                Some(incoming) = rx.recv() => {
                    let me = self.clone();
                    tokio::spawn(async move { me.serve(incoming).await });
                }
                _ = tick.tick() => {
                    let want = (self.settings)().receive;
                    let now = radio.service().await;
                    if now != service {
                        (service, listening) = (now, None);
                    }
                    if want && listening.is_none() {
                        match radio.listen(tx.clone()).await {
                            Ok(guard) => {
                                listening = Some(guard);
                                *self.problem.lock().unwrap() = None;
                                tracing::info!("taking files sent over Bluetooth");
                            }
                            Err(e) => {
                                let msg = e.to_string();
                                let mut problem = self.problem.lock().unwrap();
                                if problem.as_deref() != Some(&msg) {
                                    tracing::warn!(error = %msg, "can't take files over Bluetooth");
                                }
                                *problem = Some(msg);
                            }
                        }
                    } else if !want {
                        listening = None;
                        *self.problem.lock().unwrap() = None;
                    }
                    *self.receiving.lock().unwrap() = listening.is_some();
                }
            }
        }
        *self.receiving.lock().unwrap() = false;
    }

    // ---- receiving ----------------------------------------------------------

    async fn serve(self: Arc<Self>, incoming: crate::Incoming) {
        tracing::info!(address = %incoming.address, "Bluetooth file transfer connection");
        let mut server = Server::new(incoming.link);
        let (address, name) = (incoming.address, incoming.name);
        let mut session = None;
        let end = self
            .take(&address, name.as_deref(), &mut server, &mut session)
            .await;
        let Some(Session { id, stop, .. }) = session else {
            return;
        };
        let (status, code) = match end {
            Ok(()) => {
                if !server.said_bye {
                    let message = "The connection ended. If there were more files, they have to be sent again.";
                    self.ledger.emit(Event::Warning {
                        id: Some(id),
                        peer: None,
                        message: message.into(),
                    });
                }
                return self.ledger.finish(id, Status::Completed);
            }
            Err(_) if *stop.borrow() => (cancelled(), obex::code::FORBIDDEN),
            Err(reason) => (Status::Failed { reason }, obex::code::INTERNAL_ERROR),
        };
        self.ledger.finish(id, status);
        // Tell the sender, if they still listen.
        let _ = tokio::time::timeout(Duration::from_secs(5), server.refuse(code)).await;
    }

    /// Take what the sender has until they're done. `session` is set once the
    /// user has accepted it.
    async fn take(
        &self,
        address: &str,
        name: Option<&str>,
        server: &mut Server<crate::BoxLink>,
        session: &mut Option<Session>,
    ) -> std::result::Result<(), String> {
        let mut declined = false;
        loop {
            let offer = tokio::select! {
                biased;
                _ = stopped(session) => return Err("Cancelled".into()),
                offer = server.next() => offer.map_err(|e| e.to_string())?,
            };
            let Some(offer) = offer else { return Ok(()) };
            if declined {
                let _ = server.refuse(obex::code::FORBIDDEN).await;
                continue;
            }
            let file_name = safe_name(&offer.name, offer.mime.as_deref());
            let first = file(0, &file_name, offer.length.unwrap_or(0));
            let index = match session {
                Some(s) => self.add_file(s.id, first),
                None => {
                    *session = self.ask(address, name, server, first).await?;
                    declined = session.is_none();
                    0
                }
            };
            if let Some(session) = session {
                let path = self.save(session, index, server, &file_name).await?;
                let _ = server.finish(true).await;
                let id = session.id;
                self.ledger.emit(Event::FileCompleted { id, index, path });
            }
        }
    }

    /// Ask the user about a session's first file. Unless they accept it, the
    /// transfer is over when this returns, and so is the connection if the
    /// sender took it back.
    async fn ask(
        &self,
        address: &str,
        name: Option<&str>,
        server: &mut Server<crate::BoxLink>,
        first: FileSummary,
    ) -> std::result::Result<Option<Session>, String> {
        let (id, answer) = self.ledger.offer(address, name, None, vec![first]);
        let rejected = |reason: &str| Status::Rejected {
            reason: reason.into(),
        };
        let no = tokio::select! {
            biased;
            answer = tokio::time::timeout(ANSWER_WITHIN, answer) => match answer {
                Ok(Ok(Decision::Accept(dest))) => {
                    let dir = dest.unwrap_or_else(|| (self.settings)().download_dir);
                    if let Some(stop) = self.ledger.accepted(id, dir.clone()) {
                        return Ok(Some(Session { id, dir, stop }));
                    }
                    cancelled()
                }
                Ok(_) => rejected("Declined"),
                Err(_) => rejected("Not answered in time"),
            },
            _ = server.withdrawn() => {
                let reason = "taken back".to_string();
                let status = Status::Cancelled {
                    by_local: false,
                    reason: reason.clone(),
                };
                self.ledger.finish(id, status);
                let _ = server.refuse(obex::code::FORBIDDEN).await;
                return Err(reason);
            }
        };
        self.ledger.finish(id, no);
        let _ = server.refuse(obex::code::FORBIDDEN).await;
        Ok(None)
    }

    /// Another object in an accepted session: one more file.
    fn add_file(&self, id: TransferId, mut f: FileSummary) -> u32 {
        let mut index = 0;
        self.ledger.update(id, |s| {
            index = s.files.len() as u32;
            f.index = index;
            f.accepted = true;
            s.bytes_total += f.size;
            s.files.push(f);
        });
        index
    }

    /// Receive the pending object into a file of its own, then give it its
    /// name, never overwriting anything.
    async fn save(
        &self,
        session: &mut Session,
        index: u32,
        server: &mut Server<crate::BoxLink>,
        file_name: &str,
    ) -> std::result::Result<PathBuf, String> {
        let (id, dir) = (session.id, session.dir.clone());
        let half = dir.join(HALF);
        let staging = half.join(format!("{id}-{index}"));
        let out = loop {
            tokio::fs::create_dir_all(&half)
                .await
                .map_err(|e| format!("Can't create {}: {e}", dir.display()))?;
            match tokio::fs::File::create_new(&staging).await {
                // It was just deleted, as nothing else was in it.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                out => break out,
            }
        };
        let out = out.map_err(|e| format!("Can't save into {}: {e}", dir.display()))?;
        let mut out = BufWriter::new(out);
        let base = self.ledger.get(id).map_or(0, |s| s.bytes_done);
        let mut last = Instant::now();
        let progress = |n| self.ledger.progress(id, base + n, &mut last, false);
        let result = async {
            let size = tokio::select! {
                biased;
                _ = session.stop.wait_for(|stop| *stop) => return Err("Cancelled".to_string()),
                got = server.receive(&mut out, u64::MAX, progress) => {
                    got.map_err(|e| e.to_string())?
                }
            };
            out.get_ref().sync_all().await.map_err(|e| e.to_string())?;
            drop(out);
            if *session.stop.borrow() {
                return Err("Cancelled".into());
            }
            let (from, to) = (staging.clone(), dir.join(file_name));
            let placed = tokio::task::spawn_blocking(move || place(&from, &to));
            let path = placed.await.map_err(|e| e.to_string())?;
            Ok::<_, String>((path.map_err(|e| e.to_string())?, size))
        }
        .await;
        if result.is_err() {
            let _ = tokio::fs::remove_file(&staging).await;
        }
        // Unless another one is in there.
        let _ = tokio::fs::remove_dir(&half).await;
        let (path, size) = result?;
        self.ledger.update(id, |s| {
            if let Some(f) = s.files.get_mut(index as usize) {
                f.size = size;
                f.bytes_done = size;
                f.complete = true;
                f.destination = Some(path.clone());
            }
            // Senders needn't say beforehand how much there is.
            s.bytes_total = s.files.iter().map(|f| f.size).sum();
        });
        self.ledger.progress(id, base + size, &mut last, true);
        Ok(path)
    }

    // ---- sending ------------------------------------------------------------

    fn start_send(
        self: &Arc<Self>,
        id: TransferId,
        address: String,
        paths: Vec<PathBuf>,
        (sources, files): (Vec<SourceFile>, Vec<FileSummary>),
    ) {
        let name = self.ledger.known_name(&address);
        let again = (address.clone(), paths);
        let stop = self
            .ledger
            .sending(id, &address, name.as_deref(), files, again);
        let me = self.clone();
        tokio::spawn(async move { me.push(id, address, sources, stop).await });
    }

    async fn push(
        self: Arc<Self>,
        id: TransferId,
        address: String,
        sources: Vec<SourceFile>,
        mut stop: watch::Receiver<bool>,
    ) {
        let work = async {
            let radio = self.radio.as_ref().ok_or_else(|| {
                let no = "Files can't be sent over Bluetooth from here.";
                ObexError::Io(std::io::Error::other(no))
            })?;
            let turn = {
                let mut turns = self.turns.lock().unwrap();
                turns.entry(address.clone()).or_default().clone()
            };
            let _turn = turn.lock().await;
            let link = radio.connect(&address).await.map_err(|e| {
                ObexError::Io(std::io::Error::other(format!("Couldn't connect: {e}")))
            })?;
            let mut client = Client::connect(link).await?;
            let mut base = 0u64;
            let mut last = Instant::now();
            for (index, src) in sources.iter().enumerate() {
                let f = tokio::fs::File::open(&src.path).await?;
                let len = f.metadata().await?.len();
                let name = base_name(&src.rel);
                client
                    .put(&name, mime_for(&name), len, BufReader::new(f), |n| {
                        if n == 0 && index == 0 {
                            self.ledger.update(id, |s| s.status = Status::Active);
                        }
                        self.ledger.progress(id, base + n, &mut last, false);
                    })
                    .await?;
                base += len;
                self.ledger.update(id, |s| {
                    if let Some(f) = s.files.get_mut(index) {
                        f.bytes_done = len;
                        f.complete = true;
                    }
                });
                self.ledger.progress(id, base, &mut last, true);
            }
            client.disconnect().await;
            Ok::<_, ObexError>(())
        };
        let status = tokio::select! {
            r = work => match r {
                Ok(()) => Status::Completed,
                Err(e) if e.declined() => Status::Rejected { reason: e.to_string() },
                Err(e) => Status::Failed { reason: e.to_string() },
            },
            _ = stop.changed() => cancelled(),
        };
        self.ledger.finish(id, status);
    }

    /// Remember device names from a listing, so transfers to them show it.
    pub(crate) fn learn_names(&self, devices: &[Device]) {
        self.ledger.learn_names(|address| {
            let d = devices
                .iter()
                .find(|d| d.address.eq_ignore_ascii_case(address))?;
            d.name.clone()
        });
    }
}

#[async_trait]
impl TransferBridge for Bluetooth {
    fn name(&self) -> &'static str {
        "Bluetooth"
    }

    fn handles(&self, to: &str) -> bool {
        to.to_ascii_lowercase().starts_with(SCHEME)
    }

    fn owns(&self, id: TransferId) -> bool {
        self.ledger.owns(id)
    }

    fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.ledger.subscribe()
    }

    async fn list(&self) -> Result<Vec<TransferSummary>> {
        Ok(self.ledger.list())
    }

    async fn get(&self, id: TransferId) -> Result<TransferSummary> {
        self.ledger.get(id)
    }

    async fn send(&self, to: String, paths: Vec<PathBuf>) -> Result<TransferId> {
        #[cfg(target_os = "android")]
        if to == crate::module::SYSTEM_SHARE {
            return self.share(paths).await;
        }
        let address = parse_target(&to)?;
        let id = TransferId::random();
        let found = listed(&paths)?;
        self.me()?.start_send(id, address, paths, found);
        Ok(id)
    }

    async fn accept(&self, id: TransferId, dest: Option<PathBuf>) -> Result<()> {
        self.ledger.decide(id, Decision::Accept(dest))
    }

    async fn reject(&self, id: TransferId) -> Result<()> {
        self.ledger.decide(id, Decision::Reject)
    }

    async fn cancel(&self, id: TransferId) -> Result<()> {
        self.ledger.cancel(id)
    }

    async fn remove(&self, id: TransferId) -> Result<()> {
        self.ledger.remove(id)
    }

    async fn retry(&self, id: TransferId) -> Result<()> {
        let me = self.me()?;
        // If they aren't there now, they may be the next time.
        let found = listed(&self.ledger.resend(id)?.1)?;
        let (address, paths) = self.ledger.take_resend(id)?;
        me.start_send(id, address, paths, found);
        Ok(())
    }
}

impl Bluetooth {
    pub(crate) fn me(&self) -> Result<Arc<Self>> {
        self.me
            .upgrade()
            .ok_or_else(|| IpcError::Protocol("Bluetooth is shutting down.".into()))
    }
}

/// `bluetooth://AA:BB:CC:DD:EE:FF` → `AA:BB:CC:DD:EE:FF`.
pub fn parse_target(to: &str) -> Result<String> {
    let rest = to
        .trim()
        .get(SCHEME.len()..)
        .filter(|_| to.trim().to_ascii_lowercase().starts_with(SCHEME))
        .ok_or_else(|| IpcError::InvalidParams(format!("not a Bluetooth address: {to:?}")))?;
    let address = rest.trim_end_matches('/').to_ascii_uppercase();
    let ok = address.len() == 17
        && address.split(':').count() == 6
        && address
            .split(':')
            .all(|b| b.len() == 2 && b.chars().all(|c| c.is_ascii_hexdigit()));
    if !ok {
        return Err(IpcError::InvalidParams(format!(
            "not a Bluetooth address: {to:?}"
        )));
    }
    Ok(address)
}

/// The files in `paths`, and how a transfer lists them.
pub(crate) fn listed(paths: &[PathBuf]) -> Result<(Vec<SourceFile>, Vec<FileSummary>)> {
    let sources = collect_sources(paths).map_err(|e| IpcError::Protocol(e.to_string()))?;
    if sources.is_empty() {
        return Err(IpcError::InvalidParams("nothing to send".into()));
    }
    let mut files = Vec::new();
    for (i, src) in sources.iter().enumerate() {
        let size = std::fs::metadata(&src.path)
            .map_err(|e| IpcError::Protocol(format!("{}: {e}", src.path.display())))?
            .len();
        let mut f = file(i as u32, &base_name(&src.rel), size);
        f.destination = Some(src.path.clone());
        files.push(f);
    }
    Ok((sources, files))
}

fn file(index: u32, name: &str, size: u64) -> FileSummary {
    ledger::file(index, name, size, mime_for(name))
}

fn base_name(rel: &str) -> String {
    rel.rsplit('/').next().unwrap_or(rel).to_string()
}

/// A safe file name from what the sender called it: no folders, not hidden,
/// nothing a file system would choke on, and something when it gave nothing.
fn safe_name(name: &str, mime: Option<&str>) -> String {
    let last = name.rsplit(['/', '\\']).next().unwrap_or("");
    let last = last.trim_start_matches(|c: char| c == '.' || c.is_whitespace());
    let last = last.trim_end_matches(|c: char| c == '.' || c.is_whitespace());
    if !last.is_empty() {
        return storable(last);
    }
    let ext = mime.and_then(extension_for).unwrap_or("bin");
    format!("Bluetooth file.{ext}")
}

/// Media types by extension. Phones turn down objects of types they don't
/// know, and many don't look at the content, so this is what lets them
/// take a file at all.
const TYPES: &[(&str, &str)] = &[
    ("jpg", "image/jpeg"),
    ("jpeg", "image/jpeg"),
    ("png", "image/png"),
    ("gif", "image/gif"),
    ("webp", "image/webp"),
    ("heic", "image/heic"),
    ("bmp", "image/bmp"),
    ("mp4", "video/mp4"),
    ("mov", "video/quicktime"),
    ("mkv", "video/x-matroska"),
    ("webm", "video/webm"),
    ("3gp", "video/3gpp"),
    ("mp3", "audio/mpeg"),
    ("m4a", "audio/mp4"),
    ("ogg", "audio/ogg"),
    ("opus", "audio/ogg"),
    ("wav", "audio/x-wav"),
    ("flac", "audio/flac"),
    ("txt", "text/plain"),
    ("html", "text/html"),
    ("xml", "text/xml"),
    ("csv", "text/csv"),
    ("vcf", "text/x-vcard"),
    ("ics", "text/calendar"),
    ("pdf", "application/pdf"),
    ("zip", "application/zip"),
    ("epub", "application/epub+zip"),
    ("apk", "application/vnd.android.package-archive"),
    ("doc", "application/msword"),
    ("xls", "application/vnd.ms-excel"),
    ("ppt", "application/vnd.ms-powerpoint"),
    (
        "docx",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ),
    (
        "xlsx",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ),
    (
        "pptx",
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    ),
    ("odt", "application/vnd.oasis.opendocument.text"),
];

pub fn mime_for(name: &str) -> Option<&'static str> {
    let ext = name.rsplit_once('.')?.1.to_ascii_lowercase();
    TYPES.iter().find(|(e, _)| *e == ext).map(|(_, m)| *m)
}

fn extension_for(mime: &str) -> Option<&'static str> {
    TYPES
        .iter()
        .find(|(_, m)| m.eq_ignore_ascii_case(mime))
        .map(|(e, _)| *e)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BoxLink, Incoming, Listening};
    use std::{
        path::Path,
        pin::Pin,
        sync::atomic::{AtomicUsize, Ordering},
        task::{Context, Poll},
    };
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    /// Two devices joined by in-memory links: what one connects to, the
    /// other's listener takes.
    struct MemRadio {
        me: String,
        peer: Mutex<Option<mpsc::Sender<Incoming>>>,
        /// While its connection is open, as there can be one at a time.
        open: Arc<()>,
        /// How often the system's service was started, and who listens.
        started: AtomicUsize,
        listens: Mutex<Option<mpsc::Sender<Incoming>>>,
    }

    /// Our end of a connection.
    struct Ours(tokio::io::DuplexStream, #[allow(dead_code)] Arc<()>);

    impl AsyncRead for Ours {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for Ours {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, data)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    #[async_trait]
    impl Radio for MemRadio {
        async fn adapter(&self) -> std::io::Result<crate::Adapter> {
            Ok(crate::Adapter {
                name: Some(self.me.clone()),
                address: None,
                powered: true,
            })
        }
        async fn devices(&self, _scan: Option<Duration>) -> std::io::Result<Vec<Device>> {
            Ok(Vec::new())
        }
        async fn connect(&self, _address: &str) -> std::io::Result<BoxLink> {
            let tx = self
                .peer
                .lock()
                .unwrap()
                .clone()
                .ok_or_else(|| std::io::Error::other("nobody there"))?;
            if Arc::strong_count(&self.open) > 1 {
                return Err(std::io::Error::other("already connected"));
            }
            let (a, b) = tokio::io::duplex(8192);
            tx.send(Incoming {
                address: "11:22:33:44:55:66".into(),
                name: Some(self.me.clone()),
                link: Box::new(b),
            })
            .await
            .map_err(|_| std::io::Error::other("gone"))?;
            Ok(Box::new(Ours(a, self.open.clone())))
        }
        async fn service(&self) -> Option<String> {
            Some(self.started.load(Ordering::Relaxed).to_string())
        }
        async fn listen(&self, tx: mpsc::Sender<Incoming>) -> std::io::Result<Listening> {
            *self.listens.lock().unwrap() = Some(tx);
            Ok(Box::new(()))
        }
    }

    fn device(name: &str, dir: &Path) -> (Arc<Bluetooth>, Arc<MemRadio>) {
        let radio = Arc::new(MemRadio {
            me: name.into(),
            peer: Mutex::new(None),
            open: Arc::default(),
            started: AtomicUsize::new(0),
            listens: Mutex::default(),
        });
        let dir = dir.to_path_buf();
        let settings = move || Settings {
            receive: true,
            discover: false,
            download_dir: dir.clone(),
        };
        let bluetooth = Bluetooth::new(Some(radio.clone()), None, settings, |_, _| Ok(()));
        (bluetooth, radio)
    }

    /// Join `a`'s outgoing connections to `b`'s listener, and serve `b`.
    fn link(a: &MemRadio, b: &Arc<Bluetooth>) -> watch::Sender<bool> {
        let (tx, mut rx) = mpsc::channel::<Incoming>(4);
        *a.peer.lock().unwrap() = Some(tx);
        let (shut, mut shut_rx) = watch::channel(false);
        let b = b.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shut_rx.changed() => break,
                    Some(i) = rx.recv() => { tokio::spawn(b.clone().serve(i)); }
                }
            }
        });
        shut
    }

    async fn wait_for(
        events: &mut broadcast::Receiver<Event>,
        mut f: impl FnMut(&Event) -> bool,
    ) -> Event {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let ev = events.recv().await.unwrap();
                if f(&ev) {
                    return ev;
                }
            }
        })
        .await
        .expect("event")
    }

    fn done(ev: &Event) -> Option<&TransferSummary> {
        match ev {
            Event::TransferUpdated { transfer }
                if !matches!(
                    transfer.status,
                    Status::Offered | Status::AwaitingDecision | Status::Active
                ) =>
            {
                Some(transfer)
            }
            _ => None,
        }
    }

    #[tokio::test]
    async fn files_go_across_once_accepted() {
        let tmp = tempfile::tempdir().unwrap();
        let (src, inbox) = (tmp.path().join("src"), tmp.path().join("inbox"));
        std::fs::create_dir_all(src.join("folder")).unwrap();
        std::fs::write(src.join("a.txt"), b"hello").unwrap();
        let big: Vec<u8> = (0..300_000u32).map(|i| i as u8).collect();
        std::fs::write(src.join("folder/b.bin"), &big).unwrap();
        std::fs::create_dir_all(&inbox).unwrap();
        // Something already there is never overwritten.
        std::fs::write(inbox.join("a.txt"), b"old").unwrap();

        let (alice, alice_radio) = device("Alice", &tmp.path().join("unused"));
        let (bob, _) = device("Bob", &inbox);
        let _serving = link(&alice_radio, &bob);
        let mut bob_events = bob.subscribe();
        let mut alice_events = alice.subscribe();

        let id = alice
            .send(
                "bluetooth://aa:bb:cc:dd:ee:ff".into(),
                vec![src.join("a.txt"), src.join("folder")],
            )
            .await
            .unwrap();
        let offer = match wait_for(&mut bob_events, |e| {
            matches!(e, Event::OfferReceived { .. })
        })
        .await
        {
            Event::OfferReceived { transfer } => transfer,
            _ => unreachable!(),
        };
        assert_eq!(offer.peer_name.as_deref(), Some("Alice"));
        assert_eq!(offer.files[0].path, "a.txt");
        assert_eq!(offer.files[0].size, 5);
        // Through the app's backend, which sends the files it shows (all
        // of them): a choice a bridge can't make is refused, all is fine.
        let node = fileshare_core::engine::NodeBuilder::new(
            fileshare_core::Identity::generate(),
            fileshare_core::engine::NodeConfig::new(tmp.path().join("state"), inbox.clone()),
        )
        .transport(Arc::new(
            fileshare_core::transport::MemNetwork::new().transport("bob"),
        ))
        .start()
        .await
        .unwrap();
        let backend = fileshare_ipc::EmbeddedBackend::new(node).with_transfer_bridge(bob.clone());
        use fileshare_ipc::Backend;
        assert!(backend.accept(offer.id, Some(vec![7]), None).await.is_err());
        backend.accept(offer.id, Some(vec![0]), None).await.unwrap();

        let sent = wait_for(&mut alice_events, |e| done(e).is_some()).await;
        let sent = done(&sent).unwrap();
        assert_eq!(sent.id, id);
        assert!(
            matches!(sent.status, Status::Completed),
            "{:?}",
            sent.status
        );
        let got = wait_for(&mut bob_events, |e| done(e).is_some()).await;
        let got = done(&got).unwrap();
        assert!(matches!(got.status, Status::Completed), "{:?}", got.status);
        assert_eq!(got.files.len(), 2);
        assert_eq!(got.bytes_done, 5 + big.len() as u64);
        assert_eq!(std::fs::read(inbox.join("a (1).txt")).unwrap(), b"hello");
        assert_eq!(std::fs::read(inbox.join("a.txt")).unwrap(), b"old");
        assert_eq!(std::fs::read(inbox.join("b.bin")).unwrap(), big);
        // No staging files left behind.
        let names: Vec<_> = std::fs::read_dir(&inbox)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert!(names.iter().all(|n| !n.starts_with('.')), "{names:?}");
    }

    #[tokio::test]
    async fn declining_reaches_the_sender_and_nothing_is_saved() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("x.txt"), b"x").unwrap();
        let inbox = tmp.path().join("inbox");
        let (alice, alice_radio) = device("Alice", tmp.path());
        let (bob, _) = device("Bob", &inbox);
        let _serving = link(&alice_radio, &bob);
        let mut bob_events = bob.subscribe();
        let mut alice_events = alice.subscribe();
        alice
            .send(
                "bluetooth://AA:BB:CC:DD:EE:FF".into(),
                vec![tmp.path().join("x.txt")],
            )
            .await
            .unwrap();
        let offer = match wait_for(&mut bob_events, |e| {
            matches!(e, Event::OfferReceived { .. })
        })
        .await
        {
            Event::OfferReceived { transfer } => transfer,
            _ => unreachable!(),
        };
        bob.reject(offer.id).await.unwrap();
        let sent = wait_for(&mut alice_events, |e| done(e).is_some()).await;
        assert!(matches!(
            done(&sent).unwrap().status,
            Status::Rejected { .. }
        ));
        assert!(!inbox.exists() || std::fs::read_dir(&inbox).unwrap().next().is_none());
        // The sender can try again.
        alice.retry(done(&sent).unwrap().id).await.unwrap();
        wait_for(&mut bob_events, |e| {
            matches!(e, Event::OfferReceived { .. })
        })
        .await;
    }

    /// One more while the first is on its way, and one of a file that isn't
    /// there for a while.
    #[tokio::test]
    async fn each_waits_its_turn_and_can_be_tried_again() {
        let tmp = tempfile::tempdir().unwrap();
        let inbox = tmp.path().join("inbox");
        let path = |n: &str| tmp.path().join(n);
        for n in ["a", "b", "c"] {
            std::fs::write(path(n), n).unwrap();
        }
        let (alice, alice_radio) = device("Alice", tmp.path());
        let (bob, _) = device("Bob", &inbox);
        let mut bob_events = bob.subscribe();
        let to = || "bluetooth://AA:BB:CC:DD:EE:FF".to_string();
        let lost = alice.send(to(), vec![path("c")]).await.unwrap();
        let status = |id| alice.ledger.get(id).unwrap().status;
        while !status(lost).is_terminal() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(matches!(status(lost), Status::Failed { .. }));

        let _serving = link(&alice_radio, &bob);
        let mut sent = Vec::new();
        for n in ["a", "b"] {
            sent.push(alice.send(to(), vec![path(n)]).await.unwrap());
        }
        std::fs::rename(path("c"), path("away")).unwrap();
        assert!(alice.retry(lost).await.is_err());
        std::fs::rename(path("away"), path("c")).unwrap();
        alice.retry(lost).await.unwrap();
        sent.push(lost);
        for _ in 0..3 {
            let offered = |e: &Event| matches!(e, Event::OfferReceived { .. });
            let Event::OfferReceived { transfer } = wait_for(&mut bob_events, offered).await else {
                unreachable!()
            };
            bob.accept(transfer.id, None).await.unwrap();
        }
        while sent.iter().any(|id| !status(*id).is_terminal()) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        for id in sent {
            assert_eq!(status(id), Status::Completed);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn it_listens_to_the_service_there_is() {
        let tmp = tempfile::tempdir().unwrap();
        let half = tmp.path().join(HALF);
        std::fs::create_dir(&half).unwrap();
        std::fs::write(half.join("left"), "of a transfer cut short").unwrap();
        let (bob, radio) = device("Bob", tmp.path());
        let (_shut, shut) = watch::channel(false);
        tokio::spawn(bob.clone().run(shut));
        for _ in 0..3 {
            tokio::time::sleep(Duration::from_secs(4)).await;
            let listens = radio.listens.lock().unwrap().take();
            assert!(listens.is_some() && bob.receiving().0);
            tokio::time::sleep(Duration::from_secs(4)).await;
            assert!(radio.listens.lock().unwrap().is_none(), "once is enough");
            radio.started.fetch_add(1, Ordering::Relaxed);
        }
        assert!(!half.exists());
    }

    /// What can happen while a device sends us files.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Do {
        /// The start of a file: its name, without or with how long it is.
        Name,
        Sized,
        /// One more byte, and the last one. Without a name the file has none.
        More,
        Last,
        Abort,
        Bye,
        /// Something else a device can ask for.
        Other,
        /// The connection ends.
        Close,
        Yes,
        No,
        Cancel,
    }

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum End {
        Completed,
        Failed,
        Declined,
        Cancelled,
        TakenBack,
    }

    /// What should be so: only what the user said yes to is saved, each file
    /// as it was sent, whole. A no, or that they've had enough, counts at
    /// once. Both sides hear how it ends.
    #[derive(Clone, Default)]
    struct Ideal {
        /// The user's last word, once they were asked.
        asked: bool,
        said: Option<bool>,
        /// The file on its way, and how long it is if they said.
        file: Option<(Vec<u8>, Option<usize>)>,
        whole: bool,
        saved: Vec<Vec<u8>>,
        end: Option<End>,
        /// The connection is over.
        closed: bool,
        bytes: u8,
        /// They said that they're done.
        bye: bool,
    }

    /// The answer a sender gets: go on, no, or none yet.
    #[derive(Debug, PartialEq)]
    enum Hears {
        Fine,
        No,
        Nothing,
    }

    impl Ideal {
        fn waiting(&self) -> bool {
            self.asked && self.said.is_none() && self.end.is_none()
        }

        fn possible(&self) -> Vec<Do> {
            use Do::*;
            if self.waiting() {
                return vec![Yes, No, Cancel, Abort, Close];
            }
            let mut all = vec![Name, Sized, More, Last, Abort, Bye, Other, Close];
            if self.said == Some(true) {
                all.push(Cancel);
            }
            all
        }

        fn over(&mut self, end: End) {
            self.closed = true;
            self.file = None;
            if self.said == Some(true) {
                self.end = Some(end);
            }
        }

        /// Whether there's a file to go on with, or it has just been saved.
        fn go_on(&mut self) -> Hears {
            let (data, len) = self.file.clone().unwrap();
            let n = data.len();
            if len.is_some_and(|len| n > len || (self.whole && n != len)) {
                self.over(End::Failed);
                return Hears::No;
            }
            if self.whole {
                self.saved.push(data);
                (self.file, self.whole) = (None, false);
            }
            Hears::Fine
        }

        fn step(&mut self, step: Do) -> Hears {
            use Do::*;
            match step {
                Yes => {
                    self.said = Some(true);
                    self.go_on()
                }
                No | Cancel if self.waiting() => {
                    self.said = Some(false);
                    self.file = None;
                    self.end = Some(if step == No {
                        End::Declined
                    } else {
                        End::Cancelled
                    });
                    Hears::No
                }
                No => unreachable!(),
                Cancel => {
                    self.over(End::Cancelled);
                    Hears::No
                }
                Abort | Close if self.waiting() => {
                    self.end = Some(End::TakenBack);
                    self.said = Some(false);
                    self.file = None;
                    self.closed = true;
                    Hears::No
                }
                Name | Sized | More | Last => {
                    let had = self.file.is_some();
                    let (data, len) = self.file.get_or_insert_default();
                    if step == Sized {
                        *len = Some(2);
                    }
                    if matches!(step, More | Last) {
                        self.bytes += 1;
                        data.push(self.bytes);
                    }
                    self.whole = step == Last;
                    match self.said {
                        Some(true) => {}
                        Some(false) => {
                            self.file = None;
                            return Hears::No;
                        }
                        None => {
                            assert!(!had);
                            self.asked = true;
                            return Hears::Nothing;
                        }
                    }
                    // Said late, a length counts with the next byte.
                    match step {
                        Name | Sized => Hears::Fine,
                        _ => self.go_on(),
                    }
                }
                Abort | Other if self.file.is_none() => match step {
                    Abort => Hears::Fine,
                    _ => Hears::No,
                },
                Abort | Other | Bye | Close => {
                    self.bye = step == Bye;
                    let half = self.file.is_some();
                    self.over(if half { End::Failed } else { End::Completed });
                    match step {
                        Other => Hears::No,
                        _ => Hears::Fine,
                    }
                }
            }
        }
    }

    fn stories(so_far: Vec<Do>, ideal: Ideal, left: usize, all: &mut Vec<Vec<Do>>) {
        if left == 0 || ideal.closed {
            return all.push(so_far);
        }
        for step in ideal.possible() {
            let (mut story, mut ideal) = (so_far.clone(), ideal.clone());
            story.push(step);
            ideal.step(step);
            stories(story, ideal, left - 1, all);
        }
    }

    /// Every order of five things that can happen, and then the connection
    /// ends.
    #[test]
    fn only_what_the_user_took_is_saved_and_whole() {
        let mut all = Vec::new();
        stories(Vec::new(), Ideal::default(), 5, &mut all);
        let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
        std::thread::scope(|s| {
            for some in all.chunks(all.len().div_ceil(threads)) {
                s.spawn(move || {
                    let rt = tokio::runtime::Builder::new_current_thread();
                    let rt = { rt }.enable_all().build().unwrap();
                    let tmp = tempfile::tempdir().unwrap();
                    for (i, story) in some.iter().enumerate() {
                        let inbox = tmp.path().join(i.to_string());
                        rt.block_on(async {
                            let told = tell(story, &inbox);
                            let told = tokio::time::timeout(Duration::from_secs(20), told).await;
                            told.unwrap_or_else(|_| panic!("{story:?} hangs"));
                        });
                        let _ = std::fs::remove_dir_all(&inbox);
                    }
                });
            }
        });
    }

    async fn tell(story: &[Do], inbox: &Path) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (bob, _) = device("Bob", inbox);
        let mut events = bob.subscribe();
        let (sender, link) = tokio::io::duplex(1024);
        let serving = tokio::spawn(bob.clone().serve(Incoming {
            address: "11:22:33:44:55:66".into(),
            name: None,
            link: Box::new(link),
        }));
        let (mut sender, mut ideal, mut id) = (Some(sender), Ideal::default(), None);
        for step in story {
            let before = ideal.clone();
            let hears = ideal.step(*step);
            let byte = ideal.bytes;
            let packet: &[u8] = match step {
                Do::Name => &[0x02, 0, 10, 0x01, 0, 7, 0, b'a', 0, 0],
                Do::Sized => &[0x02, 0, 15, 0x01, 0, 7, 0, b'a', 0, 0, 0xc3, 0, 0, 0, 2],
                Do::More => &[0x02, 0, 7, 0x48, 0, 4, byte],
                Do::Last => &[0x82, 0, 7, 0x49, 0, 4, byte],
                Do::Abort => &[0xff, 0, 3],
                Do::Bye => &[0x81, 0, 3],
                Do::Other => &[0x03, 0, 3],
                Do::Close => {
                    sender = None;
                    break;
                }
                Do::Yes => {
                    bob.accept(id.unwrap(), None).await.unwrap();
                    &[]
                }
                Do::No => {
                    bob.reject(id.unwrap()).await.unwrap();
                    &[]
                }
                Do::Cancel => {
                    bob.cancel(id.unwrap()).await.unwrap();
                    &[]
                }
            };
            let link = sender.as_mut().unwrap();
            link.write_all(packet).await.unwrap();
            if hears == Hears::Nothing {
                match wait_for(&mut events, |e| matches!(e, Event::OfferReceived { .. })).await {
                    Event::OfferReceived { transfer } => id = Some(transfer.id),
                    _ => unreachable!(),
                }
                assert!(!before.asked, "{story:?}: asked again");
                continue;
            }
            let mut answer = [0; 3];
            link.read_exact(&mut answer)
                .await
                .unwrap_or_else(|e| panic!("{story:?}: {step:?}: {e}"));
            let fine = matches!(answer[0], obex::code::CONTINUE | obex::code::SUCCESS);
            assert_eq!(answer[1..], [0, 3]);
            assert_eq!(fine, hears == Hears::Fine, "{story:?}: {step:?}");
        }
        // What's over ends without the sender doing anything.
        if !ideal.closed {
            ideal.step(Do::Close);
            sender = None;
        }
        serving.await.unwrap();
        drop(sender);

        // There may have been more to come, and the user is told.
        let mut warned = false;
        while let Ok(e) = events.try_recv() {
            warned |= matches!(e, Event::Warning { .. });
        }
        let cut = ideal.end == Some(End::Completed) && !ideal.bye;
        assert_eq!(warned, cut, "{story:?}");
        let list = bob.list().await.unwrap();
        assert_eq!(list.len(), usize::from(ideal.asked), "{story:?}");
        let saved = std::fs::read_dir(inbox).into_iter().flatten();
        let mut saved: Vec<_> = saved
            .map(|f| std::fs::read(f.unwrap().path()).unwrap())
            .collect();
        saved.sort();
        assert_eq!(saved, ideal.saved, "{story:?}");
        let Some(t) = list.first() else { return };
        let end = match &t.status {
            Status::Completed => End::Completed,
            Status::Failed { .. } => End::Failed,
            Status::Rejected { .. } => End::Declined,
            Status::Cancelled { by_local: true, .. } => End::Cancelled,
            Status::Cancelled { .. } => End::TakenBack,
            other => panic!("{story:?}: still {other:?}"),
        };
        assert_eq!(Some(end), ideal.end, "{story:?}: {:?}", t.status);
        let shown = t.files.iter().filter(|f| f.complete);
        let shown: Vec<_> = shown
            .map(|f| std::fs::read(f.destination.as_ref().unwrap()).unwrap())
            .collect();
        assert_eq!(shown, ideal.saved, "{story:?}");
        if end == End::Completed {
            let sizes: u64 = t.files.iter().map(|f| f.size).sum();
            assert_eq!((t.bytes_done, t.bytes_total), (sizes, sizes), "{story:?}");
            assert_eq!(t.files.len(), shown.len(), "{story:?}");
        }
    }

    #[test]
    fn names_and_targets() {
        assert_eq!(safe_name("../../etc/passwd", None), "passwd");
        assert_eq!(safe_name("C:\\Users\\x\\photo.jpg", None), "photo.jpg");
        assert_eq!(safe_name("", Some("image/jpeg")), "Bluetooth file.jpg");
        assert_eq!(safe_name("..", None), "Bluetooth file.bin");
        assert_eq!(safe_name(".hidden", None), "hidden");
        assert_eq!(safe_name("CON.txt", Some("text/plain")), "_CON.txt");
        let long = safe_name(&("Отчёт ".repeat(60) + ".docx"), None);
        assert!(long.starts_with("Отчёт Отчёт") && long.ends_with(".docx"));
        assert_eq!(safe_name("a:b?.txt", None), "a_b_.txt");
        assert_eq!(
            parse_target("bluetooth://aa:bb:cc:dd:ee:0f").unwrap(),
            "AA:BB:CC:DD:EE:0F"
        );
        assert!(parse_target("bluetooth://aa:bb").is_err());
        assert!(parse_target("mail:someone").is_err());
        assert_eq!(mime_for("IMG_1.JPG"), Some("image/jpeg"));
        assert_eq!(mime_for("noext"), None);
    }
}
