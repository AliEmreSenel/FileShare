//! Bluetooth file transfer with any device (OBEX Object Push), shown and
//! controlled like FileShare's own transfers (a [`TransferBridge`]).
//!
//! Sending: one OBEX session per transfer, one object per file. Receiving:
//! the first object of a session is an offer the user accepts or declines;
//! once accepted, the rest of that session's objects join the same transfer.
//! Bluetooth has no authentication beyond pairing, so incoming files are
//! never accepted without the user saying so.

use crate::{
    obex::{self, Client, ObexError, Server},
    Device, Radio,
};
use async_trait::async_trait;
use fileshare_core::{
    engine::{Event, FileSummary, TransferSummary},
    manifest::{collect_sources, validate_rel_path, TransferId},
    store::{now_secs, FilePriority, Status},
    wire::Role,
    Identity, PeerId,
};
use fileshare_ipc::{IpcError, Result, TransferBridge};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncWriteExt, BufReader, BufWriter},
    sync::{broadcast, mpsc, oneshot, watch},
};

/// How long an incoming offer waits for an answer before it is declined.
/// Senders give up after a minute or two.
const ANSWER_WITHIN: Duration = Duration::from_secs(100);
/// Cap on an incoming object that doesn't say how large it is.
const UNSIZED_LIMIT: u64 = 4 << 30;
const PROGRESS_EVERY: Duration = Duration::from_millis(250);
const SCHEME: &str = "bluetooth://";

/// What the daemon's configuration says, read whenever it matters.
#[derive(Clone, Debug)]
pub struct Settings {
    /// Take files other devices send over Bluetooth (as offers).
    pub receive: bool,
    /// Where accepted files go unless the user picks another folder.
    pub download_dir: PathBuf,
}

enum Decision {
    Accept(Option<PathBuf>),
    Reject,
}

struct Entry {
    summary: TransferSummary,
    /// An incoming offer still waiting for the user.
    decide: Option<oneshot::Sender<Decision>>,
    /// Stops the work in flight.
    stop: Option<watch::Sender<bool>>,
    /// Sender: where to and what, to try again.
    resend: Option<(String, Vec<PathBuf>)>,
}

pub struct Opp {
    /// Ourselves, for work that outlives a call through `&self`.
    me: std::sync::Weak<Opp>,
    radio: Arc<dyn Radio>,
    settings: Box<dyn Fn() -> Settings + Send + Sync>,
    transfers: Mutex<HashMap<TransferId, Entry>>,
    events: broadcast::Sender<Event>,
    /// Why receiving is off although it should be on.
    problem: Mutex<Option<String>>,
    receiving: Mutex<bool>,
}

impl Opp {
    pub fn new(
        radio: Arc<dyn Radio>,
        settings: impl Fn() -> Settings + Send + Sync + 'static,
    ) -> Arc<Self> {
        let (events, _) = broadcast::channel(1024);
        Arc::new_cyclic(|me| Self {
            me: me.clone(),
            radio,
            settings: Box::new(settings),
            transfers: Mutex::new(HashMap::new()),
            events,
            problem: Mutex::new(None),
            receiving: Mutex::new(false),
        })
    }

    pub fn radio(&self) -> &Arc<dyn Radio> {
        &self.radio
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
        let (tx, mut rx) = mpsc::channel(8);
        let mut listening = None;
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
                    if want && listening.is_none() {
                        match self.radio.listen(tx.clone()).await {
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

    fn emit(&self, ev: Event) {
        let _ = self.events.send(ev);
    }

    /// Change a transfer and tell listeners.
    fn update(&self, id: TransferId, f: impl FnOnce(&mut TransferSummary)) {
        let summary = {
            let mut map = self.transfers.lock().unwrap();
            let Some(e) = map.get_mut(&id) else { return };
            f(&mut e.summary);
            e.summary.clone()
        };
        self.emit(Event::TransferUpdated { transfer: summary });
    }

    fn finish(&self, id: TransferId, status: Status) {
        if let Some(e) = self.transfers.lock().unwrap().get_mut(&id) {
            e.stop = None;
            e.decide = None;
        }
        self.update(id, |s| s.status = status);
    }

    /// Progress, at most a few times a second (and always at the end).
    fn progress(&self, id: TransferId, done: u64, last: &mut Instant, force: bool) {
        if !force && last.elapsed() < PROGRESS_EVERY {
            return;
        }
        *last = Instant::now();
        let total = {
            let mut map = self.transfers.lock().unwrap();
            let Some(e) = map.get_mut(&id) else { return };
            e.summary.bytes_done = done;
            e.summary.bytes_total = e.summary.bytes_total.max(done);
            e.summary.bytes_total
        };
        self.emit(Event::Progress {
            id,
            bytes_done: done,
            bytes_total: total,
        });
    }

    // ---- receiving ----------------------------------------------------------

    async fn serve(self: Arc<Self>, incoming: crate::Incoming) {
        let crate::Incoming {
            address,
            name,
            link,
        } = incoming;
        tracing::info!(%address, "Bluetooth file transfer connection");
        let mut server = Server::new(link);
        // The session's transfer, once its first object was answered.
        let mut session: Option<(TransferId, PathBuf, watch::Receiver<bool>)> = None;
        let mut declined = false;
        loop {
            let offer = match server.next().await {
                Ok(Some(o)) => o,
                Ok(None) => break,
                Err(e) => {
                    if let Some((id, ..)) = &session {
                        self.finish(
                            *id,
                            Status::Failed {
                                reason: e.to_string(),
                            },
                        );
                        return;
                    }
                    break;
                }
            };
            if declined {
                let _ = server.refuse(obex::code::FORBIDDEN).await;
                continue;
            }
            let file_name = safe_name(&offer.name, offer.mime.as_deref());
            let (id, dir, mut stop, index) = match &session {
                Some((id, dir, stop)) => {
                    let index = self.add_file(*id, &file_name, offer.length);
                    (*id, dir.clone(), stop.clone(), index)
                }
                None => {
                    let (id, rx) = self.offer(&address, name.as_deref(), &file_name, offer.length);
                    let answer = tokio::time::timeout(ANSWER_WITHIN, rx).await;
                    let dest = match answer {
                        Ok(Ok(Decision::Accept(dest))) => dest,
                        other => {
                            let reason = match other {
                                Err(_) => "Not answered in time",
                                _ => "Declined",
                            };
                            let _ = server.refuse(obex::code::FORBIDDEN).await;
                            self.finish(
                                id,
                                Status::Rejected {
                                    reason: reason.into(),
                                },
                            );
                            declined = true;
                            continue;
                        }
                    };
                    let dir = dest.unwrap_or_else(|| (self.settings)().download_dir);
                    let (stop_tx, stop_rx) = watch::channel(false);
                    if let Some(e) = self.transfers.lock().unwrap().get_mut(&id) {
                        e.stop = Some(stop_tx);
                    }
                    self.update(id, |s| {
                        s.status = Status::Active;
                        s.dest_dir = Some(dir.clone());
                    });
                    session = Some((id, dir.clone(), stop_rx.clone()));
                    (id, dir, stop_rx, 0)
                }
            };
            let limit = offer.length.unwrap_or(UNSIZED_LIMIT);
            let staging = dir.join(format!(".fileshare-{}-{index}.part", &id.to_string()[..8]));
            let saved = tokio::select! {
                r = self.save(id, index, &mut server, &staging, &file_name, limit) => r,
                _ = stop.changed() => {
                    let _ = tokio::fs::remove_file(&staging).await;
                    Err("Cancelled".to_string())
                }
            };
            match saved {
                Ok(path) => {
                    let _ = server.finish(true).await;
                    self.emit(Event::FileCompleted { id, index, path });
                }
                Err(reason) => {
                    let status = if *stop.borrow() {
                        Status::Cancelled {
                            by_local: true,
                            reason: "cancelled by user".into(),
                        }
                    } else {
                        Status::Failed { reason }
                    };
                    self.finish(id, status);
                    return;
                }
            }
        }
        if let Some((id, ..)) = session {
            self.finish(id, Status::Completed);
        }
    }

    /// A new incoming offer; the receiver resolves with the user's answer.
    fn offer(
        &self,
        address: &str,
        name: Option<&str>,
        file_name: &str,
        length: Option<u64>,
    ) -> (TransferId, oneshot::Receiver<Decision>) {
        let id = TransferId::random();
        let (tx, rx) = oneshot::channel();
        let summary = summary(
            id,
            Role::Receiver,
            address,
            name,
            Status::AwaitingDecision,
            vec![file(0, file_name, length.unwrap_or(0))],
        );
        self.transfers.lock().unwrap().insert(
            id,
            Entry {
                summary: summary.clone(),
                decide: Some(tx),
                stop: None,
                resend: None,
            },
        );
        self.emit(Event::OfferReceived { transfer: summary });
        (id, rx)
    }

    /// Another object in an accepted session: one more file.
    fn add_file(&self, id: TransferId, file_name: &str, length: Option<u64>) -> u32 {
        let mut index = 0;
        self.update(id, |s| {
            index = s.files.len() as u32;
            let mut f = file(index, file_name, length.unwrap_or(0));
            f.accepted = true;
            s.bytes_total += f.size;
            s.files.push(f);
        });
        index
    }

    /// Receive the pending object through `staging`, then move it next to
    /// it as `file_name`, never overwriting anything.
    async fn save(
        &self,
        id: TransferId,
        index: u32,
        server: &mut Server<crate::BoxLink>,
        staging: &Path,
        file_name: &str,
        limit: u64,
    ) -> std::result::Result<PathBuf, String> {
        let dir = staging.parent().unwrap_or(Path::new("."));
        tokio::fs::create_dir_all(dir)
            .await
            .map_err(|e| format!("Can't create {}: {e}", dir.display()))?;
        let out = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(staging)
            .await
            .map_err(|e| format!("Can't save into {}: {e}", dir.display()))?;
        let mut out = BufWriter::new(out);
        let base = self
            .transfers
            .lock()
            .unwrap()
            .get(&id)
            .map(|e| {
                e.summary
                    .files
                    .iter()
                    .filter(|f| f.complete)
                    .map(|f| f.size)
                    .sum::<u64>()
            })
            .unwrap_or(0);
        let mut last = Instant::now();
        let got = server
            .receive(&mut out, limit, |n| {
                self.progress(id, base + n, &mut last, false)
            })
            .await;
        let result = async {
            let size = got.map_err(|e| e.to_string())?;
            out.flush().await.map_err(|e| e.to_string())?;
            out.get_ref().sync_all().await.map_err(|e| e.to_string())?;
            drop(out);
            let path = fileshare_core::engine::unique_path(&dir.join(file_name));
            tokio::fs::rename(staging, &path)
                .await
                .map_err(|e| e.to_string())?;
            Ok::<_, String>((path, size))
        }
        .await;
        let (path, size) = match result {
            Ok(v) => v,
            Err(e) => {
                let _ = tokio::fs::remove_file(staging).await;
                return Err(e);
            }
        };
        self.update(id, |s| {
            if let Some(f) = s.files.get_mut(index as usize) {
                s.bytes_total = s.bytes_total - f.size + size;
                f.size = size;
                f.bytes_done = size;
                f.complete = true;
                f.destination = Some(path.clone());
            }
        });
        self.progress(id, base + size, &mut last, true);
        Ok(path)
    }

    // ---- sending ------------------------------------------------------------

    fn start_send(
        self: &Arc<Self>,
        id: TransferId,
        address: String,
        paths: Vec<PathBuf>,
    ) -> Result<()> {
        let sources = collect_sources(&paths).map_err(|e| IpcError::Protocol(e.to_string()))?;
        if sources.is_empty() {
            return Err(IpcError::InvalidParams("nothing to send".into()));
        }
        let mut files = Vec::new();
        for (i, src) in sources.iter().enumerate() {
            let size = std::fs::metadata(&src.path)
                .map_err(|e| IpcError::Protocol(format!("{}: {e}", src.path.display())))?
                .len();
            let mut f = file(i as u32, &base_name(&src.rel), size);
            f.accepted = true;
            f.destination = Some(src.path.clone());
            files.push(f);
        }
        let name = self.known_name(&address);
        let summary = summary(
            id,
            Role::Sender,
            &address,
            name.as_deref(),
            Status::Offered,
            files,
        );
        let (stop_tx, stop_rx) = watch::channel(false);
        self.transfers.lock().unwrap().insert(
            id,
            Entry {
                summary: summary.clone(),
                decide: None,
                stop: Some(stop_tx),
                resend: Some((address.clone(), paths)),
            },
        );
        self.emit(Event::TransferUpdated { transfer: summary });
        let me = self.clone();
        tokio::spawn(async move { me.push(id, address, sources, stop_rx).await });
        Ok(())
    }

    /// A device's name from an earlier listing, for the transfer list.
    fn known_name(&self, address: &str) -> Option<String> {
        self.transfers
            .lock()
            .unwrap()
            .values()
            .find(|e| {
                e.summary
                    .peer_fingerprint
                    .eq_ignore_ascii_case(&format!("{SCHEME}{address}"))
            })
            .and_then(|e| e.summary.peer_name.clone())
    }

    async fn push(
        self: Arc<Self>,
        id: TransferId,
        address: String,
        sources: Vec<fileshare_core::manifest::SourceFile>,
        mut stop: watch::Receiver<bool>,
    ) {
        let work = async {
            let link = self.radio.connect(&address).await.map_err(|e| {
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
                            self.update(id, |s| s.status = Status::Active);
                        }
                        self.progress(id, base + n, &mut last, false);
                    })
                    .await?;
                base += len;
                self.update(id, |s| {
                    if let Some(f) = s.files.get_mut(index) {
                        f.bytes_done = len;
                        f.complete = true;
                    }
                });
                self.progress(id, base, &mut last, true);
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
            _ = stop.changed() => Status::Cancelled {
                by_local: true,
                reason: "cancelled by user".into(),
            },
        };
        self.finish(id, status);
    }

    /// Remember device names from a listing, so transfers to them show it.
    pub(crate) fn learn_names(&self, devices: &[Device]) {
        let mut map = self.transfers.lock().unwrap();
        for e in map.values_mut() {
            if e.summary.peer_name.is_some() {
                continue;
            }
            if let Some(d) = devices.iter().find(|d| {
                e.summary
                    .peer_fingerprint
                    .eq_ignore_ascii_case(&format!("{SCHEME}{}", d.address))
            }) {
                e.summary.peer_name = d.name.clone();
            }
        }
    }

    fn entry_mut<T>(&self, id: TransferId, f: impl FnOnce(&mut Entry) -> Result<T>) -> Result<T> {
        let mut map = self.transfers.lock().unwrap();
        let e = map
            .get_mut(&id)
            .ok_or_else(|| IpcError::NotFound(format!("transfer {id} not found")))?;
        f(e)
    }

    fn decide(&self, id: TransferId, d: Decision) -> Result<()> {
        let tx = self.entry_mut(id, |e| {
            e.decide.take().ok_or_else(|| {
                IpcError::Protocol("This transfer isn't waiting for an answer.".into())
            })
        })?;
        let _ = tx.send(d);
        Ok(())
    }
}

#[async_trait]
impl TransferBridge for Opp {
    fn name(&self) -> &'static str {
        "Bluetooth"
    }

    fn handles(&self, to: &str) -> bool {
        to.to_ascii_lowercase().starts_with(SCHEME)
    }

    fn owns(&self, id: TransferId) -> bool {
        self.transfers.lock().unwrap().contains_key(&id)
    }

    fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.events.subscribe()
    }

    async fn list(&self) -> Result<Vec<TransferSummary>> {
        Ok(self
            .transfers
            .lock()
            .unwrap()
            .values()
            .map(|e| e.summary.clone())
            .collect())
    }

    async fn get(&self, id: TransferId) -> Result<TransferSummary> {
        self.entry_mut(id, |e| Ok(e.summary.clone()))
    }

    async fn send(&self, to: String, paths: Vec<PathBuf>) -> Result<TransferId> {
        let address = parse_target(&to)?;
        let id = TransferId::random();
        self.me()?.start_send(id, address, paths)?;
        Ok(id)
    }

    async fn accept(&self, id: TransferId, dest: Option<PathBuf>) -> Result<()> {
        self.decide(id, Decision::Accept(dest))
    }

    async fn reject(&self, id: TransferId) -> Result<()> {
        self.decide(id, Decision::Reject)
    }

    async fn cancel(&self, id: TransferId) -> Result<()> {
        let (decide, stop) = self.entry_mut(id, |e| Ok((e.decide.take(), e.stop.take())))?;
        if let Some(tx) = decide {
            let _ = tx.send(Decision::Reject);
        }
        match stop {
            Some(stop) => {
                let _ = stop.send(true);
            }
            None => self.update(id, |s| {
                if matches!(s.status, Status::Offered | Status::AwaitingDecision) {
                    s.status = Status::Cancelled {
                        by_local: true,
                        reason: "cancelled by user".into(),
                    };
                }
            }),
        }
        Ok(())
    }

    async fn remove(&self, id: TransferId) -> Result<()> {
        self.cancel(id).await?;
        self.transfers.lock().unwrap().remove(&id);
        Ok(())
    }

    async fn retry(&self, id: TransferId) -> Result<()> {
        let (address, paths) = self.entry_mut(id, |e| {
            if e.stop.is_some() {
                return Err(IpcError::Protocol("This transfer is still going.".into()));
            }
            e.resend
                .clone()
                .ok_or_else(|| IpcError::Protocol("Only the sender can try again.".into()))
        })?;
        self.transfers.lock().unwrap().remove(&id);
        self.me()?.start_send(id, address, paths)
    }
}

impl Opp {
    fn me(&self) -> Result<Arc<Self>> {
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

/// The key a Bluetooth device shows under in transfer lists. Clients read
/// every summary's peer as an Ed25519 key, so it seeds one rather than
/// being a bare hash; it authenticates nothing.
pub fn display_peer(address: &str) -> PeerId {
    Identity::from_seed(blake3::derive_key(
        "FileShare Bluetooth device summary",
        address.to_ascii_uppercase().as_bytes(),
    ))
    .peer_id()
}

fn summary(
    id: TransferId,
    role: Role,
    address: &str,
    name: Option<&str>,
    status: Status,
    files: Vec<FileSummary>,
) -> TransferSummary {
    TransferSummary {
        id,
        role,
        peer: display_peer(address),
        peer_name: name.map(str::to_string).filter(|n| !n.trim().is_empty()),
        peer_fingerprint: format!("{SCHEME}{}", address.to_ascii_uppercase()),
        peer_verified: false,
        sas: String::new(),
        status,
        paused_local: false,
        paused_remote: false,
        remote_pause: None,
        message: None,
        bytes_total: files.iter().map(|f| f.size).sum(),
        files,
        bytes_done: 0,
        dest_dir: None,
        paths: Vec::new(),
        created_at: now_secs(),
        paused_reason: None,
        waiting_for_unmetered: false,
        allow_metered: false,
        rate_limit: None,
        checking: false,
        checking_progress: None,
        preparing: None,
    }
}

fn file(index: u32, name: &str, size: u64) -> FileSummary {
    FileSummary {
        index,
        path: name.to_string(),
        size,
        root: String::new(),
        mime: mime_for(name).map(str::to_string),
        accepted: false,
        bytes_done: 0,
        destination: None,
        complete: false,
        failed: None,
        priority: FilePriority::default(),
    }
}

fn base_name(rel: &str) -> String {
    rel.rsplit('/').next().unwrap_or(rel).to_string()
}

/// A safe file name from what the sender called it: no folders, nothing a
/// file system would choke on, and something when it gave nothing.
fn safe_name(name: &str, mime: Option<&str>) -> String {
    let last = name.rsplit(['/', '\\']).next().unwrap_or("").trim();
    let cleaned: String = last
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, ':' | '<' | '>' | '"' | '|' | '?' | '*') {
                '_'
            } else {
                c
            }
        })
        .collect();
    let cleaned = cleaned.trim_end_matches(['.', ' ']).to_string();
    if !cleaned.is_empty() && !cleaned.starts_with('.') && validate_rel_path(&cleaned).is_ok() {
        return cleaned;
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

    /// Two devices joined by in-memory links: what one connects to, the
    /// other's listener takes.
    struct MemRadio {
        me: String,
        peer: Mutex<Option<mpsc::Sender<Incoming>>>,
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
            let (a, b) = tokio::io::duplex(8192);
            tx.send(Incoming {
                address: "11:22:33:44:55:66".into(),
                name: Some(self.me.clone()),
                link: Box::new(b),
            })
            .await
            .map_err(|_| std::io::Error::other("gone"))?;
            Ok(Box::new(a))
        }
        async fn listen(&self, tx: mpsc::Sender<Incoming>) -> std::io::Result<Listening> {
            Ok(Box::new(tx))
        }
    }

    fn device(name: &str, dir: &Path) -> (Arc<Opp>, Arc<MemRadio>) {
        let radio = Arc::new(MemRadio {
            me: name.into(),
            peer: Mutex::new(None),
        });
        let dir = dir.to_path_buf();
        let opp = Opp::new(radio.clone(), move || Settings {
            receive: true,
            download_dir: dir.clone(),
        });
        (opp, radio)
    }

    /// Join `a`'s outgoing connections to `b`'s listener, and serve `b`.
    fn link(a: &MemRadio, b: &Arc<Opp>) -> watch::Sender<bool> {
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

    #[test]
    fn names_and_targets() {
        assert_eq!(safe_name("../../etc/passwd", None), "passwd");
        assert_eq!(safe_name("C:\\Users\\x\\photo.jpg", None), "photo.jpg");
        assert_eq!(safe_name("", Some("image/jpeg")), "Bluetooth file.jpg");
        assert_eq!(safe_name(".hidden", None), "Bluetooth file.bin");
        assert_eq!(
            safe_name("CON.txt", Some("text/plain")),
            "Bluetooth file.txt"
        );
        assert_eq!(safe_name("a:b?.txt", None), "a_b_.txt");
        assert_eq!(
            parse_target("bluetooth://aa:bb:cc:dd:ee:0f").unwrap(),
            "AA:BB:CC:DD:EE:0F"
        );
        assert!(parse_target("bluetooth://aa:bb").is_err());
        assert!(parse_target("blip:someone").is_err());
        assert_eq!(mime_for("IMG_1.JPG"), Some("image/jpeg"));
        assert_eq!(mime_for("noext"), None);
        assert_eq!(
            display_peer("aa:bb:cc:dd:ee:ff"),
            display_peer("AA:BB:CC:DD:EE:FF")
        );
    }
}
