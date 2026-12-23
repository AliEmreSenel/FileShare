//! The bookkeeping behind a [`TransferBridge`](crate::TransferBridge):
//! transfers with devices that don't speak FileShare, what they're waiting
//! for, and the events that tell clients about them. The bridge moves the
//! bytes; this keeps the list. Nothing here outlives the process.

use crate::{IpcError, Result};
use fileshare_core::{
    engine::{Event, FileSummary, TransferSummary},
    manifest::TransferId,
    store::{now_secs, FilePriority, Status},
    wire::Role,
    Identity, PeerId,
};
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::Mutex,
    time::{Duration, Instant},
};
use tokio::sync::{broadcast, oneshot, watch};

const PROGRESS_EVERY: Duration = Duration::from_millis(250);

/// The user's answer to an incoming offer.
#[derive(Debug)]
pub enum Decision {
    /// Save into this folder, or the usual one.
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

pub struct Ledger {
    /// `bluetooth://`: what addresses start with in fingerprints.
    scheme: &'static str,
    transfers: Mutex<HashMap<TransferId, Entry>>,
    events: broadcast::Sender<Event>,
}

impl Ledger {
    pub fn new(scheme: &'static str) -> Self {
        Self {
            scheme,
            transfers: Mutex::new(HashMap::new()),
            events: broadcast::channel(1024).0,
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.events.subscribe()
    }

    pub fn emit(&self, ev: Event) {
        let _ = self.events.send(ev);
    }

    pub fn owns(&self, id: TransferId) -> bool {
        self.transfers.lock().unwrap().contains_key(&id)
    }

    pub fn list(&self) -> Vec<TransferSummary> {
        let map = self.transfers.lock().unwrap();
        map.values().map(|e| e.summary.clone()).collect()
    }

    pub fn get(&self, id: TransferId) -> Result<TransferSummary> {
        self.entry(id, |e| Ok(e.summary.clone()))
    }

    fn entry<T>(&self, id: TransferId, f: impl FnOnce(&mut Entry) -> Result<T>) -> Result<T> {
        let mut map = self.transfers.lock().unwrap();
        let e = map
            .get_mut(&id)
            .ok_or_else(|| IpcError::NotFound(format!("transfer {id} not found")))?;
        f(e)
    }

    fn insert(
        &self,
        summary: &TransferSummary,
        decide: Option<oneshot::Sender<Decision>>,
        stop: Option<watch::Sender<bool>>,
        resend: Option<(String, Vec<PathBuf>)>,
    ) {
        let entry = Entry {
            summary: summary.clone(),
            decide,
            stop,
            resend,
        };
        self.transfers.lock().unwrap().insert(summary.id, entry);
    }

    /// A new incoming offer; the receiver resolves with the user's answer.
    pub fn offer(
        &self,
        address: &str,
        name: Option<&str>,
        message: Option<String>,
        files: Vec<FileSummary>,
    ) -> (TransferId, oneshot::Receiver<Decision>) {
        let id = TransferId::random();
        let (tx, rx) = oneshot::channel();
        let status = Status::AwaitingDecision;
        let mut summary = self.summary(id, Role::Receiver, address, name, status, files);
        summary.message = message;
        self.insert(&summary, Some(tx), None, None);
        self.emit(Event::OfferReceived { transfer: summary });
        (id, rx)
    }

    /// The user accepted offer `id` into `dir`: it runs until the returned
    /// watch changes.
    pub fn accepted(&self, id: TransferId, dir: PathBuf) -> watch::Receiver<bool> {
        let (tx, rx) = watch::channel(false);
        if let Some(e) = self.transfers.lock().unwrap().get_mut(&id) {
            e.stop = Some(tx);
        }
        self.update(id, |s| {
            s.status = Status::Active;
            for f in &mut s.files {
                f.accepted = true;
            }
            s.dest_dir = Some(dir);
        });
        rx
    }

    /// A new outgoing transfer, waiting for the other side. It runs until
    /// the returned watch changes.
    pub fn sending(
        &self,
        id: TransferId,
        address: &str,
        name: Option<&str>,
        mut files: Vec<FileSummary>,
        resend: (String, Vec<PathBuf>),
    ) -> watch::Receiver<bool> {
        for f in &mut files {
            f.accepted = true;
        }
        let (tx, rx) = watch::channel(false);
        let summary = self.summary(id, Role::Sender, address, name, Status::Offered, files);
        self.insert(&summary, None, Some(tx), Some(resend));
        self.emit(Event::TransferUpdated { transfer: summary });
        rx
    }

    /// Change a transfer and tell listeners.
    pub fn update(&self, id: TransferId, f: impl FnOnce(&mut TransferSummary)) {
        let changed = self.entry(id, |e| {
            f(&mut e.summary);
            Ok(e.summary.clone())
        });
        if let Ok(transfer) = changed {
            self.emit(Event::TransferUpdated { transfer });
        }
    }

    pub fn finish(&self, id: TransferId, status: Status) {
        if let Some(e) = self.transfers.lock().unwrap().get_mut(&id) {
            e.stop = None;
            e.decide = None;
        }
        self.update(id, |s| s.status = status);
    }

    /// Progress, at most a few times a second (and always with `force`).
    pub fn progress(&self, id: TransferId, done: u64, last: &mut Instant, force: bool) {
        if !force && last.elapsed() < PROGRESS_EVERY {
            return;
        }
        *last = Instant::now();
        let total = self.entry(id, |e| {
            e.summary.bytes_done = done;
            e.summary.bytes_total = e.summary.bytes_total.max(done);
            Ok(e.summary.bytes_total)
        });
        if let Ok(bytes_total) = total {
            self.emit(Event::Progress {
                id,
                bytes_done: done,
                bytes_total,
            });
        }
    }

    /// Answer an incoming offer.
    pub fn decide(&self, id: TransferId, d: Decision) -> Result<()> {
        let tx = self.entry(id, |e| {
            e.decide.take().ok_or_else(|| {
                IpcError::Protocol("This transfer isn't waiting for an answer.".into())
            })
        })?;
        let _ = tx.send(d);
        Ok(())
    }

    pub fn cancel(&self, id: TransferId) -> Result<()> {
        let (decide, stop) = self.entry(id, |e| Ok((e.decide.take(), e.stop.take())))?;
        if let Some(tx) = decide {
            let _ = tx.send(Decision::Reject);
        }
        match stop {
            Some(stop) => {
                let _ = stop.send(true);
            }
            None => self.update(id, |s| {
                if matches!(s.status, Status::Offered | Status::AwaitingDecision) {
                    s.status = cancelled();
                }
            }),
        }
        Ok(())
    }

    pub fn remove(&self, id: TransferId) -> Result<()> {
        self.cancel(id)?;
        self.transfers.lock().unwrap().remove(&id);
        self.emit(Event::TransferRemoved { id });
        Ok(())
    }

    /// Take a finished outgoing transfer off the list, to send it again.
    pub fn take_resend(&self, id: TransferId) -> Result<(String, Vec<PathBuf>)> {
        let again = self.entry(id, |e| {
            if e.stop.is_some() {
                return Err(IpcError::Protocol("This transfer is still going.".into()));
            }
            e.resend
                .clone()
                .ok_or_else(|| IpcError::Protocol("Only the sender can try again.".into()))
        })?;
        self.transfers.lock().unwrap().remove(&id);
        Ok(again)
    }

    /// The name `address` went by in an earlier transfer.
    pub fn known_name(&self, address: &str) -> Option<String> {
        let fingerprint = format!("{}{address}", self.scheme);
        let map = self.transfers.lock().unwrap();
        map.values()
            .find(|e| e.summary.peer_fingerprint == fingerprint)
            .and_then(|e| e.summary.peer_name.clone())
    }

    /// Give transfers without a peer name the one `name_of` their address.
    pub fn learn_names(&self, name_of: impl Fn(&str) -> Option<String>) {
        for e in self.transfers.lock().unwrap().values_mut() {
            let s = &mut e.summary;
            if s.peer_name.is_none() {
                let address = s.peer_fingerprint.strip_prefix(self.scheme);
                s.peer_name = address.and_then(&name_of);
            }
        }
    }

    /// The key a device shows under in transfer lists. Clients read every
    /// summary's peer as an Ed25519 key, so its address seeds one rather
    /// than being a bare hash; it authenticates nothing.
    pub fn display_peer(&self, address: &str) -> PeerId {
        let address = format!("{}{address}", self.scheme);
        Identity::from_seed(blake3::derive_key(
            "FileShare foreign device summary",
            address.as_bytes(),
        ))
        .peer_id()
    }

    fn summary(
        &self,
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
            peer: self.display_peer(address),
            peer_name: name.map(str::to_string).filter(|n| !n.trim().is_empty()),
            peer_fingerprint: format!("{}{address}", self.scheme),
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
}

/// The status of a transfer its user stopped.
pub fn cancelled() -> Status {
    Status::Cancelled {
        by_local: true,
        reason: "cancelled by user".into(),
    }
}

/// A file in a foreign transfer: only its name and size are known.
pub fn file(index: u32, name: &str, size: u64, mime: Option<&str>) -> FileSummary {
    FileSummary {
        index,
        path: name.to_string(),
        size,
        root: String::new(),
        mime: mime.map(str::to_string),
        accepted: false,
        bytes_done: 0,
        destination: None,
        complete: false,
        failed: None,
        priority: FilePriority::default(),
    }
}
