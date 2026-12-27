//! The bookkeeping behind a [`TransferBridge`](crate::TransferBridge):
//! transfers with devices that don't speak FileShare, what they're waiting
//! for, and the events that tell clients about them. The bridge moves the
//! bytes; this keeps the list. Nothing here outlives the process.

use crate::{IpcError, Result};
use fileshare_core::{
    engine::{events, Event, FileSummary, TransferSummary},
    manifest::{shown_name, TransferId},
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
/// Offers that ended without being taken: only the latest stay on the list, as
/// anyone nearby can make them.
const UNTAKEN: usize = 20;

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

impl Entry {
    fn again(&self) -> Result<(String, Vec<PathBuf>)> {
        let why = match &self.resend {
            _ if !self.summary.status.is_terminal() => "This transfer is still going.",
            None => "Only the sender can try again.",
            Some(again) => return Ok(again.clone()),
        };
        Err(IpcError::Protocol(why.into()))
    }
}

fn not_there() -> IpcError {
    IpcError::NotFound("This transfer isn't there any more.".into())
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
        f(map.get_mut(&id).ok_or_else(not_there)?)
    }

    fn insert(
        &self,
        summary: TransferSummary,
        told: impl FnOnce(TransferSummary) -> Event,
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
        let mut map = self.transfers.lock().unwrap();
        map.insert(summary.id, entry);
        self.emit(told(summary));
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
        self.forget_untaken();
        let offered = |transfer| Event::OfferReceived { transfer };
        self.insert(summary, offered, Some(tx), None, None);
        (id, rx)
    }

    fn forget_untaken(&self) {
        let mut map = self.transfers.lock().unwrap();
        let ended = map
            .values()
            .map(|e| &e.summary)
            .filter(|s| s.role == Role::Receiver && s.status.is_terminal() && s.dest_dir.is_none());
        let mut ended: Vec<_> = ended.map(|s| (s.created_at, s.id)).collect();
        ended.sort_by_key(|(at, _)| *at);
        for (_, id) in ended.iter().rev().skip(UNTAKEN - 1) {
            map.remove(id);
            self.emit(Event::removed(*id));
        }
    }

    /// The user accepted offer `id` into `dir`: it runs until the returned
    /// watch changes. `None` when they have changed their mind since.
    pub fn accepted(&self, id: TransferId, dir: PathBuf) -> Option<watch::Receiver<bool>> {
        let (tx, rx) = watch::channel(false);
        let started = self.entry(id, |e| {
            let s = &mut e.summary;
            if s.status != Status::AwaitingDecision {
                return Err(IpcError::Protocol("This transfer has ended.".into()));
            }
            s.status = Status::Active;
            for f in &mut s.files {
                f.accepted = true;
            }
            s.dest_dir = Some(dir);
            s.as_of = events::now();
            e.stop = Some(tx);
            self.emit(Event::TransferUpdated {
                transfer: s.clone(),
            });
            Ok(())
        });
        started.ok().map(|()| rx)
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
        let made = |transfer| Event::TransferUpdated { transfer };
        self.insert(summary, made, None, Some(tx), Some(resend));
        rx
    }

    /// Change a transfer and tell listeners.
    pub fn update(&self, id: TransferId, f: impl FnOnce(&mut TransferSummary)) {
        let _ = self.entry(id, |e| {
            f(&mut e.summary);
            e.summary.as_of = events::now();
            // While it can't change: what's told is in the order it was.
            self.emit(Event::TransferUpdated {
                transfer: e.summary.clone(),
            });
            Ok(())
        });
    }

    /// The work is over. What the user ended before stays as they did.
    pub fn finish(&self, id: TransferId, status: Status) {
        if let Some(e) = self.transfers.lock().unwrap().get_mut(&id) {
            e.stop = None;
            e.decide = None;
        }
        self.end(id, status);
    }

    fn end(&self, id: TransferId, status: Status) {
        self.update(id, |s| {
            if !s.status.is_terminal() {
                s.status = status;
            }
        });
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
        let working = self.entry(id, |e| {
            if let Some(tx) = e.decide.take() {
                let _ = tx.send(Decision::Reject);
            }
            if let Some(stop) = &e.stop {
                stop.send_replace(true);
            }
            Ok(e.stop.is_some())
        })?;
        // Work that is stopped says itself when it's over, and how.
        if !working {
            self.end(id, cancelled());
        }
        Ok(())
    }

    pub fn remove(&self, id: TransferId) -> Result<()> {
        self.cancel(id)?;
        let mut map = self.transfers.lock().unwrap();
        map.remove(&id);
        self.emit(Event::removed(id));
        Ok(())
    }

    /// Where a finished outgoing transfer went and what it was, to send it
    /// again.
    pub fn resend(&self, id: TransferId) -> Result<(String, Vec<PathBuf>)> {
        self.entry(id, |e| e.again())
    }

    /// And take it off the list.
    pub fn take_resend(&self, id: TransferId) -> Result<(String, Vec<PathBuf>)> {
        let mut map = self.transfers.lock().unwrap();
        let e = map.get(&id).ok_or_else(not_there)?;
        let again = e.again()?;
        map.remove(&id);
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
                s.peer_name = address.and_then(&name_of).and_then(|n| shown_name(&n));
            }
        }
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
        let address = format!("{}{address}", self.scheme);
        TransferSummary {
            unheard: false,
            stranger: false,
            shared: None,
            id,
            as_of: events::now(),
            role,
            peer: display_peer(&address),
            peer_name: name.and_then(shown_name),
            peer_fingerprint: address,
            peer_verified: false,
            sas: String::new(),
            status,
            paused_local: false,
            paused_remote: false,
            remote_pause: None,
            message: None,
            bytes_total: files.iter().map(|f| f.size).sum(),
            files,
            short: None,
            parts: None,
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

/// The key a device that isn't FileShare's shows under in transfer lists, by
/// its whole address. Clients read every summary's peer as an Ed25519 key, so
/// the address seeds one rather than being a bare hash; it authenticates
/// nothing.
pub fn display_peer(address: &str) -> PeerId {
    Identity::from_seed(blake3::derive_key(
        "FileShare foreign device summary",
        address.as_bytes(),
    ))
    .peer_id()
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
        mtime: None,
        accepted: false,
        bytes_done: 0,
        destination: None,
        complete: false,
        failed: None,
        waits: None,
        priority: FilePriority::default(),
    }
}

/// Every order in which people and the work can do things, up to six of them,
/// against what the list ideally guarantees.
#[cfg(test)]
mod tests {
    use super::*;

    const STEPS: u32 = 6;

    fn stories<T: Copy>(things: &[T]) -> impl Iterator<Item = Vec<T>> + '_ {
        let n = things.len();
        let nth = move |story: usize| (0..STEPS).map(move |i| things[story / n.pow(i) % n]);
        (0..n.pow(STEPS)).map(move |story| nth(story).collect())
    }

    /// Nothing is saved unless the last word was yes, and what has ended stays
    /// as it ended.
    #[test]
    fn a_no_always_wins() {
        #[derive(Clone, Copy, Debug)]
        enum Do {
            Accept,
            Reject,
            Cancel,
            Remove,
            /// The module takes its next step.
            Work,
            /// It has waited long enough.
            GiveUp,
        }
        enum Work {
            Asking(oneshot::Receiver<Decision>),
            Saving(watch::Receiver<bool>),
            Over { saved: bool },
        }
        use Do::*;
        let ledger = Ledger::new("test://");
        for story in stories(&[Accept, Reject, Cancel, Remove, Work, GiveUp]) {
            let (id, answer) = ledger.offer("a", None, None, vec![file(0, "f", 1, None)]);
            let (mut work, mut yes) = (Work::Asking(answer), None);
            let (mut removed, mut ended) = (false, None);
            for step in &story {
                let over = matches!(work, Work::Over { .. });
                let no = || Status::Rejected {
                    reason: "no".into(),
                };
                match step {
                    Accept => {
                        if ledger.decide(id, Decision::Accept(None)).is_ok() {
                            assert!(yes.is_none() && !over, "asked again in {story:?}");
                            yes = Some(true);
                        }
                    }
                    Reject if ledger.decide(id, Decision::Reject).is_ok() => yes = Some(false),
                    Cancel if ledger.cancel(id).is_ok() && !over => yes = Some(false),
                    Remove if ledger.remove(id).is_ok() => {
                        removed = true;
                        yes = if over { yes } else { Some(false) };
                    }
                    Reject | Cancel | Remove => {}
                    Work => {
                        work = match work {
                            Work::Asking(mut answer) => match answer.try_recv() {
                                Ok(Decision::Accept(_)) => match ledger.accepted(id, "d".into()) {
                                    Some(stop) => Work::Saving(stop),
                                    None => {
                                        ledger.finish(id, no());
                                        Work::Over { saved: false }
                                    }
                                },
                                Err(oneshot::error::TryRecvError::Empty) => Work::Asking(answer),
                                _ => {
                                    ledger.finish(id, no());
                                    Work::Over { saved: false }
                                }
                            },
                            Work::Saving(stop) => {
                                let saved = stop.has_changed().is_ok_and(|stopped| !stopped);
                                assert!(!saved || yes == Some(true), "saved after a no: {story:?}");
                                let status = if saved {
                                    Status::Completed
                                } else {
                                    cancelled()
                                };
                                ledger.finish(id, status);
                                Work::Over { saved }
                            }
                            over => over,
                        }
                    }
                    GiveUp => {
                        if let Work::Asking(answer) = &mut work {
                            if yes.is_none() {
                                drop(answer.try_recv());
                                ledger.finish(id, no());
                                work = Work::Over { saved: false };
                            }
                        }
                    }
                }
                let status = ledger.get(id).map(|s| s.status);
                assert_eq!(status.is_err(), removed);
                let Ok(status) = status else { continue };
                if let Some(ended) = &ended {
                    assert_eq!(&status, ended, "it came back in {story:?}");
                }
                if let Work::Over { saved } = work {
                    assert!(status.is_terminal(), "{status:?} in {story:?}");
                    assert_eq!(status == Status::Completed, saved, "{story:?}");
                }
                ended = status.is_terminal().then_some(status);
            }
            let _ = ledger.remove(id);
        }
    }

    /// Trying again starts anew: what became of an earlier attempt doesn't
    /// change it, and it can be stopped.
    #[test]
    fn each_attempt_stands_alone() {
        #[derive(Clone, Copy, Debug)]
        enum Do {
            Cancel,
            Again,
            /// An earlier attempt, or the latest, gets to its end.
            Earlier,
            Latest,
        }
        let ledger = Ledger::new("test://");
        for story in stories(&[Do::Cancel, Do::Again, Do::Earlier, Do::Latest]) {
            let id = TransferId::random();
            let start = |(to, paths): (String, Vec<PathBuf>)| {
                let again = (to.clone(), paths);
                ledger.sending(id, &to, None, vec![file(0, "f", 1, None)], again)
            };
            let mut earlier = Vec::new();
            let mut latest = Some(start(("a".into(), Vec::new())));
            let mut cancelled_it = false;
            for step in &story {
                match step {
                    Do::Cancel => {
                        ledger.cancel(id).unwrap();
                        cancelled_it = true;
                    }
                    Do::Again => {
                        if let Ok(again) = ledger.take_resend(id) {
                            earlier.extend(latest.replace(start(again)));
                            cancelled_it = false;
                        }
                    }
                    Do::Earlier => {
                        if earlier.pop().is_some() {
                            ledger.finish(id, cancelled());
                        }
                    }
                    Do::Latest => {
                        if latest.take().is_some() {
                            ledger.finish(id, Status::Completed);
                        }
                    }
                }
                let going = !ledger.get(id).unwrap().status.is_terminal();
                assert_eq!(going, latest.is_some(), "{story:?}");
                if let Some(stop) = &latest {
                    let stopped = stop.has_changed().unwrap_or(true);
                    assert_eq!(stopped, cancelled_it, "{story:?}");
                }
            }
            let _ = ledger.remove(id);
        }
    }

    /// Anyone nearby can offer things. The list stays short all the same, and
    /// keeps what was taken.
    #[test]
    fn strangers_cant_fill_the_list() {
        let ledger = Ledger::new("test://");
        let offer = || ledger.offer("a", None, None, vec![file(0, "f", 1, None)]).0;
        let taken = offer();
        let _stop = ledger.accepted(taken, "d".into());
        ledger.finish(taken, Status::Completed);
        let waiting = offer();
        for _ in 0..1000 {
            let id = offer();
            ledger.finish(id, cancelled());
            assert!(ledger.owns(id));
        }
        assert!(ledger.owns(taken) && ledger.owns(waiting));
        assert!(ledger.list().len() < 100);
    }
}
