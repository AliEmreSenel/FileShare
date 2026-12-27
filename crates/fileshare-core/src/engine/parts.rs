//! Transfers in parts: those with more files than fit into one offer.
//!
//! Each part is a transfer like any other. While one is on its way the sender
//! prepares the next, and offers it once all of that one is there. Either side
//! then goes on with the next one in its place, with what the user said of it,
//! and forgets the one before. To its user it's one transfer all along, under
//! the id of the first part.

use super::*;
use crate::{
    manifest::{Found, Part, Passed, Place, SourceFile, Sources},
    store::{Before, NextPart, PendingSend},
};

/// The next part couldn't be prepared. That concerns nobody as long as there's
/// still something on its way.
pub(super) struct Later {
    fails: u32,
    /// When to try again.
    pub at: Instant,
}

impl Later {
    /// Once more, after a while that gets longer each time: up to ten minutes.
    fn after(before: Option<&Self>) -> Self {
        let fails = before.map_or(0, |l| l.fails);
        Self {
            fails: fails.saturating_add(1),
            at: Instant::now() + Duration::from_secs(10 << fails.min(6)),
        }
    }
}

/// The files that a part is to have, while they're prepared.
#[derive(Default)]
pub(super) struct Ahead {
    /// Finds those that follow.
    pub walk: Option<Sources>,
    /// The first of those that follow, if there are any.
    more: Option<Place>,
    /// How many files there were up to the end of this part.
    found: u64,
    /// Of all parts, files and bytes.
    all: (u64, u64),
    /// What was come across that isn't sent.
    pub passed: Passed,
    /// The user doesn't want to wait for what can't be read right now.
    pub anyway: bool,
}

impl Ahead {
    /// Which part this is, if it isn't all there is, and the one after it.
    pub fn parts(&self, pending: &PendingSend) -> (Option<Part>, Option<PendingSend>) {
        let nth = pending.part.as_ref().map(|n| n.part.nth);
        if self.more.is_none() && nth.is_none() {
            return (None, None);
        }
        let nth = nth.unwrap_or(0);
        let part = Part {
            first: pending.part.as_ref().map_or(pending.id, |n| n.part.first),
            nth,
            files: self.all.0,
            bytes: self.all.1,
            last: None,
        };
        let Some(from) = self.more.clone() else {
            let last = Some(self.all.0.saturating_sub(self.found));
            return (Some(Part { last, ..part }), None);
        };
        let next = PendingSend {
            id: Part::id(part.first, nth + 1),
            part: Some(NextPart {
                part: Part {
                    nth: nth + 1,
                    ..part.clone()
                },
                from,
                found: self.found,
            }),
            anyway: false,
            ..pending.clone()
        };
        (Some(part), Some(next))
    }
}

/// A part that can be offered.
pub(super) struct Ready {
    pub rec: TransferRecord,
    pub manifest: Manifest,
    pub signed: SignedManifest,
    pub chunks: Vec<Arc<Chunks>>,
    pub walk: Option<Sources>,
}

impl Ready {
    /// All but the record: that comes last, with it it's there after a crash.
    pub fn save(self, store: &dyn StateStore, drives: &Drives) -> Result<Transfer> {
        let id = self.rec.id;
        store.save_manifest(&id, &self.signed)?;
        store.save_all_chunks(&id, &self.chunks)?;
        let mut t = Transfer::new(self.rec, self.manifest, self.signed, drives);
        // There's none of those that couldn't be read.
        let there = |(chunks, f): (_, &FileEntry)| (!f.is_unread()).then_some(chunks);
        let chunks = self.chunks.into_iter().zip(&t.manifest.files);
        t.chunks = chunks.map(there).collect();
        t.walk = self.walk;
        Ok(t)
    }
}

/// How many files that aren't there are remembered by name.
const WHICH: usize = 1000;

/// Which transfer an id is about.
#[derive(Default)]
pub(super) struct Shown {
    /// Of every part, the first one.
    first: HashMap<TransferId, TransferId>,
    /// Of every first part, the one it's at.
    now: HashMap<TransferId, TransferId>,
}

/// What an offer is in a transfer in parts.
pub(super) enum Follows {
    /// A transfer that isn't known yet.
    New,
    /// It's the one after this, and whether the user already said yes to it.
    On(TransferId, bool),
    /// It's not for the user to see. What to answer, if anything.
    No(Option<Msg>),
}

impl TransferRecord {
    /// One that someone offers.
    pub(crate) fn incoming(m: &Manifest) -> Self {
        let now = crate::store::now_secs();
        Self {
            id: m.transfer_id,
            role: Role::Receiver,
            peer: m.sender,
            status: Status::AwaitingDecision,
            paused_local: false,
            paused_remote: false,
            remote_pause: None,
            sources: vec![],
            dest_dir: None,
            accepted: vec![],
            finished: vec![None; m.files.len()],
            failed: Default::default(),
            notify_pending: false,
            removed: false,
            created_at: now,
            updated_at: now,
            paused_reason: None,
            rate_limit: None,
            allow_metered: false,
            priority: Default::default(),
            modules: Vec::new(),
            made: None,
            owed: Vec::new(),
            there: false,
            staged: Some(false),
            unplaced: Default::default(),
            went_on: false,
            asked: false,
            picked: None,
            drives: Vec::new(),
            lost: Vec::new(),
            away: None,
            before: None,
            next: None,
        }
    }
}

impl Transfer {
    /// The id its user knows it by.
    pub(super) fn shown(&self) -> TransferId {
        let part = self.manifest.part.as_ref();
        part.map_or(self.rec.id, |p| p.first)
    }

    /// Its state, as its user should see it.
    pub(super) fn shown_status(&self) -> Status {
        let later = self.manifest.part.as_ref().is_some_and(|p| p.nth > 0);
        match self.rec.status {
            Status::PartDone => Status::Active,
            // Nobody has to answer, unless they're asked again.
            Status::Offered if later && !self.rec.asked => Status::Active,
            ref other => other.clone(),
        }
    }

    /// What there will be of it, before the next part.
    fn behind(&self) -> Before {
        let mut before = self.rec.before.clone().unwrap_or_default();
        before.files += self.manifest.files.len() as u64;
        before.bytes = before.bytes.saturating_add(self.own_bytes_total());
        before.failed += self.rec.failed.len() as u64;
        let room = WHICH.saturating_sub(before.which.len());
        let which = self.rec.failed.iter().take(room);
        let which =
            which.map(|(f, why)| (self.manifest.files[*f as usize].path.clone(), why.clone()));
        before.which.extend(which);
        before
    }

    /// It has nothing more to do itself, and is paused only because the next part
    /// can't be prepared.
    pub(super) fn waits_for_next(&self) -> bool {
        self.rec.status == Status::PartDone && self.rec.paused_reason.is_some()
    }

    /// Whether the next part may be prepared now, if there is one.
    pub(super) fn prepares(&self) -> bool {
        let due = |l: &Later| l.at <= Instant::now();
        (!self.rec.paused_local || self.waits_for_next()) && self.later.as_ref().is_none_or(due)
    }

    /// Goes on as `rec`, with all that the users said of this one.
    fn hand_over(&self, rec: &mut TransferRecord) {
        rec.before = Some(self.behind());
        rec.created_at = self.rec.created_at;
        rec.paused_local = self.rec.paused_local;
        rec.paused_reason = self.rec.paused_reason.clone();
        rec.paused_remote = self.rec.paused_remote;
        rec.remote_pause = self.rec.remote_pause;
        rec.rate_limit = self.rec.rate_limit;
        rec.allow_metered = self.rec.allow_metered;
        rec.dest_dir = self.rec.dest_dir.clone();
        rec.there = self.rec.there || self.rec.finished.iter().any(|at| at.is_some());
        rec.staged = self.rec.staged;
    }

    /// All files of all parts, their bytes, and how many are there.
    pub(super) fn totals(&self) -> (u64, u64, u64) {
        let before = self.rec.before.clone().unwrap_or_default();
        let files = before.files + self.manifest.files.len() as u64;
        let bytes = before.bytes.saturating_add(self.own_bytes_total());
        let here = (0..self.manifest.files.len()).filter(|&f| self.file_complete(f));
        let there = before.files - before.failed + here.count() as u64;
        match &self.manifest.part {
            Some(p) if p.last.is_none() => (files.max(p.files), bytes.max(p.bytes), there),
            _ => (files, bytes, there),
        }
    }

    /// For its user: what the list of files doesn't tell.
    pub(super) fn parts(&self) -> Option<PartsSummary> {
        let part = self.manifest.part.as_ref()?;
        let before = self.rec.before.clone().unwrap_or_default();
        let (files, _, done) = self.totals();
        Some(PartsSummary {
            files,
            done,
            failed: before.failed + self.rec.failed.len() as u64,
            gone: part.last.unwrap_or(0),
            which: before.which,
            picked: self.rec.next.as_ref().map_or(vec![], |n| n.paths.clone()),
        })
    }
}

impl Shown {
    pub(super) fn first(&self, id: TransferId) -> TransferId {
        self.first.get(&id).copied().unwrap_or(id)
    }
    pub(super) fn now(&self, id: TransferId) -> TransferId {
        self.now.get(&id).copied().unwrap_or(id)
    }
}

impl State {
    /// The transfer of this peer that goes on where the one with this id
    /// ended, or that would go on with it.
    pub(super) fn beside(&self, peer: &PeerId, id: &TransferId) -> Option<TransferId> {
        let mut theirs = self.transfers.values().filter(|t| t.rec.peer == *peer);
        let beside = |t: &&Transfer| {
            let part = t.manifest.part.as_ref();
            part.is_some_and(|p| p.before() == Some(*id) || p.next() == Some(*id))
        };
        theirs.find(beside).map(|t| t.rec.id)
    }

    /// Parts that are to be prepared: not for the parts of one that's over, and
    /// those that are being prepared for one are let go. Also whether they're
    /// saved already.
    fn parts_due(&mut self) -> (Vec<PendingSend>, Vec<(TransferId, bool)>) {
        let ours = self
            .transfers
            .going()
            .filter(|t| t.rec.role == Role::Sender);
        let due = ours.filter(|t| matches!(t.rec.status, Status::Active | Status::PartDone));
        let due: Vec<_> = due
            .filter_map(|t| Some((t.prepares(), t.rec.next.clone()?, t.anyway)))
            .collect();
        let going: HashSet<_> = due.iter().map(|(_, next, _)| next.id).collect();
        let mut over = Vec::new();
        self.preparing.retain(|id, p| {
            let keep = !p.pending.later() || going.contains(id);
            if !keep {
                p.progress.cancel.store(true, Ordering::Relaxed);
                over.push((*id, p.ready.is_some()));
            }
            keep
        });
        let mut new = Vec::new();
        for (now, next, anyway) in due {
            if now && !self.preparing.contains_key(&next.id) {
                let mut p = Prep::new(next.clone());
                p.ahead.anyway = anyway;
                self.preparing.insert(next.id, p);
                new.push(next);
            }
        }
        (new, over)
    }
}

impl PendingSend {
    /// Not the first part: its user knows it as that one.
    pub(super) fn later(&self) -> bool {
        self.part.is_some()
    }

    pub(super) fn before(&self) -> Option<TransferId> {
        self.part.as_ref()?.part.before()
    }
}

impl Node {
    /// Where the transfer that a user calls this is at.
    pub(super) fn now(&self, id: TransferId) -> TransferId {
        self.inner.shown.read().unwrap().now(id)
    }

    /// The first files of a send, and what's needed to go on from there.
    pub(super) fn first_files(
        &self,
        paths: &[PathBuf],
        anyway: bool,
        drives: &Arc<Drives>,
    ) -> Result<(Vec<(SourceFile, u64)>, Ahead)> {
        #[cfg(all(test, target_os = "linux"))]
        paths.iter().for_each(|p| disk::answers(&disk::listed(p)));
        let mut walk = Sources::new(paths, None)?;
        walk.lenient = anyway.then_some(true);
        walk.drives = drives.clone();
        let found = walk.part(self.inner.cfg.part_list, manifest::MAX_CHUNKS)?;
        let passed = walk.passed;
        let ahead = Ahead {
            found: found.files.len() as u64,
            walk: found.more.is_some().then_some(walk),
            more: found.more,
            passed,
            anyway,
            ..Ahead::default()
        };
        Ok((found.files, ahead))
    }

    /// Get the next parts ready of what's on its way.
    pub(super) fn prepare_parts(&self) {
        for next in self.parts_due() {
            let node = self.clone();
            tokio::spawn(async move { node.prepare_part(next).await });
        }
    }

    pub(super) fn parts_due(&self) -> Vec<PendingSend> {
        if self.is_shut_down() {
            return Vec::new();
        }
        let (due, over) = self.inner.st.lock().unwrap().parts_due();
        for (id, saved) in over {
            let _ = std::fs::remove_dir_all(self.made(&id));
            if saved {
                let _ = self.inner.store.delete_transfer(&id);
            }
        }
        due
    }

    /// Prepare a part, and offer it if it's its turn.
    pub(super) async fn prepare_part(&self, next: PendingSend) {
        let (id, before) = (next.id, next.before());
        let done = async {
            self.find_part(next).await?;
            self.prepare(id).await
        };
        let (Err(e), Some(before)) = (done.await, before) else {
            return;
        };
        self.stuck(&before, &id, e);
    }

    /// The part after `before` can't be prepared: it's tried again. If that's all
    /// there's left to do, it's for the user to know.
    fn stuck(&self, before: &TransferId, id: &TransferId, e: Error) {
        let gone = self.inner.st.lock().unwrap().preparing.remove(id);
        let _ = std::fs::remove_dir_all(self.made(id));
        if gone.is_none() || self.is_shut_down() || matches!(e, Error::Cancelled(_)) {
            return;
        }
        tracing::warn!("the part {id} can't be prepared: {e}");
        let tell = self.with(before, |t| {
            t.later = Some(Later::after(t.later.as_ref()));
            let done = t.rec.status == Status::PartDone;
            let tell = done && (!t.rec.paused_local || t.waits_for_next());
            t.rec
                .next
                .as_ref()
                .filter(|_| tell)
                .map(|n| n.paths.clone())
        });
        if let Some(paths) = tell.flatten() {
            let unread = matches!(e, Error::Unreadable(..) | Error::Away(_));
            let passes = unread && paths.iter().any(|p| p.exists());
            let resume = match passes {
                true => "go on without what can't be read by then",
                false => "do that at once",
            };
            let why = format!("The next files can't be sent yet: {e}. Paused: it's tried again now and then. Resume to {resume}.");
            self.pause_with_reason(*before, why);
        }
    }

    async fn find_part(&self, next: PendingSend) -> Result<()> {
        let Some(NextPart {
            part,
            from,
            found: past,
        }) = next.part.clone()
        else {
            return Ok(());
        };
        let (walk, anyway) = {
            let mut st = self.inner.st.lock().unwrap();
            let anyway = st.preparing.get(&next.id).is_some_and(|p| p.ahead.anyway);
            let before = part.before().and_then(|id| st.transfers.get_mut(&id));
            (before.and_then(|t| t.walk.take()), anyway)
        };
        let room = self.inner.cfg.part_list;
        let paths = next.paths.clone();
        let drives = self.inner.drives.only(&next.drives);
        let (found, walk) = tokio::task::spawn_blocking(move || -> Result<(Found, Sources)> {
            let mut walk = match walk {
                Some(walk) => walk,
                None => {
                    let mut walk = Sources::new(&paths, Some(&from))?;
                    walk.drives = drives;
                    walk
                }
            };
            // Folders that can be read at the start can't always be later.
            walk.lenient = Some(anyway);
            Ok((walk.part(room, manifest::MAX_CHUNKS)?, walk))
        })
        .await
        .map_err(|e| Error::Other(e.to_string()))??;
        let mut st = self.inner.st.lock().unwrap();
        let p = st.preparing.get_mut(&next.id);
        let p = p.ok_or_else(|| Error::Cancelled("the transfer is over".into()))?;
        p.pending.drives = walk.drives.waited();
        p.ahead = Ahead {
            walk: found.more.is_some().then_some(walk),
            more: found.more,
            found: past + found.files.len() as u64,
            all: (part.files, part.bytes),
            passed: Passed::default(),
            anyway,
        };
        p.list(found.files);
        Ok(())
    }

    /// Count the files that follow the first part, unless there are none.
    pub(super) async fn count_all(
        &self,
        id: &TransferId,
        progress: &Arc<manifest::HashProgress>,
    ) -> Result<()> {
        let (paths, more, mut all, anyway, drives) = {
            let mut st = self.inner.st.lock().unwrap();
            let p = st.prep(id, progress).ok_or_else(stopped)?;
            let Some(more) = p.ahead.more.clone().filter(|_| !p.pending.later()) else {
                return Ok(());
            };
            let bytes = p.files.iter().map(|f| f.2).sum::<u64>();
            let all = (p.ahead.found, bytes);
            let drives = self.inner.drives.only(&p.pending.drives);
            (p.pending.paths.clone(), more, all, p.ahead.anyway, drives)
        };
        let reads = progress.clone();
        let counted = tokio::task::spawn_blocking(move || -> Result<_> {
            let mut walk = Sources::new(&paths, Some(&more))?;
            walk.lenient = anyway.then_some(true);
            walk.drives = drives;
            for file in &mut walk {
                if reads.cancel.load(Ordering::Relaxed) {
                    return Err(stopped());
                }
                let size = std::fs::metadata(&file?.path).map_or(0, |m| m.len());
                all.0 += 1;
                all.1 += size;
            }
            Ok((all, walk.passed, walk.drives.waited()))
        })
        .await;
        let (all, passed, drives) = joined(counted)?;
        if let Some(p) = self.inner.st.lock().unwrap().prep(id, progress) {
            p.pending.drives = drives;
            p.ahead.all = all;
            p.ahead.passed += passed;
        }
        Ok(())
    }

    /// Offer the next part, if all of this one is there and that one is ready.
    pub(super) fn turn(&self, id: &TransferId) {
        let mut guard = self.inner.st.lock().unwrap();
        let st = &mut *guard;
        let done = |t: &&Transfer| t.rec.role == Role::Sender && t.rec.status == Status::PartDone;
        let Some(t) = st.transfers.get_mut(id).filter(|t| done(&&**t)) else {
            return;
        };
        let Some(next) = t.rec.next.as_ref().map(|n| n.id) else {
            return;
        };
        let ready = st.preparing.get_mut(&next).and_then(|p| p.ready.take());
        let Some(mut ready) = ready else {
            return;
        };
        if t.waits_for_next() {
            t.rec.paused_local = false;
            t.rec.paused_reason = None;
        }
        t.hand_over(&mut ready.rec);
        let again = t.pause_reassert;
        if let Err(e) = self.offer(st, ready) {
            let _ = self.inner.store.delete_transfer(&next);
            drop(guard);
            return self.stuck(id, &next, e);
        }
        let t = st.transfers.get_mut(&next).unwrap();
        t.pause_reassert = again;
        let (peer, why) = (t.rec.peer, t.pause_why());
        // What it knows of a pause is of the part before.
        st.send_pause(&peer, next, why);
        if let Err(e) = self.forget(st, id, true) {
            tracing::warn!("forgetting the part {id}: {e}");
        }
        drop(guard);
        self.emit_update(&next);
    }

    /// What an offer from `peer` is.
    pub(super) fn follows(&self, st: &State, m: &Manifest) -> Follows {
        let id = m.transfer_id;
        let part = m.part.as_ref();
        let first = part.map_or(id, |p| p.first);
        let before = part.and_then(|p| p.before());
        let ours = |t: &&Transfer| t.rec.peer == m.sender && t.rec.role == Role::Receiver;
        let Some(t) = before.and_then(|b| st.transfers.get(&b)).filter(ours) else {
            // One that's further by now, or that isn't theirs.
            let taken = self.inner.shown.read().unwrap().now.contains_key(&first);
            let taken = taken || st.transfers.contains_key(&first);
            let taken =
                taken || st.preparing.contains_key(&first) || st.preparing.contains_key(&id);
            return if taken {
                Follows::No(None)
            } else {
                Follows::New
            };
        };
        let refuse = |reason: String| {
            let control = Control::Cancel { reason };
            Follows::No(Some(Msg::Control { id, control }))
        };
        match &t.rec.status {
            Status::PartDone => {}
            Status::Cancelled { reason, .. } | Status::Rejected { reason } => {
                return refuse(reason.clone())
            }
            _ => return refuse("the part before it isn't all there".into()),
        }
        // Files change while others are sent.
        let some = |n: u64| n.saturating_add(n / 10);
        let behind = t.behind();
        let agreed = behind.agreed.is_some_and(|(files, bytes)| {
            behind.files + m.files.len() as u64 <= some(files)
                && behind.bytes.saturating_add(m.total_size()) <= some(bytes)
        });
        Follows::On(t.rec.id, agreed)
    }

    /// Take the place of the part before, whose user already said yes to this
    /// one if it's `agreed`.
    pub(super) fn follow(
        &self,
        st: &mut State,
        before: &TransferId,
        t: &mut Transfer,
        agreed: bool,
    ) {
        let b = &st.transfers[before];
        b.hand_over(&mut t.rec);
        if let (Some(new), Some(old)) = (&mut t.swarm, &b.swarm) {
            let were = b.manifest.share.as_ref().map_or(&[][..], |s| &s.with);
            new.follows(old, were, b.manifest.total_size());
        }
        t.is_on(b.staging.drives.clone());
        t.pause_reassert = b.pause_reassert;
        if agreed {
            let all = (0..t.manifest.files.len() as u32).collect();
            let dest = t
                .rec
                .dest_dir
                .clone()
                .unwrap_or_else(|| self.download_dir());
            let there = t.rec.there;
            t.take(all, (dest, there));
            t.held = self.inner.policy.holding() && !t.rec.allow_metered;
        }
    }

    /// From now on it's there, for whoever asks for it by its first part too.
    pub(super) fn keep(&self, st: &mut State, t: Transfer) {
        self.inner.shown.write().unwrap().add(&t);
        st.transfers.insert(t.rec.id, t);
    }
}

impl Shown {
    pub(super) fn add(&mut self, t: &Transfer) {
        let (id, first) = (t.rec.id, t.shown());
        if id != first {
            self.first.insert(id, first);
            self.now.insert(first, id);
        }
    }

    pub(super) fn forget(&mut self, t: &Transfer) {
        let first = t.shown();
        if self.now.get(&first) == Some(&t.rec.id) {
            self.now.remove(&first);
            self.first.retain(|_, f| *f != first);
        }
    }
}

/// Of the parts, only the last one that was offered is needed.
pub(super) fn latest(all: &mut Transfers) -> Vec<TransferId> {
    let before = |t: &Transfer| t.manifest.part.as_ref()?.before();
    let mut over: Vec<_> = all.values().filter_map(before).collect();
    over.retain(|id| all.remove(id).is_some());
    over
}
