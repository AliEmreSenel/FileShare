//! Files that can't be saved, or read, for a reason that's about nothing else: a
//! name too long for the disk, say, or it was moved. They're put aside until all
//! others are there, and tried once more. Then their user is asked, as someone
//! may do something about it. If more parts follow, they do without waiting for
//! that.

use super::*;
use std::io::ErrorKind;

#[derive(Debug, Default, PartialEq)]
pub(super) struct Aside {
    /// Receiver: those that can't be saved, and why.
    pub which: BTreeMap<u32, String>,
    /// Sender: those that can't be read, from which chunk on, and why. The
    /// receiver knows.
    pub unread: BTreeMap<u32, (u64, String)>,
    /// Receiver: the same, as the sender says.
    pub theirs: BTreeSet<u32>,
    /// It was told that nothing else is left.
    pub said: bool,
    /// Those that the user knows of, and wanted to be tried once more.
    pub told: BTreeSet<u32>,
    /// Sender: how many of them were looked for, and how many were back.
    pub looked: usize,
    pub back: usize,
    /// All others are there, and these are being tried.
    pub last: bool,
}

/// A file can't get its place as its folder is closed to us. The one that all
/// are received in isn't.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct ItsFolder(std::io::Error);

/// Asks the disk whether that's why a file couldn't be moved.
pub(super) fn if_its_folder(e: std::io::Error, from: &Path, to: &Path) -> std::io::Error {
    let all = from.parent().and_then(|staging| staging.parent());
    let its = to.parent().filter(|dir| Some(*dir) != all);
    let closed = e.kind() == ErrorKind::PermissionDenied && its.is_some_and(|dir| dir.exists());
    match closed {
        true => std::io::Error::new(e.kind(), ItsFolder(e)),
        false => e,
    }
}

impl Aside {
    /// Sender: those that its user knows of, and that it's paused for.
    pub fn told_unread(&self) -> impl Iterator<Item = (&u32, &(u64, String))> {
        self.unread.iter().filter(|(f, _)| self.told.contains(f))
    }
}

impl Transfer {
    /// A file couldn't be written, or `placed` where it belongs.
    pub(super) fn not_saved(&mut self, f: u32, e: &Error, placed: bool) -> Option<Stop> {
        let Some(why) = Self::why_only(e, placed) else {
            let doing = if placed { "move it into" } else { "save into" };
            return self.stop(f, e, doing);
        };
        let path = &self.manifest.files[f as usize].path;
        let why = format!("\"{path}\" can't be saved here: {why}.");
        tracing::warn!("{why} ({e})");
        self.aside.which.insert(f, why);
        self.open = None;
        self.inflight.retain(|(of, _), _| *of != f);
        if let Some(Some(rf)) = self.files.get_mut(f as usize) {
            rf.close();
        }
        self.leave_aside()
    }

    /// What's wrong with this file, unless it may be so with all of them.
    fn why_only(e: &Error, placed: bool) -> Option<&'static str> {
        let Error::Io(e) = e else {
            return None;
        };
        let its = || e.get_ref().is_some_and(|e| e.is::<ItsFolder>());
        match e.kind() {
            ErrorKind::FileTooLarge => Some("it's larger than any file on that disk can be"),
            _ if !placed => None,
            ErrorKind::InvalidFilename => Some("its name is too long for that disk"),
            ErrorKind::NotADirectory | ErrorKind::AlreadyExists => {
                Some("there's a file where its folder belongs")
            }
            ErrorKind::PermissionDenied if its() => {
                Some("FileShare isn't allowed to write to its folder")
            }
            _ => None,
        }
    }

    /// Nothing but these is left to do.
    fn only(&self, these: impl Fn(u32) -> bool) -> bool {
        let done = |f: u32| {
            self.rec.finished[f as usize].is_some()
                || self.priority(f) == FilePriority::Skip
                || self.aside.which.contains_key(&f)
        };
        self.rec.status == Status::Active
            && !self.rec.paused_local
            && self.folder == Folder::There
            && !self.finishing
            && self.unsettled.is_empty()
            && self.live_files().all(|f| done(f) || these(f))
    }

    pub(super) fn only_aside(&self) -> bool {
        !self.aside.which.is_empty() && self.only(|_| false)
    }

    /// All else is there: try these once more.
    pub(super) fn try_aside(&mut self) {
        self.aside.which.clear();
        self.aside.last = true;
        self.open = None;
    }

    /// If they still can't be saved, ask what's to become of them, or go on
    /// without them.
    pub(super) fn leave_aside(&mut self) -> Option<Stop> {
        if !self.aside.last || !self.only_aside() {
            return None;
        }
        let Aside { which, told, .. } = std::mem::take(&mut self.aside);
        if self.manifest.part.is_some() || which.keys().all(|f| told.contains(f)) {
            self.rec.unplaced.extend(which.keys());
            self.unsettled.extend(which);
            return None;
        }
        let mut why = which.values().next()?.clone();
        if which.len() > 1 {
            why += &format!(" Nor can {} more.", which.len() - 1);
        }
        self.aside.told = which.into_keys().collect();
        Some(Stop::Pause(format!(
            "{why} Paused: resume to try once more, and to go on without what still can't be."
        )))
    }

    /// Sender: a file can't be read, and it may be over later. What to say.
    /// Nothing if its user knows, and wants to go on without it.
    pub(super) fn not_read(&mut self, file: u32, index: u64, why: String) -> Option<Msg> {
        if self.aside.told.contains(&file) {
            return None;
        }
        self.others_wait |= self.aside.unread.insert(file, (index, why)).is_none();
        let id = self.rec.id;
        Some(Msg::Later { id, file })
    }

    /// Receiver: the sender can't read that one for now.
    pub(super) fn later(&mut self, file: u32) {
        self.others_wait |= self.aside.theirs.insert(file);
        self.open = None;
        self.inflight.retain(|(f, _), _| *f != file);
        self.hash_inflight.remove(&file);
    }

    /// Sender: those that can't be read, for one who may not know it.
    pub(super) fn not_now(&self) -> impl Iterator<Item = Msg> + '_ {
        let id = self.rec.id;
        let unread = self.aside.told_unread();
        unread.map(move |(&file, _)| Msg::Later { id, file })
    }

    /// Sender: it's paused for others only, and this one could be sent.
    pub(super) fn waits_without(&self, file: u32) -> bool {
        let Aside { unread, .. } = &self.aside;
        self.rec.paused_reason.is_some()
            && self.aside.told_unread().next().is_some()
            && !unread.contains_key(&file)
    }

    /// Receiver: the sender waits for files it can't read. If one is wanted (by
    /// now) that isn't one of those, it has to know.
    pub(super) fn wants_another(&self) -> Option<Msg> {
        if self.rec.role != Role::Receiver || self.rec.status != Status::Active {
            return None;
        }
        let here = |f: u32| self.files[f as usize].as_ref();
        let more = |f: &u32| here(*f).is_none_or(|rf| !rf.bitmap.is_full());
        let file = self.to_get().into_iter().find(more)?;
        let id = self.rec.id;
        (!self.local_paused()).then_some(Msg::Later { id, file })
    }

    /// Receiver: if only those are left the sender has to know, once.
    pub(super) fn only_theirs(&mut self) -> Option<Msg> {
        let Aside { theirs, said, .. } = &self.aside;
        if theirs.is_empty() || *said || self.local_paused() || self.rec.paused_remote {
            return None;
        }
        if !self.only(|f| theirs.contains(&f)) {
            return None;
        }
        let (id, file) = (self.rec.id, *theirs.first()?);
        self.aside.said = true;
        Some(Msg::Later { id, file })
    }

    /// Why this one waits for the others.
    pub(super) fn why_aside(&self, file: u32) -> Option<String> {
        let Aside { which, unread, .. } = &self.aside;
        let ours = which.get(&file).or(unread.get(&file).map(|(_, why)| why));
        let theirs = || "The sending device can't read it right now.".to_string();
        let theirs = self.aside.theirs.contains(&file).then(theirs);
        ours.cloned().or(theirs)
    }

    /// Sender: they have all but those that can't be read. What to tell its
    /// user, unless they only have to ask once more.
    pub(super) fn only_unread(&mut self) -> Option<String> {
        let Aside { unread, told, .. } = &mut self.aside;
        let new = unread.iter().filter(|(f, _)| !told.contains(f));
        let new: BTreeMap<u32, String> = new.map(|(f, (_, why))| (*f, why.clone())).collect();
        let (f, why) = new.first_key_value()?;
        if self.manifest.part.is_some() {
            unread.clear();
            self.others_wait = true;
            let new = new
                .into_iter()
                .map(|(f, why)| (f, manifest::not_sent(&why)));
            self.unsettled.extend(new);
            return None;
        }
        let dir = self.rec.sources[*f as usize].parent()?.display();
        let more = match new.len() {
            1 => String::new(),
            n => format!(" The same goes for {} more.", n - 1),
        };
        let why = format!("In {dir}, {why}.{more} Paused: it goes on by itself once that's over. Resume to go on without what can't be read.");
        *told = new.into_keys().collect();
        Some(why)
    }

    /// For the sender: what will never be there, though all of it was sent.
    pub(super) fn unplaced(&self) -> impl Iterator<Item = Msg> + '_ {
        // Or it was tried again since that was noted.
        let is = |f: &&u32| self.rec.role == Role::Receiver && self.rec.failed.contains_key(f);
        let ours = self.rec.unplaced.iter().filter(is);
        ours.filter_map(|&f| self.unlisted(self.rec.id, f))
    }
}
