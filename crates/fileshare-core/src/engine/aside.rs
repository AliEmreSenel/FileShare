//! Files that can't be saved for a reason that's about nothing else: a name too
//! long for the disk, say. They're put aside until all others are there, and
//! tried once more. Then their user is asked, as someone may do something about
//! it. If more parts follow, they do without waiting for that.

use super::*;
use std::io::ErrorKind;

#[derive(Debug, Default, PartialEq)]
pub(super) struct Aside {
    /// And why.
    pub which: BTreeMap<u32, String>,
    /// Those that the user knows of, and wanted to be tried once more.
    pub told: BTreeSet<u32>,
    /// All others are there, and these are being tried.
    pub last: bool,
}

impl Transfer {
    /// A file couldn't be written, or `placed` where it belongs.
    pub(super) fn not_saved(&mut self, f: u32, e: &Error, placed: bool) -> Option<Stop> {
        let Some(why) = self.why_only(f, e, placed) else {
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
    fn why_only(&self, f: u32, e: &Error, placed: bool) -> Option<&'static str> {
        let Error::Io(e) = e else {
            return None;
        };
        let allowed = || {
            let dest = self.rec.dest_dir.as_deref()?;
            let at = dest.join(&self.manifest.files[f as usize].path);
            Some(at.parent()? == dest || !at.parent()?.exists())
        };
        match e.kind() {
            ErrorKind::FileTooLarge => Some("it's larger than any file on that disk can be"),
            _ if !placed => None,
            ErrorKind::InvalidFilename => Some("its name is too long for that disk"),
            ErrorKind::NotADirectory | ErrorKind::AlreadyExists => {
                Some("there's a file where its folder belongs")
            }
            ErrorKind::PermissionDenied if allowed() == Some(false) => {
                Some("FileShare isn't allowed to write to its folder")
            }
            _ => None,
        }
    }

    /// Nothing else is left to do.
    pub(super) fn only_aside(&self) -> bool {
        let done = |f: u32| {
            self.rec.finished[f as usize].is_some()
                || self.priority(f) == FilePriority::Skip
                || self.aside.which.contains_key(&f)
        };
        !self.aside.which.is_empty()
            && self.rec.status == Status::Active
            && !self.rec.paused_local
            && self.folder == Folder::There
            && !self.finishing
            && self.unsettled.is_empty()
            && self.live_files().all(done)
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

    /// For the sender: what will never be there, though all of it was sent.
    pub(super) fn unplaced(&self) -> impl Iterator<Item = Msg> + '_ {
        // Or it was tried again since that was noted.
        let is = |f: &&u32| self.rec.role == Role::Receiver && self.rec.failed.contains_key(f);
        let ours = self.rec.unplaced.iter().filter(is);
        ours.filter_map(|&f| self.unlisted(self.rec.id, f))
    }
}
