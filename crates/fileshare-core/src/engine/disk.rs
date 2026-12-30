//! A disk that hangs, for tests, and that nobody waits for one while others need
//! what they have.

use std::{
    cell::Cell,
    path::{Path, PathBuf},
    sync::{Condvar, Mutex, MutexGuard},
};

thread_local! {
    /// How much is locked that others need.
    static LOCKED: Cell<usize> = const { Cell::new(0) };
}

/// Nobody may wait for the disk while they have this.
pub struct Locked<T>(Mutex<T>);
pub struct Guard<'a, T>(MutexGuard<'a, T>);

impl<T> Locked<T> {
    pub fn new(what: T) -> Self {
        Self(Mutex::new(what))
    }

    pub fn lock(&self) -> Result<Guard<'_, T>, String> {
        let guard = self.0.lock().map_err(|e| e.to_string())?;
        LOCKED.set(LOCKED.get() + 1);
        Ok(Guard(guard))
    }
}

impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {
        LOCKED.set(LOCKED.get() - 1);
    }
}

impl<T> std::ops::Deref for Guard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T> std::ops::DerefMut for Guard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

/// Folders on a disk that doesn't answer, whoever asks.
static HANGS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
static ANSWERS: Condvar = Condvar::new();

/// What's in this folder can't be read or written as long as this is kept.
pub struct Hangs(PathBuf);

impl Hangs {
    pub fn new(dir: &Path) -> Self {
        HANGS.lock().unwrap().push(dir.into());
        Self(dir.into())
    }
}

impl Drop for Hangs {
    fn drop(&mut self) {
        HANGS.lock().unwrap().retain(|dir| *dir != self.0);
        ANSWERS.notify_all();
    }
}

/// Wait until it does.
pub fn answers(at: &Path) {
    let hangs = |all: &mut Vec<PathBuf>| all.iter().any(|dir| at.starts_with(dir));
    drop(ANSWERS.wait_while(HANGS.lock().unwrap(), hangs).unwrap());
}

/// What hangs if only looking for what's there does.
pub fn listed(at: &Path) -> PathBuf {
    let within = at.strip_prefix("/").unwrap_or(at);
    Path::new("listed").join(within)
}

/// Something's about to be asked of a disk that may take its time.
pub fn waits() {
    assert_eq!(LOCKED.get(), 0, "all wait for the disk");
}

/// But at the end nothing else is left to do.
pub fn may_wait<R>(what: impl FnOnce() -> R) -> R {
    struct Again(usize);
    impl Drop for Again {
        fn drop(&mut self) {
            LOCKED.set(self.0);
        }
    }
    let _again = Again(LOCKED.replace(0));
    what()
}
