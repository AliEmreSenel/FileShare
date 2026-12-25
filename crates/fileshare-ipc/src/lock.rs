//! One FileShare for each state folder: two would undo what the other does.
//! Who runs it holds `daemon.lock` there, and says in `daemon.addr` where it's
//! reached. In a browser the page sees to that, as another tab has the same
//! files.

use crate::{endpoint::default_endpoint_with_state, Endpoint};
use std::{
    fs::File,
    io::{self, Write},
    path::{Path, PathBuf},
};

pub struct InstanceLock {
    /// Locked as long as it's open.
    _file: File,
    address: PathBuf,
}

fn address(state_dir: &Path) -> PathBuf {
    state_dir.join("daemon.addr")
}

/// Where the FileShare of this folder is reached, or would be.
pub fn endpoint_of(state_dir: &Path) -> Endpoint {
    match std::fs::read_to_string(address(state_dir)) {
        Ok(at) if !at.trim().is_empty() => Endpoint::from_user_arg(at.trim()),
        _ => default_endpoint_with_state(state_dir),
    }
}

impl InstanceLock {
    pub fn acquire(state_dir: &Path) -> io::Result<Self> {
        std::fs::create_dir_all(state_dir)?;
        let mut file = File::options()
            .write(true)
            .create(true)
            .truncate(false)
            .open(state_dir.join("daemon.lock"))?;
        #[cfg(not(target_os = "wasi"))]
        file.try_lock().map_err(io::Error::from)?;
        file.set_len(0)?;
        #[cfg(not(target_os = "wasi"))]
        writeln!(file, "{}", std::process::id())?;
        file.flush()?;
        Ok(Self {
            _file: file,
            address: address(state_dir),
        })
    }

    /// Others reach it here.
    pub fn listens_at(&self, endpoint: &Endpoint) {
        if let Err(e) = std::fs::write(&self.address, endpoint.to_string()) {
            tracing::warn!("{}: {e}", self.address.display());
        }
    }
}

impl Drop for InstanceLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.address);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exclusive_instance_lock_blocks_second_instance() {
        let dir = tempfile::tempdir().unwrap();
        let first = InstanceLock::acquire(dir.path()).unwrap();
        let usual = endpoint_of(dir.path());
        let other = Endpoint::from_user_arg("somewhere-else");
        first.listens_at(&other);
        assert_eq!(endpoint_of(dir.path()), other);
        assert!(InstanceLock::acquire(dir.path()).is_err());
        assert_eq!(endpoint_of(dir.path()), other);
        drop(first);
        assert_eq!(endpoint_of(dir.path()), usual);
        InstanceLock::acquire(dir.path()).unwrap();
    }
}
