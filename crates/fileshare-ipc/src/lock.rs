//! One FileShare for each state folder: two would undo what the other does.
//! Who runs it holds `daemon.lock` there, and says in `daemon.addr` where it's
//! reached. In a browser the page sees to that, as another tab has the same
//! files.

use crate::{endpoint::default_endpoint_with_state, Endpoint};
use std::{
    fs::File,
    io,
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

/// The user's settings file (`<config dir>/fileshare/daemon.toml`).
pub fn default_config_path() -> PathBuf {
    let set =
        |var| Some(PathBuf::from(std::env::var_os(var)?)).filter(|p| !p.as_os_str().is_empty());
    let home = || set("HOME").or(set("USERPROFILE")).unwrap_or(".".into());
    let base = set("XDG_CONFIG_HOME").unwrap_or_else(|| {
        if cfg!(target_os = "macos") {
            home().join("Library/Application Support")
        } else if cfg!(windows) {
            set("APPDATA").unwrap_or_else(home)
        } else {
            home().join(".config")
        }
    });
    base.join("fileshare").join("daemon.toml")
}

/// The folder of the user's FileShare, or of the one with these settings: they
/// may say that it's elsewhere.
pub fn state_dir(config: Option<&Path>) -> PathBuf {
    let config = config.map_or_else(default_config_path, Path::to_path_buf);
    let set = std::fs::read_to_string(config).ok();
    let set = set.and_then(|text| text.parse::<toml::Table>().ok());
    let set = set.and_then(|t| Some(t.get("node")?.get("state_dir")?.as_str()?.into()));
    set.unwrap_or_else(|| fileshare_core::engine::default_dirs("fileshare").0)
}

/// Where the FileShare of this folder is reached, or would be.
pub fn endpoint_of(state_dir: &Path) -> Endpoint {
    match std::fs::read_to_string(address(state_dir)) {
        Ok(at) if !at.trim().is_empty() => Endpoint::from_user_arg(at.trim()),
        _ => default_endpoint_with_state(state_dir),
    }
}

/// Another FileShare has the folder. Anything else is a problem with it.
pub fn is_taken(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::WouldBlock
}

impl InstanceLock {
    pub fn acquire(state_dir: &Path) -> io::Result<Self> {
        std::fs::create_dir_all(state_dir)?;
        let file = File::options()
            .write(true)
            .create(true)
            .truncate(false)
            .open(state_dir.join("daemon.lock"))?;
        #[cfg(not(target_os = "wasi"))]
        file.try_lock().map_err(io::Error::from)?;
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
        assert!(InstanceLock::acquire(dir.path()).is_err_and(|e| is_taken(&e)));
        let file = dir.path().join("daemon.lock");
        assert!(InstanceLock::acquire(&file).is_err_and(|e| !is_taken(&e)));
        assert_eq!(endpoint_of(dir.path()), other);
        drop(first);
        assert_eq!(endpoint_of(dir.path()), usual);
        InstanceLock::acquire(dir.path()).unwrap();
    }

    /// What's meant for someone else mustn't reach the user's own.
    #[test]
    fn each_folder_is_someone_else() {
        let dir = tempfile::tempdir().unwrap();
        let [a, b] = ["a", "b"].map(|name| dir.path().join(name).join("x".repeat(100)));
        let all = [&state_dir(None), dir.path(), &a, &b].map(endpoint_of);
        for (i, at) in all.iter().enumerate() {
            assert!(!all[..i].contains(at), "{at}");
        }
        let config = dir.path().join("daemon.toml");
        std::fs::write(&config, format!("[node]\nstate_dir = {a:?}")).unwrap();
        assert_eq!(state_dir(Some(&config)), a);
    }
}
