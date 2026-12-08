//! Where the device key lives. The key is the device's identity on every
//! transport and to every contact, so losing it means re-adding everyone.
//!
//! It is always kept in `<state>/identity.key` (mode 0600). With
//! [`crate::DaemonOptions::keychain`], it is also kept in the system keychain
//! on macOS, iOS and Windows, and the keychain copy wins: on iOS it outlives
//! deleting and reinstalling the app, which wipes the state directory.

use fileshare_core::{Identity, Result};
use std::path::Path;

pub fn load_identity(path: &Path, keychain: bool) -> Result<Identity> {
    #[cfg(any(target_os = "macos", target_os = "ios", windows))]
    if keychain {
        return keychain::load(path);
    }
    let _ = keychain;
    Identity::load_or_create(path)
}

#[cfg(any(target_os = "macos", target_os = "ios", windows))]
mod keychain {
    use super::*;

    const SERVICE: &str = "io.fileshare.device-key";
    const ACCOUNT: &str = "default";

    pub fn load(path: &Path) -> Result<Identity> {
        let entry = match keyring::Entry::new(SERVICE, ACCOUNT) {
            Ok(e) => e,
            Err(e) => {
                tracing::warn!("system keychain unavailable ({e}); keeping the device key in a file only");
                return Identity::load_or_create(path);
            }
        };
        match entry.get_secret() {
            Ok(secret) => match <[u8; 32]>::try_from(secret.as_slice()) {
                Ok(seed) => {
                    let id = Identity::from_seed(seed);
                    restore_file(path, &id);
                    return Ok(id);
                }
                Err(_) => tracing::warn!("ignoring a malformed device key in the system keychain"),
            },
            Err(keyring::Error::NoEntry) => {}
            Err(e) => {
                tracing::warn!("could not read the system keychain ({e}); using the key file");
                return Identity::load_or_create(path);
            }
        }
        let id = Identity::load_or_create(path)?;
        if let Err(e) = entry.set_secret(&id.seed()) {
            tracing::warn!("could not save the device key to the system keychain: {e}");
        }
        Ok(id)
    }

    /// Make the file match the keychain (after a reinstall it is missing).
    fn restore_file(path: &Path, id: &Identity) {
        if let Ok(bytes) = std::fs::read(path) {
            if bytes.as_slice() == id.seed().as_slice() {
                return;
            }
            let old = path.with_extension("key.replaced");
            tracing::warn!("{} differs from the keychain key; moving it to {}", path.display(), old.display());
            let _ = std::fs::rename(path, &old);
        }
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        if let Err(e) = fileshare_core::store::write_atomic(path, &id.seed()) {
            tracing::warn!("could not write {}: {e}", path.display());
            return;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
    }
}
