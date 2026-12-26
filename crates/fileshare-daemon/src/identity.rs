//! Where the device key lives. The key is the device's identity on every
//! transport and to every contact, so losing it means re-adding everyone.
//!
//! It is always kept in `<state>/identity.key` (mode 0600), next to the
//! contacts who know it. With [`crate::DaemonOptions::keychain`], a copy is
//! kept in the system keychain on macOS, iOS, Windows, and Android, for when
//! the file is gone: on iOS it outlives deleting and reinstalling the app,
//! which wipes the state directory. On Linux it would add nothing, and
//! starting would wait for someone to unlock it.

use fileshare_core::{Error, Identity, Result};
use std::path::Path;

pub fn load_identity(path: &Path, keychain: bool) -> Result<Identity> {
    load_identity_named(path, "default", keychain)
}

pub fn load_identity_named(path: &Path, account: &str, keychain: bool) -> Result<Identity> {
    #[cfg(any(target_os = "macos", target_os = "ios", windows))]
    if keychain {
        return keychain::load(path, account);
    }
    #[cfg(target_os = "android")]
    if keychain {
        return android_keystore::load(path, account);
    }
    let _ = (keychain, account);
    Identity::load_or_create(path)
}

pub fn delete_identity_keychain(account: &str) {
    #[cfg(any(target_os = "macos", target_os = "ios", windows))]
    keychain::delete(account);
    #[cfg(target_os = "android")]
    android_keystore::delete(account);
    #[cfg(not(any(target_os = "macos", target_os = "ios", windows, target_os = "android")))]
    let _ = account;
}

/// The key at `path`, made if there's none anywhere, given the copy that's
/// `kept` elsewhere. It's to be kept there too, unless it's the same.
#[cfg_attr(
    not(any(target_os = "macos", target_os = "ios", windows, target_os = "android")),
    allow(dead_code)
)]
fn with_copy(path: &Path, kept: Option<[u8; 32]>) -> Result<Identity> {
    let here = std::fs::read(path);
    match (&here, kept) {
        // What's there can't be used.
        (Ok(here), Some(kept)) if here.len() != kept.len() => {
            let _ = std::fs::rename(path, path.with_extension("key.damaged"));
        }
        (Err(e), Some(_)) if e.kind() == std::io::ErrorKind::NotFound => {}
        _ => return Identity::load_or_create(path),
    }
    let id = Identity::from_seed(kept.expect("checked above"));
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    fileshare_core::store::write_atomic(path, &id.seed())?;
    Ok(id)
}

/// The same while it isn't known whether there's a copy. Who's been here before
/// isn't given a new key because of that.
#[cfg_attr(
    not(any(target_os = "macos", target_os = "ios", windows)),
    allow(dead_code)
)]
fn without_copy(path: &Path, why: impl std::fmt::Display) -> Result<Identity> {
    let mut around = path.ancestors().skip(1).take(2);
    let known = around.any(|dir| dir.join(crate::identities::IDENTITIES_FILE).exists());
    if known && !path.exists() {
        return Err(Error::Other(format!(
            "The key of this device is missing, and the copy in the keychain can't be read right now: {why}"
        )));
    }
    tracing::warn!("could not read the system keychain ({why}); using the key file");
    Identity::load_or_create(path)
}

/// Android: the seed is sealed with an AES key that never leaves the
/// Android Keystore (`KeystoreBridge` in the app, called over JNI). Without
/// the bridge (tests, a host without it) only the file is used.
#[cfg(target_os = "android")]
mod android_keystore {
    use super::*;
    use jni::{
        objects::{JByteArray, JClass, JObject, JValue},
        JNIEnv, JavaVM,
    };

    const BRIDGE: &str = "io.fileshare.desktop.KeystoreBridge";

    fn with_bridge<R>(
        f: impl FnOnce(&mut JNIEnv, &JClass, &JObject) -> jni::errors::Result<R>,
    ) -> Option<R> {
        let ctx = ndk_context::android_context();
        if ctx.vm().is_null() || ctx.context().is_null() {
            return None;
        }
        // SAFETY: the pointers come from the Android runtime via ndk-context
        // and stay valid for the life of the process.
        let vm = unsafe { JavaVM::from_raw(ctx.vm().cast()) }.ok()?;
        let mut env = vm.attach_current_thread().ok()?;
        let context = unsafe { JObject::from_raw(ctx.context().cast()) };
        let result = (|| {
            // App classes are not visible to FindClass on native threads;
            // load the bridge through the app's class loader.
            let loader = env
                .call_method(&context, "getClassLoader", "()Ljava/lang/ClassLoader;", &[])?
                .l()?;
            let name = env.new_string(BRIDGE)?;
            let class: JClass = env
                .call_method(
                    &loader,
                    "loadClass",
                    "(Ljava/lang/String;)Ljava/lang/Class;",
                    &[JValue::Object(&name)],
                )?
                .l()?
                .into();
            f(&mut env, &class, &context)
        })();
        if result.is_err() && env.exception_check().unwrap_or(false) {
            let _ = env.exception_clear();
        }
        // The context is a global reference owned by the runtime.
        std::mem::forget(context);
        result.ok()
    }

    fn unseal(slug: &str) -> Option<[u8; 32]> {
        with_bridge(|env, class, context| {
            let s = env.new_string(slug)?;
            let out = env
                .call_static_method(
                    class,
                    "unsealSeed",
                    "(Landroid/content/Context;Ljava/lang/String;)[B",
                    &[JValue::Object(context), JValue::Object(&s)],
                )?
                .l()?;
            if out.is_null() {
                return Ok(None);
            }
            let bytes = env.convert_byte_array(JByteArray::from(out))?;
            Ok(<[u8; 32]>::try_from(bytes.as_slice()).ok())
        })
        .flatten()
    }

    fn seal(slug: &str, seed: &[u8; 32]) -> bool {
        with_bridge(|env, class, context| {
            let s = env.new_string(slug)?;
            let arr = env.byte_array_from_slice(seed)?;
            env.call_static_method(
                class,
                "sealSeed",
                "(Landroid/content/Context;Ljava/lang/String;[B)Z",
                &[
                    JValue::Object(context),
                    JValue::Object(&s),
                    JValue::Object(&arr),
                ],
            )?
            .z()
        })
        .unwrap_or(false)
    }

    pub fn load(path: &Path, account: &str) -> Result<Identity> {
        let kept = unseal(account);
        let id = with_copy(path, kept)?;
        if kept != Some(id.seed()) && !seal(account, &id.seed()) {
            tracing::warn!("Android Keystore unavailable; keeping the device key in a file only");
        }
        Ok(id)
    }

    pub fn delete(account: &str) {
        let _ = with_bridge(|env, class, context| {
            let s = env.new_string(account)?;
            env.call_static_method(
                class,
                "deleteSeed",
                "(Landroid/content/Context;Ljava/lang/String;)V",
                &[JValue::Object(context), JValue::Object(&s)],
            )?;
            Ok(())
        });
    }
}

#[cfg(any(target_os = "macos", target_os = "ios", windows))]
mod keychain {
    use super::*;

    const SERVICE: &str = "io.fileshare.device-key";

    pub fn load(path: &Path, account: &str) -> Result<Identity> {
        let entry = match keyring::Entry::new(SERVICE, account) {
            Ok(e) => e,
            Err(e) => return without_copy(path, e),
        };
        let kept = match entry.get_secret() {
            Ok(secret) => <[u8; 32]>::try_from(secret.as_slice()).ok(),
            Err(keyring::Error::NoEntry) => None,
            Err(e) => return without_copy(path, e),
        };
        let id = with_copy(path, kept)?;
        if kept != Some(id.seed()) {
            if let Err(e) = entry.set_secret(&id.seed()) {
                tracing::warn!("could not save the device key to the system keychain: {e}");
            }
        }
        Ok(id)
    }

    pub fn delete(account: &str) {
        if let Ok(entry) = keyring::Entry::new(SERVICE, account) {
            let _ = entry.delete_credential();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Contacts know the key in the folder they're in. The copy is for when
    /// there's none.
    #[test]
    fn the_key_next_to_the_contacts_counts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state/identity.key");
        let [copy, other] = [(); 2].map(|_| Identity::generate().seed());
        let file = || std::fs::read(&path).unwrap();
        let key = |kept| {
            let id = with_copy(&path, kept).unwrap();
            assert_eq!(id.seed().as_slice(), file());
            id.seed()
        };
        // A new device.
        let mine = key(None);
        assert_eq!([key(None), key(Some(mine))], [mine; 2]);
        // The app was deleted, and is back.
        std::fs::remove_dir_all(dir.path().join("state")).unwrap();
        assert_eq!(key(Some(copy)), copy);
        // The folder is of another device: a backup, say.
        std::fs::write(&path, other).unwrap();
        assert_eq!(key(Some(copy)), other);

        std::fs::write(&path, "short").unwrap();
        assert!(with_copy(&path, None).is_err());
        assert_eq!(file(), b"short");
        assert_eq!(key(Some(copy)), copy);
        // Nobody knows whether there's a copy.
        std::fs::remove_file(&path).unwrap();
        let list = dir
            .path()
            .join("state")
            .join(crate::identities::IDENTITIES_FILE);
        std::fs::write(&list, "[]").unwrap();
        assert!(without_copy(&path, "locked").is_err() && !path.exists());
        std::fs::remove_file(&list).unwrap();
        assert!(without_copy(&path, "locked").is_ok() && path.exists());

        let damaged = path.with_extension("key.damaged");
        assert_eq!(std::fs::read(damaged).unwrap(), b"short");
    }
}
