//! Where the device key lives. The key is the device's identity on every
//! transport and to every contact, so losing it means re-adding everyone.
//!
//! It is always kept in `<state>/identity.key` (mode 0600). With
//! [`crate::DaemonOptions::keychain`], it is also kept in the system keychain
//! on macOS, iOS, Windows, and Linux (Secret Service with file fallback), and
//! the keychain copy wins: on iOS it outlives deleting and reinstalling the app,
//! which wipes the state directory.

use fileshare_core::{Identity, Result};
use std::path::Path;

pub fn load_identity(path: &Path, keychain: bool) -> Result<Identity> {
    load_identity_named(path, "default", keychain)
}

pub fn load_identity_named(path: &Path, account: &str, keychain: bool) -> Result<Identity> {
    #[cfg(any(target_os = "macos", target_os = "ios", windows, target_os = "linux"))]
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
    #[cfg(any(target_os = "macos", target_os = "ios", windows, target_os = "linux"))]
    keychain::delete(account);
    #[cfg(target_os = "android")]
    android_keystore::delete(account);
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        windows,
        target_os = "linux",
        target_os = "android"
    )))]
    let _ = account;
}

/// Android: the seed is sealed with an AES key that never leaves the
/// Android Keystore (`KeystoreBridge` in the app, called over JNI). As with
/// the other keychains the sealed copy wins and the key file is restored
/// from it. Without the bridge (tests, a host without it) only the file is used.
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
        if let Some(seed) = unseal(account) {
            let id = Identity::from_seed(seed);
            super::restore_file(path, &id);
            return Ok(id);
        }
        let id = Identity::load_or_create(path)?;
        if !seal(account, &id.seed()) {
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

#[cfg(any(target_os = "macos", target_os = "ios", windows, target_os = "linux"))]
mod keychain {
    use super::*;

    const SERVICE: &str = "io.fileshare.device-key";

    pub fn load(path: &Path, account: &str) -> Result<Identity> {
        let entry = match keyring::Entry::new(SERVICE, account) {
            Ok(e) => e,
            Err(e) => {
                tracing::warn!(
                    "system keychain unavailable ({e}); keeping the device key in a file only"
                );
                return Identity::load_or_create(path);
            }
        };
        match entry.get_secret() {
            Ok(secret) => match <[u8; 32]>::try_from(secret.as_slice()) {
                Ok(seed) => {
                    let id = Identity::from_seed(seed);
                    super::restore_file(path, &id);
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

    pub fn delete(account: &str) {
        if let Ok(entry) = keyring::Entry::new(SERVICE, account) {
            let _ = entry.delete_credential();
        }
    }
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    windows,
    target_os = "linux",
    target_os = "android"
))]
/// Make the file match the keychain (after a reinstall it is missing).
pub(crate) fn restore_file(path: &Path, id: &Identity) {
    if let Ok(bytes) = std::fs::read(path) {
        if bytes.as_slice() == id.seed().as_slice() {
            return;
        }
        let old = path.with_extension("key.replaced");
        tracing::warn!(
            "{} differs from the keychain key; moving it to {}",
            path.display(),
            old.display()
        );
        let _ = std::fs::rename(path, &old);
    }
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    match fileshare_core::store::write_atomic(path, &id.seed()) {
        Err(e) => tracing::warn!("could not write {}: {e}", path.display()),
        #[cfg(unix)]
        Ok(()) => {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        #[cfg(not(unix))]
        Ok(()) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keychain_load_falls_back_gracefully_without_secret_service() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("identity.key");
        let acct = format!(
            "test-ephemeral-{}",
            fileshare_core::manifest::TransferId::random()
        );
        let first = load_identity_named(&key_path, &acct, true).unwrap();
        assert!(key_path.exists());
        let second = load_identity_named(&key_path, &acct, true).unwrap();
        assert_eq!(first.peer_id(), second.peer_id());
        let direct = Identity::load_or_create(&key_path).unwrap();
        assert_eq!(first.peer_id(), direct.peer_id());
        delete_identity_keychain(&acct);
    }
}
