//! Is the current network metered (mobile data, a phone's hotspot, a
//! capped plan)? The node holds transfers on one when the user asks for it
//! (`node.pause_on_metered`), so this is polled and fed to it.
//!
//! - Linux: NetworkManager's own verdict (it also guesses phone hotspots).
//! - Android: `ConnectivityManager.isActiveNetworkMetered` (NetworkBridge.kt).
//! - Windows: the connection cost of the internet profile.
//! - iOS: the app reports `NWPath.isExpensive || isConstrained` through
//!   [`set_platform_metered`].
//! - Elsewhere (macOS): unknown; `node.metered = "always"` forces it.

use fileshare_core::interface::Interface;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU8, Ordering};

/// What the user said about the network (`node.metered`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MeteredMode {
    /// Ask the system.
    #[default]
    Auto,
    /// Treat every network as metered.
    Always,
    /// Never treat a network as metered.
    Never,
}

const UNKNOWN: u8 = 0;
const NO: u8 = 1;
const YES: u8 = 2;

static PLATFORM: AtomicU8 = AtomicU8::new(UNKNOWN);

/// For platforms where the app, not the daemon, can see the network (iOS).
pub fn set_platform_metered(metered: Option<bool>) {
    let v = match metered {
        None => UNKNOWN,
        Some(false) => NO,
        Some(true) => YES,
    };
    PLATFORM.store(v, Ordering::Relaxed);
}

/// The effective answer for `mode`; an unknown network counts as unmetered.
pub fn is_metered(mode: MeteredMode) -> bool {
    match mode {
        MeteredMode::Always => true,
        MeteredMode::Never => false,
        MeteredMode::Auto => detect().unwrap_or(false),
    }
}

/// The system's view, if it has one. Blocking (D-Bus, JNI): call from a
/// blocking task.
pub fn detect() -> Option<bool> {
    match PLATFORM.load(Ordering::Relaxed) {
        NO => return Some(false),
        YES => return Some(true),
        _ => {}
    }
    os::detect()
}

/// The networks a transfer can use side by side, and which are metered.
/// Blocking, like [`detect`].
pub fn interfaces() -> Vec<Interface> {
    #[allow(unused_mut)]
    let mut all = fileshare_core::interface::interfaces();
    #[cfg(target_os = "linux")]
    if all.len() > 1 {
        os::ask_about(&mut all);
    }
    all
}

#[cfg(target_os = "linux")]
mod os {
    use fileshare_core::interface::Interface;
    use zbus::{
        blocking::{Connection, Proxy},
        zvariant::OwnedObjectPath,
    };

    const NM: &str = "org.freedesktop.NetworkManager";
    const NM_PATH: &str = "/org/freedesktop/NetworkManager";

    /// NMMetered: 1 yes, 2 no, 3 guess yes, 4 guess no, 0 unknown.
    fn metered(of: &Proxy) -> Option<bool> {
        match of.get_property::<u32>("Metered").ok()? {
            1 | 3 => Some(true),
            2 | 4 => Some(false),
            _ => None,
        }
    }

    pub fn detect() -> Option<bool> {
        let conn = Connection::system().ok()?;
        metered(&Proxy::new(&conn, NM, NM_PATH, NM).ok()?)
    }

    pub fn ask_about(all: &mut [Interface]) -> Option<()> {
        let conn = Connection::system().ok()?;
        let manager = Proxy::new(&conn, NM, NM_PATH, NM).ok()?;
        for i in all {
            let verdict = (|| {
                let device: OwnedObjectPath =
                    manager.call("GetDeviceByIpIface", &(&i.name,)).ok()?;
                let kind = "org.freedesktop.NetworkManager.Device";
                metered(&Proxy::new(&conn, NM, device, kind).ok()?)
            })();
            i.metered = verdict.unwrap_or(i.metered);
        }
        Some(())
    }
}

#[cfg(target_os = "android")]
mod os {
    use jni::{
        objects::{JClass, JObject, JValue},
        JavaVM,
    };

    const BRIDGE: &str = "io.fileshare.desktop.NetworkBridge";

    pub fn detect() -> Option<bool> {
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
            // App classes aren't visible to FindClass on native threads.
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
            env.call_static_method(
                &class,
                "isMetered",
                "(Landroid/content/Context;)I",
                &[JValue::Object(&context)],
            )?
            .i()
        })();
        if result.is_err() && env.exception_check().unwrap_or(false) {
            let _ = env.exception_clear();
        }
        // The context is a global reference owned by the runtime.
        std::mem::forget(context);
        match result.ok()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }
}

#[cfg(windows)]
mod os {
    use windows::Networking::Connectivity::{NetworkCostType, NetworkInformation};

    pub fn detect() -> Option<bool> {
        // WinRT needs a COM apartment; join the process-wide MTA.
        static MTA: std::sync::Once = std::sync::Once::new();
        MTA.call_once(|| unsafe {
            let _ = windows::Win32::System::Com::CoIncrementMTAUsage();
        });
        let profile = NetworkInformation::GetInternetConnectionProfile().ok()?;
        let cost = profile.GetConnectionCost().ok()?;
        let kind = cost.NetworkCostType().ok()?;
        let capped = matches!(kind, NetworkCostType::Fixed | NetworkCostType::Variable);
        Some(capped || cost.Roaming().unwrap_or(false) || cost.OverDataLimit().unwrap_or(false))
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
mod os {
    pub fn detect() -> Option<bool> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modes_and_platform_override() {
        assert!(is_metered(MeteredMode::Always));
        assert!(!is_metered(MeteredMode::Never));
        set_platform_metered(Some(true));
        assert_eq!(detect(), Some(true));
        assert!(is_metered(MeteredMode::Auto));
        set_platform_metered(Some(false));
        assert!(!is_metered(MeteredMode::Auto));
        set_platform_metered(None);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod live {
    /// Prints what NetworkManager says here (no assertion: CI has no NM).
    #[test]
    fn ask_network_manager() {
        eprintln!("NetworkManager metered verdict: {:?}", super::os::detect());
        eprintln!("networks: {:#?}", super::interfaces());
    }
}
