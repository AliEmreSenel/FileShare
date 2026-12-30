//! Is the current network metered (mobile data, a phone's hotspot, a
//! capped plan)? The node holds transfers on one when the user asks for it
//! (`node.pause_on_metered`), so this is polled and fed to it.
//!
//! - Linux: NetworkManager's own verdict (it also guesses phone hotspots).
//! - Android: `ConnectivityManager` (NetworkBridge.kt).
//! - Windows: the cost of a connection's profile.
//! - macOS, iOS: what Network.framework calls expensive (mobile data, a
//!   phone's hotspot) or constrained (Low Data Mode).
//! - Elsewhere: unknown; `node.metered = "always"` forces it.
//!
//! The same is asked of each network next to that one ([`interfaces`]). One
//! the system says nothing about isn't metered, except on phones, where
//! mobile data is often on as well: there, only what the system says is
//! free is.

use fileshare_core::interface::Interface;
use serde::{Deserialize, Serialize};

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

/// The effective answer for `mode`; an unknown network counts as unmetered.
/// Blocking (D-Bus, JNI): call from a blocking task.
pub fn is_metered(mode: MeteredMode) -> bool {
    match mode {
        MeteredMode::Always => true,
        MeteredMode::Never => false,
        MeteredMode::Auto => os::detect().unwrap_or(false),
    }
}

/// The networks a transfer can use side by side, and which are metered.
/// Blocking, like [`is_metered`].
pub fn interfaces() -> Vec<Interface> {
    let mut all = fileshare_core::interface::interfaces();
    if all.len() > 1 {
        os::ask_about(&mut all);
    }
    all
}

#[cfg(target_os = "linux")]
mod os {
    use fileshare_core::interface::Interface;
    use std::sync::Mutex;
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

    /// Kept, as it then hears of changes by itself, and asking costs nothing.
    static MANAGER: Mutex<Option<Proxy<'static>>> = Mutex::new(None);

    fn manager() -> Option<Proxy<'static>> {
        let mut kept = MANAGER.lock().unwrap();
        // One that isn't there (any more) may be back by now.
        if kept
            .as_ref()
            .is_none_or(|m| m.get_property::<u32>("Metered").is_err())
        {
            let conn = Connection::system().ok()?;
            *kept = Proxy::new(&conn, NM, NM_PATH, NM).ok();
        }
        kept.clone()
    }

    pub fn detect() -> Option<bool> {
        metered(&manager()?)
    }

    pub fn ask_about(all: &mut [Interface]) {
        let Some(manager) = manager() else {
            return;
        };
        let verdict = |i: &Interface| {
            let device: OwnedObjectPath = manager.call("GetDeviceByIpIface", &(&i.name,)).ok()?;
            let kind = "org.freedesktop.NetworkManager.Device";
            metered(&Proxy::new(manager.connection(), NM, device, kind).ok()?)
        };
        for i in all {
            i.metered = verdict(i).unwrap_or(false);
        }
    }
}

#[cfg(target_os = "android")]
mod os {
    use fileshare_core::interface::Interface;
    use jni::{
        errors::Result,
        objects::{JClass, JObject, JString, JValue, JValueOwned},
        JNIEnv, JavaVM,
    };

    const BRIDGE: &str = "io.fileshare.desktop.NetworkBridge";

    pub fn detect() -> Option<bool> {
        match ask("isMetered", "I", |_, answer| answer.i())? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    pub fn ask_about(all: &mut [Interface]) {
        let names = ask("unmetered", "Ljava/lang/String;", |env, answer| {
            let names = JString::from(answer.l()?);
            let names = env.get_string(&names)?;
            Ok(String::from(names))
        });
        super::only_free(all, names.unwrap_or_default().split(','));
    }

    /// What NetworkBridge's `method` returns, read by `read`.
    fn ask<T>(
        method: &str,
        returns: &str,
        read: impl FnOnce(&mut JNIEnv, JValueOwned) -> Result<T>,
    ) -> Option<T> {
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
            let answer = env.call_static_method(
                &class,
                method,
                format!("(Landroid/content/Context;){returns}"),
                &[JValue::Object(&context)],
            )?;
            read(&mut env, answer)
        })();
        if result.is_err() && env.exception_check().unwrap_or(false) {
            let _ = env.exception_clear();
        }
        // The context is a global reference owned by the runtime.
        std::mem::forget(context);
        result.ok()
    }
}

#[cfg(windows)]
mod os {
    use fileshare_core::interface::Interface;
    use std::net::IpAddr;
    use windows::Networking::Connectivity::{
        ConnectionProfile, NetworkCostType, NetworkInformation,
    };

    /// WinRT needs a COM apartment; join the process-wide MTA.
    fn join() {
        static MTA: std::sync::Once = std::sync::Once::new();
        MTA.call_once(|| unsafe {
            let _ = windows::Win32::System::Com::CoIncrementMTAUsage();
        });
    }

    pub fn detect() -> Option<bool> {
        join();
        metered(&NetworkInformation::GetInternetConnectionProfile().ok()?)
    }

    pub fn ask_about(all: &mut [Interface]) {
        join();
        // Addresses lead to adapters, and those to profiles.
        let verdict = |i: &Interface| {
            let ours = NetworkInformation::GetHostNames().ok()?;
            let host = ours.into_iter().find(|h| {
                let ip = h.CanonicalName().ok().map(|n| n.to_string().parse());
                matches!(ip, Some(Ok::<IpAddr, _>(ip)) if i.ips.contains(&ip))
            })?;
            let adapter = |a: windows::core::Result<_>| {
                let a: windows::Networking::Connectivity::NetworkAdapter = a.ok()?;
                a.NetworkAdapterId().ok()
            };
            let id = adapter(host.IPInformation().ok()?.NetworkAdapter())?;
            let profiles = NetworkInformation::GetConnectionProfiles().ok()?;
            let is_its = |p: &ConnectionProfile| adapter(p.NetworkAdapter()) == Some(id);
            metered(&profiles.into_iter().find(is_its)?)
        };
        for i in all {
            i.metered = verdict(i).unwrap_or(false);
        }
    }

    fn metered(profile: &ConnectionProfile) -> Option<bool> {
        let cost = profile.GetConnectionCost().ok()?;
        let kind = cost.NetworkCostType().ok()?;
        let capped = matches!(kind, NetworkCostType::Fixed | NetworkCostType::Variable);
        Some(capped || cost.Roaming().unwrap_or(false) || cost.OverDataLimit().unwrap_or(false))
    }
}

#[cfg(target_vendor = "apple")]
mod os {
    use block2::{Block, RcBlock};
    use dispatch2::DispatchQueue;
    use fileshare_core::interface::Interface;
    use std::{
        collections::HashMap,
        ffi::{c_char, c_void, CStr},
        sync::{Condvar, Mutex, Once},
        time::Duration,
    };

    type Object = *mut c_void;

    // <Network/path_monitor.h>, <Network/path.h>, <Network/interface.h>
    #[link(name = "Network", kind = "framework")]
    extern "C" {
        fn nw_path_monitor_create() -> Object;
        fn nw_path_monitor_create_with_type(kind: u32) -> Object;
        fn nw_path_monitor_set_queue(monitor: Object, queue: &DispatchQueue);
        fn nw_path_monitor_set_update_handler(monitor: Object, heard: &Block<dyn Fn(Object)>);
        fn nw_path_monitor_start(monitor: Object);
        fn nw_path_get_status(path: Object) -> u32;
        fn nw_path_is_expensive(path: Object) -> bool;
        fn nw_path_is_constrained(path: Object) -> bool;
        fn nw_path_enumerate_interfaces(path: Object, each: &Block<dyn Fn(Object) -> u8>);
        fn nw_interface_get_name(interface: Object) -> *const c_char;
    }

    const SATISFIED: u32 = 1;
    /// Other, Wi-Fi, mobile data and cable. What's asked without any of these
    /// is only about the network the system prefers.
    const KINDS: [u32; 4] = [0, 1, 2, 3];

    /// Whether it's metered, if there's one, and its interfaces.
    type Network = (Option<bool>, Vec<String>);
    static HEARD: Mutex<Option<HashMap<Option<u32>, Network>>> = Mutex::new(None);
    static FIRST: Condvar = Condvar::new();

    /// The system says so whenever something changes, from now on.
    fn listen() {
        let queue = DispatchQueue::new("io.fileshare.network-cost", None);
        for kind in std::iter::once(None).chain(KINDS.map(Some)) {
            let heard = RcBlock::new(move |path: Object| {
                // SAFETY: it's a path until this returns.
                let network = unsafe { read(path) };
                let mut all = HEARD.lock().unwrap();
                all.get_or_insert_default().insert(kind, network);
                FIRST.notify_all();
            });
            // SAFETY: as those functions are described. The monitor keeps the
            // queue and the block, and is never let go of.
            unsafe {
                let monitor = match kind {
                    None => nw_path_monitor_create(),
                    Some(kind) => nw_path_monitor_create_with_type(kind),
                };
                nw_path_monitor_set_queue(monitor, &queue);
                nw_path_monitor_set_update_handler(monitor, &heard);
                nw_path_monitor_start(monitor);
            }
        }
    }

    unsafe fn read(path: Object) -> Network {
        let there = nw_path_get_status(path) == SATISFIED;
        let metered = nw_path_is_expensive(path) || nw_path_is_constrained(path);
        let names = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let all = names.clone();
        let each = RcBlock::new(move |interface: Object| {
            let name = CStr::from_ptr(nw_interface_get_name(interface));
            all.borrow_mut().push(name.to_string_lossy().into_owned());
            1 // On to the next one.
        });
        nw_path_enumerate_interfaces(path, &each);
        (there.then_some(metered), names.take())
    }

    pub fn detect() -> Option<bool> {
        static LISTEN: Once = Once::new();
        LISTEN.call_once(listen);
        let all = HEARD.lock().unwrap();
        let none = |all: &mut Option<HashMap<_, Network>>| {
            !all.as_ref().is_some_and(|all| all.contains_key(&None))
        };
        let wait = FIRST.wait_timeout_while(all, Duration::from_secs(1), none);
        wait.unwrap().0.as_ref()?.get(&None)?.0
    }

    pub fn ask_about(all: &mut [Interface]) {
        let heard = HEARD.lock().unwrap();
        let heard = heard.iter().flatten().filter(|(kind, _)| kind.is_some());
        let heard: Vec<_> = heard.map(|(_, network)| network).collect();
        let named = |metered| {
            let those = heard.iter().filter(move |n| n.0 == Some(metered));
            those.flat_map(|n| n.1.iter().map(String::as_str))
        };
        if cfg!(target_os = "ios") {
            super::only_free(all, named(false));
        } else {
            for i in all {
                i.metered = named(true).any(|name| name == i.name);
            }
        }
    }
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    windows,
    target_vendor = "apple"
)))]
mod os {
    use fileshare_core::interface::Interface;

    pub fn detect() -> Option<bool> {
        None
    }

    pub fn ask_about(_: &mut [Interface]) {}
}

/// All but the interfaces with these names are metered.
#[cfg(any(target_os = "android", target_vendor = "apple", test))]
fn only_free<'a>(all: &mut [Interface], names: impl Iterator<Item = &'a str>) {
    let names: Vec<&str> = names.collect();
    for i in all {
        i.metered = !names.contains(&i.name.as_str());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// On phones, what the system says nothing about may be mobile data.
    #[test]
    fn only_what_is_said_to_be_free_is() {
        let metered = |names: &str| {
            let mut all = ["en0", "pdp_ip0", "utun4"].map(|name| Interface {
                name: name.into(),
                index: None,
                ips: Vec::new(),
                metered: false,
            });
            only_free(&mut all, names.split(','));
            all.map(|i| i.metered)
        };
        assert_eq!(metered("en0,utun4"), [false, true, false]);
        assert_eq!(metered(""), [true; 3]);
    }
}

#[cfg(test)]
mod live {
    /// Prints what the system says here (no assertion: CI has no
    /// NetworkManager).
    #[test]
    fn ask_the_system() {
        eprintln!("metered: {:?}", super::os::detect());
        eprintln!("networks: {:#?}", super::interfaces());
    }
}
