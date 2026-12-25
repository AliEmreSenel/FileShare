//! Progress of running transfers for the phone shells, which keep the app
//! alive in the background while something is moving.
//!
//! The iOS shell polls [`fileshare_background_progress`] about once a second:
//! when transfers are running it asks iOS for continued background time
//! (`BGContinuedProcessingTask` on iOS 26, otherwise the short grace period)
//! and shows their combined progress in the system UI.
//!
//! The Android shell does the same over JNI (`BackgroundBridge` in
//! android/TransferService.kt), running a foreground service meanwhile.

use fileshare_core::{engine::Event, manifest::TransferId, store::Status};
use std::{
    collections::HashMap,
    sync::{Mutex, OnceLock},
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Totals {
    pub active: u32,
    pub bytes_done: u64,
    pub bytes_total: u64,
}

#[derive(Default)]
pub struct Tracker {
    active: HashMap<TransferId, (u64, u64)>,
}

impl Tracker {
    pub fn observe(&mut self, ev: &Event) {
        match ev {
            Event::TransferUpdated { transfer } => {
                let moving = !transfer.paused_local
                    && !transfer.paused_remote
                    && !transfer.waiting_for_unmetered;
                if transfer.status == Status::Active && moving {
                    let e = self.active.entry(transfer.id).or_default();
                    e.0 = e.0.max(transfer.bytes_done);
                    e.1 = transfer.bytes_total;
                } else {
                    self.active.remove(&transfer.id);
                }
            }
            Event::Progress {
                id,
                bytes_done,
                bytes_total,
            } => {
                if let Some(e) = self.active.get_mut(id) {
                    *e = (*bytes_done, *bytes_total);
                }
            }
            _ => {}
        }
    }

    pub fn totals(&self) -> Totals {
        self.active
            .values()
            .fold(Totals::default(), |mut t, (d, n)| {
                t.active += 1;
                t.bytes_done += d.min(n);
                t.bytes_total += n;
                t
            })
    }
}

fn tracker() -> &'static Mutex<Tracker> {
    static T: OnceLock<Mutex<Tracker>> = OnceLock::new();
    T.get_or_init(Default::default)
}

/// Feed every backend event through here.
pub fn observe(ev: &Event) {
    tracker().lock().unwrap().observe(ev);
}

pub fn totals() -> Totals {
    tracker().lock().unwrap().totals()
}

/// Number of running transfers; writes their combined bytes. For the iOS shell.
///
/// # Safety
/// `bytes_done` and `bytes_total` must be null or valid for writes.
#[no_mangle]
pub unsafe extern "C" fn fileshare_background_progress(
    bytes_done: *mut u64,
    bytes_total: *mut u64,
) -> u32 {
    let t = totals();
    if !bytes_done.is_null() {
        *bytes_done = t.bytes_done;
    }
    if !bytes_total.is_null() {
        *bytes_total = t.bytes_total;
    }
    t.active
}

impl Totals {
    /// Combined progress, 0..=1000.
    pub fn permille(&self) -> u32 {
        if self.bytes_total == 0 {
            return 0;
        }
        (self.bytes_done.min(self.bytes_total) as u128 * 1000 / self.bytes_total as u128) as u32
    }
}

/// `BackgroundBridge.activeTransfers()` in the Android shell.
#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_io_fileshare_desktop_BackgroundBridge_activeTransfers(
    _env: *mut std::ffi::c_void,
    _class: *mut std::ffi::c_void,
) -> i32 {
    totals().active as i32
}

/// `BackgroundBridge.progressPermille()` in the Android shell.
#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_io_fileshare_desktop_BackgroundBridge_progressPermille(
    _env: *mut std::ffi::c_void,
    _class: *mut std::ffi::c_void,
) -> i32 {
    totals().permille() as i32
}

/// Called by the iOS shell when the network path changes: 1 metered
/// (`NWPath.isExpensive` or `isConstrained`), 0 not, -1 unknown/offline.
/// The daemon's watcher picks it up within a few seconds.
#[cfg(target_os = "ios")]
#[no_mangle]
pub extern "C" fn fileshare_set_network_metered(state: i32) {
    fileshare_daemon::metered::set_platform_metered(match state {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    });
}

/// Called by the iOS shell with the interfaces of the networks that aren't
/// metered, separated by commas, whenever they change.
///
/// # Safety
/// `names` is null or a C string, valid during the call.
#[cfg(target_os = "ios")]
#[no_mangle]
pub unsafe extern "C" fn fileshare_set_unmetered(names: *const std::ffi::c_char) {
    if names.is_null() {
        return;
    }
    let names = std::ffi::CStr::from_ptr(names).to_string_lossy();
    fileshare_daemon::metered::set_unmetered(names.split(',').map(Into::into).collect());
}

#[cfg(test)]
mod tests {
    use super::*;
    use fileshare_core::{engine::TransferSummary, wire::Role, PeerId};

    fn summary(id: TransferId, status: Status, done: u64, total: u64) -> TransferSummary {
        TransferSummary {
            id,
            role: Role::Sender,
            peer: PeerId([7; 32]),
            peer_name: None,
            peer_fingerprint: String::new(),
            peer_verified: false,
            sas: String::new(),
            status,
            paused_local: false,
            paused_remote: false,
            remote_pause: None,
            message: None,
            files: Vec::new(),
            parts: None,
            bytes_total: total,
            bytes_done: done,
            dest_dir: None,
            paths: Vec::new(),
            created_at: 0,
            paused_reason: None,
            waiting_for_unmetered: false,
            allow_metered: false,
            rate_limit: None,
            checking: false,
            checking_progress: None,
            preparing: None,
        }
    }

    #[test]
    fn tracks_only_running_transfers() {
        let mut t = Tracker::default();
        let a = TransferId([1; 16]);
        let b = TransferId([2; 16]);
        t.observe(&Event::TransferUpdated {
            transfer: summary(a, Status::Active, 0, 100),
        });
        t.observe(&Event::TransferUpdated {
            transfer: summary(b, Status::Offered, 0, 50),
        });
        t.observe(&Event::Progress {
            id: a,
            bytes_done: 40,
            bytes_total: 100,
        });
        t.observe(&Event::Progress {
            id: b,
            bytes_done: 10,
            bytes_total: 50,
        });
        assert_eq!(
            t.totals(),
            Totals {
                active: 1,
                bytes_done: 40,
                bytes_total: 100
            }
        );

        let mut paused = summary(a, Status::Active, 40, 100);
        paused.paused_remote = true;
        t.observe(&Event::TransferUpdated { transfer: paused });
        assert_eq!(t.totals().active, 0);

        t.observe(&Event::TransferUpdated {
            transfer: summary(a, Status::Active, 40, 100),
        });
        t.observe(&Event::TransferUpdated {
            transfer: summary(a, Status::Completed, 100, 100),
        });
        assert_eq!(t.totals(), Totals::default());
        assert_eq!(Totals::default().permille(), 0);
        assert_eq!(
            Totals {
                active: 1,
                bytes_done: 40,
                bytes_total: 100
            }
            .permille(),
            400
        );
    }
}
