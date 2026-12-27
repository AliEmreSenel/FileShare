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

use fileshare_core::{
    engine::{Event, TransferSummary},
    manifest::TransferId,
    store::Status,
};
use std::{
    collections::{HashMap, HashSet},
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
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
    /// Those that aren't over, moving or not.
    open: HashSet<TransferId>,
    /// Those that go on once the network isn't metered.
    for_wifi: HashSet<TransferId>,
    /// When something last came or went. One with someone who's away runs on.
    moved: Option<Instant>,
}

impl Tracker {
    /// Start over from what's so, after what was missed.
    pub fn catch_up(&mut self, all: &[TransferSummary]) {
        *self = Self::default();
        all.iter().for_each(|t| self.update(t));
    }

    fn update(&mut self, t: &TransferSummary) {
        match t.status.is_terminal() {
            true => self.open.remove(&t.id),
            false => self.open.insert(t.id),
        };
        match t.waiting_for_unmetered && !t.paused_local && !t.status.is_terminal() {
            true => self.for_wifi.insert(t.id),
            false => self.for_wifi.remove(&t.id),
        };
        let moving = !t.paused_local && !t.paused_remote && !t.waiting_for_unmetered;
        if t.status == Status::Active && moving {
            let new = !self.active.contains_key(&t.id);
            let e = self.active.entry(t.id).or_default();
            if new || t.bytes_done > e.0 {
                self.moved = Some(Instant::now());
            }
            e.0 = e.0.max(t.bytes_done);
            e.1 = t.bytes_total;
        } else {
            self.active.remove(&t.id);
        }
    }

    pub fn observe(&mut self, ev: &Event) {
        match ev {
            Event::OfferReceived { transfer } | Event::TransferUpdated { transfer } => {
                self.update(transfer);
            }
            Event::TransferRemoved { id, .. } => {
                self.active.remove(id);
                self.open.remove(id);
                self.for_wifi.remove(id);
            }
            Event::Progress {
                id,
                bytes_done,
                bytes_total,
            } => {
                if let Some(e) = self.active.get_mut(id) {
                    if *bytes_done != e.0 {
                        self.moved = Some(Instant::now());
                    }
                    *e = (*bytes_done, *bytes_total);
                }
            }
            _ => {}
        }
    }

    /// How long nothing moved.
    pub fn quiet_for(&self) -> Duration {
        self.moved.map_or(Duration::ZERO, |at| at.elapsed())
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

pub fn catch_up(all: &[TransferSummary]) {
    tracker().lock().unwrap().catch_up(all);
}

/// How many transfers aren't over.
#[cfg(not(any(target_os = "ios", target_os = "android")))]
pub fn open() -> usize {
    tracker().lock().unwrap().open.len()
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

/// For how many seconds nothing moved. For the iOS shell.
#[no_mangle]
pub extern "C" fn fileshare_background_quiet() -> u32 {
    let quiet = tracker().lock().unwrap().quiet_for();
    quiet.as_secs().try_into().unwrap_or(u32::MAX)
}

/// `BackgroundBridge.quietFor()` in the Android shell.
#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_io_fileshare_desktop_BackgroundBridge_quietFor(
    _env: *mut std::ffi::c_void,
    _class: *mut std::ffi::c_void,
) -> i32 {
    fileshare_background_quiet().try_into().unwrap_or(i32::MAX)
}

/// `BackgroundBridge.answer()` in the Android shell.
#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_io_fileshare_desktop_BackgroundBridge_answer(
    mut env: jni::JNIEnv,
    _class: jni::objects::JClass,
    about: jni::objects::JString,
    action: jni::objects::JString,
) {
    let mut text = |s| env.get_string(s).map(String::from).unwrap_or_default();
    let (about, action) = (text(&about), text(&action));
    crate::offer_notice::answer(about.parse().ok(), &action);
}

/// `BackgroundBridge.waitingForWifi()` in the Android shell.
#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_io_fileshare_desktop_BackgroundBridge_waitingForWifi(
    _env: *mut std::ffi::c_void,
    _class: *mut std::ffi::c_void,
) -> i32 {
    tracker().lock().unwrap().for_wifi.len() as i32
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
    use fileshare_core::{wire::Role, PeerId};

    fn summary(id: TransferId, status: Status, done: u64, total: u64) -> TransferSummary {
        TransferSummary {
            unheard: false,
            stranger: false,
            shared: None,
            id,
            as_of: 0,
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
            short: None,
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
        assert_eq!((t.totals().active, t.for_wifi.len()), (0, 0));

        // Those that go on with Wi-Fi are told apart, until they do.
        let mut waits = summary(a, Status::Active, 40, 100);
        waits.waiting_for_unmetered = true;
        t.observe(&Event::TransferUpdated { transfer: waits });
        assert_eq!((t.totals().active, t.for_wifi.len()), (0, 1));

        t.observe(&Event::TransferUpdated {
            transfer: summary(a, Status::Active, 40, 100),
        });
        assert_eq!((t.totals().active, t.for_wifi.len()), (1, 0));
        t.observe(&Event::TransferUpdated {
            transfer: summary(a, Status::Completed, 100, 100),
        });
        assert_eq!(t.totals(), Totals::default());
        // One that already ran before anything was heard of it.
        t.catch_up(&[
            summary(a, Status::Active, 10, 100),
            summary(b, Status::Completed, 50, 50),
        ]);
        t.observe(&Event::Progress {
            id: a,
            bytes_done: 40,
            bytes_total: 100,
        });
        assert_eq!((t.totals().active, t.totals().bytes_done), (1, 40));

        // It runs, but whoever it's with is away.
        let long = Duration::from_secs(10);
        let ago = Instant::now().checked_sub(long);
        t.moved = ago;
        t.observe(&Event::TransferUpdated {
            transfer: summary(a, Status::Active, 40, 100),
        });
        assert!(t.quiet_for() >= long);
        t.observe(&Event::Progress {
            id: a,
            bytes_done: 41,
            bytes_total: 100,
        });
        assert!(t.quiet_for() < long);
        t.observe(&Event::removed(a));
        assert_eq!((t.totals().active, t.open.len()), (0, 0));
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
