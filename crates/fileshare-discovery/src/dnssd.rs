//! Advertise and browse through the system's DNS-SD service (Bonjour; on
//! Linux, Avahi's compatibility library with the `dnssd` feature).
//!
//! iOS lets an app send and receive multicast itself only with a restricted
//! entitlement Apple grants on request; without it the mDNS responder and
//! the UDP beacons in [`crate::lan`] can't work. Bonjour needs no
//! entitlement, only the service type in `NSBonjourServices`, so on iOS LAN
//! discovery goes through here.

/// TXT pairs as DNS-SD wants them: each `key=value` prefixed by its length.
pub fn encode_txt(pairs: &[(String, String)]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for (k, v) in pairs {
        let len = k.len() + 1 + v.len();
        if len > 255 {
            return Err(format!("TXT entry {k} is {len} bytes, over 255"));
        }
        out.push(len as u8);
        out.extend_from_slice(k.as_bytes());
        out.push(b'=');
        out.extend_from_slice(v.as_bytes());
    }
    if out.is_empty() {
        out.push(0);
    }
    if out.len() > u16::MAX as usize {
        return Err("TXT record over 64 KiB".into());
    }
    Ok(out)
}

/// The `key=value` entries of a TXT record; others are skipped.
pub fn decode_txt(mut data: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    while let Some((&len, rest)) = data.split_first() {
        let len = (len as usize).min(rest.len());
        let (entry, rest) = rest.split_at(len);
        data = rest;
        let Ok(entry) = std::str::from_utf8(entry) else {
            continue;
        };
        if let Some((k, v)) = entry.split_once('=') {
            out.push((k.to_string(), v.to_string()));
        }
    }
    out
}

#[cfg(any(target_os = "ios", feature = "dnssd"))]
pub use service::{Browser, Registration};

#[cfg(any(target_os = "ios", feature = "dnssd"))]
mod service {
    use std::{
        ffi::{c_char, c_int, c_void, CStr, CString},
        ptr,
        sync::{
            atomic::{AtomicBool, Ordering},
            Arc, Mutex,
        },
        time::{Duration, Instant},
    };

    use super::{decode_txt, encode_txt};

    type DNSServiceRef = *mut c_void;
    type DNSServiceErrorType = i32;
    type DNSServiceFlags = u32;

    const FLAGS_ADD: DNSServiceFlags = 0x2;
    const INTERFACE_ANY: u32 = 0;

    type RegisterReply = unsafe extern "C" fn(
        DNSServiceRef,
        DNSServiceFlags,
        DNSServiceErrorType,
        *const c_char,
        *const c_char,
        *const c_char,
        *mut c_void,
    );
    type BrowseReply = unsafe extern "C" fn(
        DNSServiceRef,
        DNSServiceFlags,
        u32,
        DNSServiceErrorType,
        *const c_char,
        *const c_char,
        *const c_char,
        *mut c_void,
    );
    type ResolveReply = unsafe extern "C" fn(
        DNSServiceRef,
        DNSServiceFlags,
        u32,
        DNSServiceErrorType,
        *const c_char,
        *const c_char,
        u16,
        u16,
        *const u8,
        *mut c_void,
    );

    #[cfg_attr(target_vendor = "apple", link(name = "System", kind = "dylib"))]
    #[cfg_attr(not(target_vendor = "apple"), link(name = "dns_sd"))]
    extern "C" {
        fn DNSServiceRegister(
            sd: *mut DNSServiceRef,
            flags: DNSServiceFlags,
            interface: u32,
            name: *const c_char,
            regtype: *const c_char,
            domain: *const c_char,
            host: *const c_char,
            port_be: u16,
            txt_len: u16,
            txt: *const c_void,
            callback: Option<RegisterReply>,
            context: *mut c_void,
        ) -> DNSServiceErrorType;
        fn DNSServiceUpdateRecord(
            sd: DNSServiceRef,
            record: *mut c_void,
            flags: DNSServiceFlags,
            len: u16,
            data: *const c_void,
            ttl: u32,
        ) -> DNSServiceErrorType;
        fn DNSServiceBrowse(
            sd: *mut DNSServiceRef,
            flags: DNSServiceFlags,
            interface: u32,
            regtype: *const c_char,
            domain: *const c_char,
            callback: BrowseReply,
            context: *mut c_void,
        ) -> DNSServiceErrorType;
        fn DNSServiceResolve(
            sd: *mut DNSServiceRef,
            flags: DNSServiceFlags,
            interface: u32,
            name: *const c_char,
            regtype: *const c_char,
            domain: *const c_char,
            callback: ResolveReply,
            context: *mut c_void,
        ) -> DNSServiceErrorType;
        fn DNSServiceRefSockFD(sd: DNSServiceRef) -> c_int;
        fn DNSServiceProcessResult(sd: DNSServiceRef) -> DNSServiceErrorType;
        fn DNSServiceRefDeallocate(sd: DNSServiceRef);
    }

    /// Wait until `sd` has a reply (up to `wait`) and handle it.
    fn process_once(sd: DNSServiceRef, wait: Duration) -> bool {
        // SAFETY: `sd` is a live reference owned by the caller.
        let fd = unsafe { DNSServiceRefSockFD(sd) };
        if fd < 0 {
            return false;
        }
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd.
        let ready =
            unsafe { libc::poll(&mut pfd, 1, wait.as_millis().min(i32::MAX as u128) as c_int) };
        // SAFETY: as above; only called when a reply is waiting, so it won't block.
        ready > 0 && unsafe { DNSServiceProcessResult(sd) } == 0
    }

    /// A service this device advertises. Dropping it withdraws it.
    pub struct Registration {
        sd: Mutex<DNSServiceRef>,
    }

    // SAFETY: the reference is only used under the mutex.
    unsafe impl Send for Registration {}
    unsafe impl Sync for Registration {}

    impl Registration {
        /// Advertise `instance` of `regtype` (such as `_fileshare._udp`) on `port`.
        pub fn new(
            instance: &str,
            regtype: &str,
            port: u16,
            txt: &[(String, String)],
        ) -> Result<Self, String> {
            let name = CString::new(instance).map_err(|e| e.to_string())?;
            let kind = CString::new(regtype).map_err(|e| e.to_string())?;
            let txt = encode_txt(txt)?;
            let mut sd: DNSServiceRef = ptr::null_mut();
            // SAFETY: valid C strings and buffer for the duration of the call;
            // DNS-SD copies them.
            let err = unsafe {
                DNSServiceRegister(
                    &mut sd,
                    0,
                    INTERFACE_ANY,
                    name.as_ptr(),
                    kind.as_ptr(),
                    ptr::null(),
                    ptr::null(),
                    port.to_be(),
                    txt.len() as u16,
                    txt.as_ptr().cast(),
                    None,
                    ptr::null_mut(),
                )
            };
            if err != 0 || sd.is_null() {
                return Err(format!("DNSServiceRegister failed ({err})"));
            }
            Ok(Self { sd: Mutex::new(sd) })
        }

        /// Replace the advertised TXT record.
        pub fn update(&self, txt: &[(String, String)]) -> Result<(), String> {
            let txt = encode_txt(txt)?;
            let sd = self.sd.lock().unwrap();
            // SAFETY: live reference; NULL record means the service's TXT record.
            let err = unsafe {
                DNSServiceUpdateRecord(
                    *sd,
                    ptr::null_mut(),
                    0,
                    txt.len() as u16,
                    txt.as_ptr().cast(),
                    0,
                )
            };
            if err != 0 {
                return Err(format!("DNSServiceUpdateRecord failed ({err})"));
            }
            Ok(())
        }
    }

    impl Drop for Registration {
        fn drop(&mut self) {
            let sd = *self.sd.get_mut().unwrap();
            // SAFETY: we own the reference and nothing else uses it any more.
            unsafe { DNSServiceRefDeallocate(sd) };
        }
    }

    /// A reference handed to the thread that then owns it.
    struct SendRef(DNSServiceRef);
    // SAFETY: only the receiving thread uses it.
    unsafe impl Send for SendRef {}

    type OnFound = dyn Fn(Vec<(String, String)>) + Send + Sync;

    struct BrowseCtx {
        on_found: Arc<OnFound>,
    }

    /// Browses a service type until dropped, reporting each instance's TXT
    /// pairs, on start and again every [`Browser::REFRESH`] (TXT changes of a
    /// known instance produce no browse event).
    pub struct Browser {
        stop: Arc<AtomicBool>,
    }

    impl Browser {
        pub const REFRESH: Duration = Duration::from_secs(60);

        pub fn start(
            regtype: &str,
            on_found: impl Fn(Vec<(String, String)>) + Send + Sync + 'static,
        ) -> Result<Self, String> {
            let kind = CString::new(regtype).map_err(|e| e.to_string())?;
            let stop = Arc::new(AtomicBool::new(false));
            let ctx = Box::new(BrowseCtx {
                on_found: Arc::new(on_found),
            });
            let first = SendRef(browse(&kind, &ctx)?);
            let stop_thread = stop.clone();
            std::thread::Builder::new()
                .name("fileshare-dnssd".into())
                .spawn(move || {
                    let mut sd = { first }.0;
                    let mut since = Instant::now();
                    while !stop_thread.load(Ordering::Relaxed) {
                        if since.elapsed() >= Self::REFRESH {
                            // SAFETY: this thread owns `sd`.
                            unsafe { DNSServiceRefDeallocate(sd) };
                            match browse(&kind, &ctx) {
                                Ok(next) => sd = next,
                                Err(e) => {
                                    tracing::warn!("DNS-SD browse stopped: {e}");
                                    return;
                                }
                            }
                            since = Instant::now();
                        }
                        process_once(sd, Duration::from_millis(500));
                    }
                    // SAFETY: as above; the context outlives the reference.
                    unsafe { DNSServiceRefDeallocate(sd) };
                    drop(ctx);
                })
                .map_err(|e| e.to_string())?;
            Ok(Self { stop })
        }
    }

    impl Drop for Browser {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
        }
    }

    fn browse(kind: &CStr, ctx: &BrowseCtx) -> Result<DNSServiceRef, String> {
        let mut sd: DNSServiceRef = ptr::null_mut();
        // SAFETY: `ctx` lives as long as the browsing thread, which deallocates
        // `sd` before dropping it.
        let err = unsafe {
            DNSServiceBrowse(
                &mut sd,
                0,
                INTERFACE_ANY,
                kind.as_ptr(),
                ptr::null(),
                on_browse,
                (ctx as *const BrowseCtx).cast_mut().cast(),
            )
        };
        if err != 0 || sd.is_null() {
            return Err(format!("DNSServiceBrowse failed ({err})"));
        }
        Ok(sd)
    }

    unsafe extern "C" fn on_browse(
        _sd: DNSServiceRef,
        flags: DNSServiceFlags,
        interface: u32,
        err: DNSServiceErrorType,
        name: *const c_char,
        regtype: *const c_char,
        domain: *const c_char,
        context: *mut c_void,
    ) {
        if err != 0 || flags & FLAGS_ADD == 0 || context.is_null() {
            return;
        }
        // SAFETY: the context is the browsing thread's `BrowseCtx`.
        let ctx = unsafe { &*(context as *const BrowseCtx) };
        let found: *const Arc<OnFound> = &ctx.on_found;
        let mut sd: DNSServiceRef = ptr::null_mut();
        // SAFETY: strings come from DNS-SD and are valid during this callback;
        // the resolve is finished and deallocated before it returns.
        unsafe {
            if DNSServiceResolve(
                &mut sd,
                0,
                interface,
                name,
                regtype,
                domain,
                on_resolve,
                found.cast_mut().cast(),
            ) == 0
                && !sd.is_null()
            {
                process_once(sd, Duration::from_secs(2));
                DNSServiceRefDeallocate(sd);
            }
        }
    }

    unsafe extern "C" fn on_resolve(
        _sd: DNSServiceRef,
        _flags: DNSServiceFlags,
        _interface: u32,
        err: DNSServiceErrorType,
        _fullname: *const c_char,
        _host: *const c_char,
        _port_be: u16,
        txt_len: u16,
        txt: *const u8,
        context: *mut c_void,
    ) {
        if err != 0 || context.is_null() || txt.is_null() {
            return;
        }
        // SAFETY: `context` is the `Arc<OnFound>` `on_browse` passed; `txt`
        // points at `txt_len` bytes for the duration of the callback.
        let (on_found, data) = unsafe {
            (
                &*(context as *const Arc<OnFound>),
                std::slice::from_raw_parts(txt, txt_len as usize),
            )
        };
        let pairs = decode_txt(data);
        // A panic must not unwind into C.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| on_found(pairs)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn txt_records_round_trip_and_skip_junk() {
        let pairs = vec![
            ("v".to_string(), "2".to_string()),
            ("r0".to_string(), "abc=def".to_string()),
        ];
        let raw = encode_txt(&pairs).unwrap();
        assert_eq!(raw[0], 3);
        assert_eq!(decode_txt(&raw), pairs);
        // A truncated entry, one without '=', and invalid UTF-8 are skipped.
        let mut junk = raw.clone();
        junk.extend_from_slice(&[3, b'a', b'b', b'c', 2, 0xff, 0xfe, 9, b'x']);
        assert_eq!(decode_txt(&junk), pairs);
        assert!(encode_txt(&[("k".into(), "x".repeat(254))]).is_err());
        assert_eq!(encode_txt(&[]).unwrap(), vec![0]);
    }

    /// Needs a running DNS-SD service (Bonjour, or avahi-daemon with the
    /// compatibility library): `cargo test -p fileshare-discovery
    /// --features dnssd -- --ignored dnssd`.
    #[cfg(any(target_os = "ios", feature = "dnssd"))]
    #[test]
    #[ignore]
    fn dnssd_finds_its_own_registration() {
        use std::time::{Duration, Instant};
        let pairs = vec![
            ("v".to_string(), "2".to_string()),
            ("id".to_string(), "dnssd-test".to_string()),
        ];
        let _reg = Registration::new(
            "fileshare-dnssd-test",
            "_fileshare-test._udp",
            40404,
            &pairs,
        )
        .unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let _browser = Browser::start("_fileshare-test._udp", move |p| {
            let _ = tx.send(p);
        })
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let got = rx
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .expect("found itself");
            if got == pairs {
                break;
            }
        }
    }
}
