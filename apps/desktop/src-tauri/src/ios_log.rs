//! Logging to the iOS unified system log (visible with `xtool logs`).

use std::{ffi::CString, io};

fn syslog(priority: libc::c_int, msg: &str) {
    for line in msg.lines().filter(|l| !l.trim().is_empty()) {
        if let Ok(c) = CString::new(line.replace('\0', "")) {
            // SAFETY: a constant format string and a NUL-terminated argument.
            unsafe { libc::syslog(priority, c"fileshare: %s".as_ptr(), c.as_ptr()) };
        }
    }
}

pub fn install_panic_hook() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        syslog(libc::LOG_ERR, &format!("panic: {info}"));
        previous(info);
    }));
}

/// A `tracing_subscriber` writer that sends each formatted event to syslog.
#[derive(Clone, Copy)]
pub struct Syslog;

impl io::Write for Syslog {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        syslog(libc::LOG_NOTICE, &String::from_utf8_lossy(buf));
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Syslog {
    type Writer = Syslog;
    fn make_writer(&'a self) -> Self::Writer {
        Syslog
    }
}
