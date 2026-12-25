//! Local IPC protocol (`docs/IPC.md`), [`Backend`] trait, [`IpcBackend`], and [`EmbeddedBackend`].

pub mod backend;
pub mod client;
pub mod embedded;
pub mod endpoint;
pub mod error;
pub mod ledger;
pub mod lock;
pub mod module;
pub mod protocol;
pub mod qr;
pub mod server;

pub use backend::{dispatch_rpc, Backend};
pub use client::{IpcBackend, IpcClientConfig};
pub use embedded::{
    ConfigHandler, EmbeddedBackend, IdentityBackend, MethodHandler, TransferBridge,
};
pub use endpoint::Endpoint;
pub use error::{codes, IpcError, Result};
pub use ledger::{Decision, Ledger};
pub use protocol::*;
pub use qr::{format_code_qr, format_peer_qr, parse_qr_uri, ParsedQr};
#[cfg(any(unix, windows))]
pub use server::IpcServer;

/// This computer's name, to go by until the user picks another. `None`
/// where the system has none worth showing (phones say `localhost`).
pub fn hostname() -> Option<String> {
    let env = |name| std::env::var(name).ok();
    env("HOSTNAME")
        .or_else(|| env("COMPUTERNAME"))
        .or_else(system_hostname)
        .map(|s| s.trim().trim_end_matches(".local").to_string())
        .filter(|s| !s.is_empty() && s != "localhost")
}

/// Shells rarely export `HOSTNAME`, and services never have it.
#[cfg(unix)]
fn system_hostname() -> Option<String> {
    let mut buf = [0u8; 256];
    // SAFETY: the length is that of `buf`, less one so it stays terminated.
    let r = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len() - 1) };
    let name = std::ffi::CStr::from_bytes_until_nul(&buf).ok()?;
    (r == 0).then(|| name.to_string_lossy().into_owned())
}

#[cfg(not(unix))]
fn system_hostname() -> Option<String> {
    None
}
