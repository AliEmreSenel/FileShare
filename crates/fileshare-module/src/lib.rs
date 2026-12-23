//! For writing FileShare modules (`docs/MODULES.md`). A module implements
//! [`Guest`] and has a `main` that hands it to [`run`]. It's built for
//! `wasm32-wasip2` with `--cfg tokio_unstable`, and is otherwise an ordinary
//! tokio program with one thread: it has sockets, timers, tasks, files where
//! FileShare allows them, and [`open`] for the rest.
//!
//! It can be built for the computer as well, which is handy for its tests.

pub use fileshare_core as core;
pub use fileshare_ipc::{self as ipc, module::*};

use fileshare_ipc::IpcBackend;
use std::{future::Future, io, process::ExitCode, sync::Arc};
use tokio::sync::watch;

pub mod tls;

#[cfg(target_os = "wasi")]
mod wit {
    wit_bindgen::generate!({ path: "wit", generate_all });
}

/// Be FileShare's module until it's told to stop. `work` is what the module
/// does on its own; it has to end soon after the flag it gets turns `true`.
pub async fn run<G: Guest, F>(
    guest: Arc<G>,
    work: impl FnOnce(Arc<G>, watch::Receiver<bool>) -> F,
) -> ExitCode
where
    F: Future<Output = ()> + Send + 'static,
{
    // FileShare's log has the time and all already.
    let _ = tracing_subscriber::fmt()
        .with_writer(io::stderr)
        .with_ansi(false)
        .without_time()
        .with_max_level(tracing_subscriber::filter::LevelFilter::INFO)
        .try_init();
    let (stop, stopped) = watch::channel(false);
    let working = tokio::spawn(work(guest.clone(), stopped));
    let served = match open(&Open::Calls).await {
        Ok(calls) => serve(guest, calls).await,
        Err(e) => Err(e.into()),
    };
    let _ = stop.send(true);
    let _ = working.await;
    match served {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("lost FileShare: {e}");
            ExitCode::FAILURE
        }
    }
}

/// FileShare itself, for modules with [`Need::Fileshare`]. It answers once
/// it's up, which may be after its modules are.
pub async fn fileshare() -> io::Result<IpcBackend> {
    Ok(IpcBackend::over(open(&Open::Fileshare).await?))
}
