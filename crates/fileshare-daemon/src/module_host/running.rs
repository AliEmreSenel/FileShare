//! A module that's a program of its own, on a thread of its own.

use super::Desk;
use crate::module::Main;
use fileshare_ipc::module::Around;
use std::{
    future::Future,
    io,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};
use tokio::sync::{oneshot, Notify};

pub struct Running {
    ended: oneshot::Receiver<String>,
    end: Arc<End>,
}

#[derive(Default)]
pub struct End {
    /// For a program that doesn't notice it's told.
    pub now: AtomicBool,
    told: Notify,
}

impl Running {
    /// How it ended, once it does.
    pub async fn ended(&mut self) -> String {
        let how = (&mut self.ended).await;
        how.unwrap_or_else(|_| "it crashed".into())
    }

    /// End it, whatever it's doing.
    pub fn end(&self) {
        self.end.now.store(true, Ordering::Relaxed);
        self.end.told.notify_one();
        super::wasm::interrupt();
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.end();
    }
}

/// Run `work`, which says how it ended.
pub fn start<F: Future<Output = String>>(
    id: &str,
    around: Option<Around>,
    work: impl FnOnce(Arc<End>) -> F + Send + 'static,
) -> io::Result<Running> {
    let end = Arc::<End>::default();
    let (tx, ended) = oneshot::channel();
    let ending = end.clone();
    let mut runtime = tokio::runtime::Builder::new_current_thread();
    if let Some(around) = around.clone() {
        runtime.on_thread_start(move || around.clone().enter());
    }
    let runtime = runtime.enable_all().build()?;
    let name = format!("module-{id}");
    std::thread::Builder::new().name(name).spawn(move || {
        if let Some(around) = around {
            around.enter();
        }
        let how = runtime.block_on(async {
            tokio::select! {
                how = work(ending.clone()) => how,
                () = ending.told.notified() => "it was stopped".into(),
            }
        });
        // What it still does in the background ends with it.
        runtime.shutdown_background();
        let _ = tx.send(how);
    })?;
    Ok(Running { ended, end })
}

/// Start one that's compiled in.
pub fn compiled(main: fn() -> Main, desk: Arc<Desk>, data: PathBuf) -> io::Result<Running> {
    let id = desk.manifest.id.clone();
    let around = Around {
        attend: Arc::new(move |stream| desk.attend(stream)),
        data,
    };
    start(&id, Some(around), move |_| async move {
        match main().await {
            Ok(()) => "it ended".into(),
            Err(e) => e.to_string(),
        }
    })
}
