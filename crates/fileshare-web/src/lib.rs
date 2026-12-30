//! FileShare in a browser. This is the same engine as everywhere else,
//! compiled to WebAssembly as an ordinary program with threads, files and
//! clocks (`wasm32-wasip1-threads`). What the program can't have there, it
//! asks the page for: WebSockets and WebRTC connections. The other side of
//! all of this is `apps/desktop/src/web`.
#![cfg(target_os = "wasi")]

mod host;
mod peer;
mod socket;

use fileshare_app::{App, BackendMode};
use fileshare_core::engine::Event;
use fileshare_daemon::{config::DaemonConfig, notify, DaemonOptions};
use fileshare_ipc::Group;
use host::Out;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
};
use tokio::runtime::Runtime;

static RUNTIME: OnceLock<Runtime> = OnceLock::new();
static APP: OnceLock<Arc<App>> = OnceLock::new();

/// What the page says about where it runs.
#[derive(Deserialize)]
struct Around {
    /// The server the page came from, as `wss://host/v2/ws`.
    server: String,
    /// The page's own address, without a path.
    page: String,
    threads: usize,
}

/// Start FileShare. The page hears [`Out::Started`] once it's up.
fn start(around: &[u8]) {
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .without_time()
        .with_max_level(tracing::Level::INFO)
        .try_init();
    let around: Around = serde_json::from_slice(around).expect("written by the page");
    // No I/O: whatever waits for a socket waits for the page here.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(around.threads)
        .max_blocking_threads(around.threads.max(4))
        // Starting a thread takes a browser long.
        .thread_keep_alive(std::time::Duration::from_secs(600))
        .enable_time()
        .build()
        .expect("threads can be started");
    let runtime = RUNTIME.get_or_init(|| runtime);
    runtime.spawn(async move {
        let went = match up(around).await {
            Ok(()) => json!(null),
            Err(e) => json!(e.to_string()),
        };
        host::tell(Out::Started, 0, went.to_string().as_bytes());
    });
}

async fn up(around: Around) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    fileshare_rendezvous::open::open_with(socket::open);
    fileshare_webrtc::peer::make_with(peer::make);
    let (state, downloads) = (Path::new("/state"), PathBuf::from("/downloads"));
    let config_path = state.join("config.toml");
    let new = !config_path.exists();
    DaemonConfig::change(&Default::default(), Some(&config_path), None, |config| {
        if new {
            config.discovery.rendezvous_servers = vec![around.server];
        }
        // The page hands each over as a whole, and deletes it as a whole.
        config.node.folder_each = true;
        Ok(())
    })?;
    std::fs::create_dir_all(&downloads)?;
    let daemon = fileshare_daemon::start_embedded(DaemonOptions {
        config_path,
        state_dir: Some(state.into()),
        download_dir: Some(downloads.clone()),
        socket: None,
        tcp_bind: None,
        display_name: None,
        keychain: false,
        bundled_modules: None,
    })
    .await?;
    let app = App::new(
        daemon.backend.clone(),
        BackendMode::Embedded,
        state.into(),
        downloads,
    )
    .in_page(around.page);
    let mut events = app.backend().subscribe().await?;
    let app = APP.get_or_init(|| Arc::new(app));
    tokio::spawn(async move {
        let mut news = notify::News::default();
        let mut missed = Vec::new().into_iter();
        // What was there before this heard of anything.
        let mut next = Some(Event::Missed);
        while let Some(event) = next {
            if let Event::Missed = event {
                match app.list_transfers().await {
                    Ok(all) => missed = news.missed(all).into_iter(),
                    Err(e) => tracing::warn!("asking for the transfers: {e}"),
                }
            }
            let groups = match event {
                // Not knowing isn't that nobody asks any more.
                Event::Missed | Event::GroupsChanged => Group::all(&**app.backend()).await.ok(),
                _ => None,
            };
            if let Some(all) = groups {
                let (new, over) = news.asked(&all);
                for g in new.into_iter().filter(|_| app.should_notify_offer()) {
                    if let Some(id) = g.id() {
                        tell_host(id, notify::group_text(g));
                    }
                }
                for id in over {
                    tell_host(id, Default::default());
                }
            }
            tell_user(app, &mut news, &event);
            let event = serde_json::to_vec(&event).unwrap_or_default();
            host::tell(Out::Event, 0, &event);
            next = match missed.next() {
                Some(event) => Some(event),
                None => Event::next(&mut events).await,
            };
        }
    });
    // It's there as long as the page is.
    std::mem::forget(daemon);
    Ok(())
}

/// Offers, results and what waits, for the page to show as notifications.
fn tell_user(app: &App, news: &mut notify::News, event: &Event) {
    let mut note = None;
    match event {
        Event::OfferReceived { transfer } => {
            if news.offered(transfer) && app.should_notify_offer() {
                tell_host(transfer.id, notify::offer_text(transfer));
            }
        }
        Event::TransferUpdated { transfer } => note = news.of(transfer),
        Event::TransferRemoved { id, .. } => news.removed(id),
        _ => {}
    }
    // One without words takes away what was shown.
    for id in news.settled() {
        tell_host(id, Default::default());
    }
    if let Some(n) = note.filter(|_| app.should_notify_completion()) {
        tell_host(n.id, (n.title, n.body));
    }
}

fn tell_host(id: impl std::fmt::Display, (title, body): (String, String)) {
    let note = json!({ "id": id.to_string(), "title": title, "body": body });
    host::tell(Out::Notify, 0, note.to_string().as_bytes());
}

/// The page asks for something, by name.
fn call(id: u32, asked: &[u8]) {
    #[derive(Deserialize)]
    struct Call {
        name: String,
        args: Value,
    }
    let runtime = RUNTIME.get().expect("started before it's asked anything");
    let asked: Result<Call, _> = serde_json::from_slice(asked);
    runtime.spawn(async move {
        let result = match (asked, APP.get()) {
            (Ok(Call { name, args }), Some(app)) => app.call(&name, args).await,
            (Err(e), _) => Err(e.to_string()),
            (_, None) => Err("FileShare is starting.".into()),
        };
        match result {
            Ok(value) => host::tell(Out::Answer, id, value.to_string().as_bytes()),
            Err(why) => host::tell(Out::Refusal, id, why.as_bytes()),
        }
    });
}
