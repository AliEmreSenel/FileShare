use clap::Parser;
use crossterm::{
    event::{self, Event as TermEvent},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use fileshare_cli::session::connect_or_embedded;
use fileshare_core::engine::Event;
use fileshare_ipc::{parse_qr_uri, Backend, Group, Known, PeersUpdateParams, SendParams, Sent};
use fileshare_tui::{
    app::{Action, App, Modal},
    ui::render,
};
use ratatui::{backend::CrosstermBackend, Terminal};
use std::{io, path::PathBuf, sync::Arc, time::Duration};

#[derive(Debug, Parser)]
#[command(name = "fileshare-tui", version, about = "FileShare v2 Terminal UI")]
struct Args {
    /// Override daemon IPC socket path (Unix) or named pipe (Windows).
    #[arg(long)]
    socket: Option<String>,
    /// Override state directory (for embedded fallback).
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// Override download directory (for embedded fallback).
    #[arg(long)]
    download_dir: Option<PathBuf>,
    /// Run with an in-process embedded node instead of connecting to the daemon.
    #[arg(long)]
    one_shot: bool,
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    let downloads = args.download_dir.clone();
    let default = || fileshare_core::engine::default_dirs("fileshare").1;
    let download_dir = downloads.clone().unwrap_or_else(default);
    let (socket, state) = (args.socket.as_deref(), args.state_dir.clone());
    let session = connect_or_embedded(socket, state, downloads, args.one_shot).await;
    let session = match session {
        Ok(session) => session,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    };

    enable_raw_mode().expect("enable raw mode");
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen).expect("enter alt screen");
    let term_backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(term_backend).expect("create terminal");

    let run_res = run_loop(
        &mut terminal,
        session.backend.clone(),
        session.embedded,
        download_dir,
    )
    .await;

    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
    let _ = terminal.show_cursor();

    session.finish().await;

    if let Err(e) = run_res {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

async fn load_identities(app: &mut App, b: &Arc<dyn Backend>) {
    match b.call_ext("identities.list", serde_json::json!({})).await {
        Ok(res) => {
            if let Some(Modal::Identities(ref mut id_state)) = app.modal {
                id_state.default_slug = res["default"].as_str().unwrap_or("default").to_string();
                id_state.identities = res["identities"].as_array().cloned().unwrap_or_default();
                if id_state.cursor >= id_state.identities.len() && !id_state.identities.is_empty() {
                    id_state.cursor = id_state.identities.len() - 1;
                }
                id_state.status_line = Some(format!("{} identity(ies)", id_state.identities.len()));
            }
        }
        Err(e) => {
            if let Some(Modal::Identities(ref mut id_state)) = app.modal {
                id_state.status_line = Some(format!("Unavailable: {e}"));
            }
        }
    }
}

async fn load_relays(app: &mut App, b: &Arc<dyn Backend>) {
    match b.call_ext("relay.list", serde_json::json!({})).await {
        Ok(res) => {
            if let Some(Modal::Relays(ref mut r)) = app.modal {
                r.relays = res["relays"].as_array().cloned().unwrap_or_default();
                r.groups = res["groups"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                if r.cursor >= r.relays.len() && !r.relays.is_empty() {
                    r.cursor = r.relays.len() - 1;
                }
                r.loading = false;
                r.status_line = Some(format!("{} relay(s)", r.relays.len()));
            }
        }
        Err(e) => {
            if let Some(Modal::Relays(ref mut r)) = app.modal {
                r.loading = false;
                r.status_line = Some(format!("Unavailable: {e}"));
            }
        }
    }
}

async fn refresh_all(app: &mut App, b: &Arc<dyn Backend>) {
    if let Ok(st) = b.status().await {
        app.status = Some(st);
    }
    let peers = Known::devices(&**b).await.unwrap_or_default();
    let nearby = b.peers_nearby().await.unwrap_or_default();
    let groups = Group::all(&**b).await.unwrap_or_default();
    app.update_peers(peers, nearby, groups);
    if let Ok(transfers) = b.transfers_list().await {
        app.update_transfers(transfers);
    }
}

type Then = Box<dyn FnOnce(&mut App) + Send>;

async fn run_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    b: Arc<dyn Backend>,
    embedded: bool,
    download_dir: PathBuf,
) -> Result<(), String> {
    let mut app = App::new(embedded, download_dir);
    refresh_all(&mut app, &b).await;
    let mut ev_rx = b.subscribe().await.map_err(|e| e.to_string())?;
    let mut up = b.connection_state();
    // Something may have been missed.
    let mut stale = false;
    // What comes of the things that may take long: nothing waits for them.
    let (done, mut results) = tokio::sync::mpsc::unbounded_channel::<Then>();

    let (key_tx, mut key_rx) = tokio::sync::mpsc::unbounded_channel();
    std::thread::spawn(move || loop {
        if event::poll(Duration::from_millis(100)).unwrap_or(false) {
            if let Ok(TermEvent::Key(k)) = event::read() {
                if key_tx.send(k).is_err() {
                    break;
                }
            }
        }
    });

    let mut tick = tokio::time::interval(Duration::from_millis(250));
    loop {
        terminal
            .draw(|f| render(f, &app))
            .map_err(|e| e.to_string())?;

        let action = tokio::select! {
            _ = tick.tick() => {
                app.tick();
                if std::mem::take(&mut stale) {
                    refresh_all(&mut app, &b).await;
                }
                Action::None
            }
            Ok(()) = async {
                match &mut up {
                    Some(up) => up.changed().await,
                    None => std::future::pending().await,
                }
            } => {
                if up.as_ref().is_some_and(|up| !*up.borrow()) {
                    app.set_toast("FileShare isn't running any more. Waiting for it…", true);
                }
                Action::None
            }
            Some(then) = results.recv() => {
                then(&mut app);
                stale = true;
                Action::None
            }
            ev = Event::next(&mut ev_rx) => {
                match ev {
                    Some(Event::Missed | Event::GroupsChanged) => stale = true,
                    Some(ev) => app.on_event(ev),
                    None => return Err("FileShare has ended.".into()),
                }
                Action::None
            }
            Some(key) = key_rx.recv() => app.handle_key(key),
        };

        match action {
            Action::None => {}
            Action::Quit => break,
            Action::Refresh => refresh_all(&mut app, &b).await,
            Action::Look(id) => match b.transfers_get(id).await {
                Ok(offer) => app.look_at(offer),
                Err(e) => app.set_toast(e.to_string(), true),
            },
            Action::Accept {
                id,
                files,
                dest_dir,
            } => match b.accept(id, files, dest_dir).await {
                Ok(()) => {
                    app.set_toast(format!("Accepted transfer {id}"), false);
                    refresh_all(&mut app, &b).await;
                }
                Err(e) => app.set_toast(format!("Accept failed: {e}"), true),
            },
            Action::Reject { id } => match b.reject(id, Some("rejected in TUI".into())).await {
                Ok(()) => {
                    app.set_toast(format!("Rejected {id}"), false);
                    refresh_all(&mut app, &b).await;
                }
                Err(e) => app.set_toast(format!("Reject failed: {e}"), true),
            },
            Action::Pause { id } => {
                if let Err(e) = b.pause(id).await {
                    app.set_toast(format!("Pause failed: {e}"), true);
                }
                refresh_all(&mut app, &b).await;
            }
            Action::Resume { id } => {
                if let Err(e) = b.resume(id).await {
                    app.set_toast(format!("Resume failed: {e}"), true);
                }
                refresh_all(&mut app, &b).await;
            }
            Action::Cancel { id } => {
                if let Err(e) = b.cancel(id, Some("cancelled in TUI".into())).await {
                    app.set_toast(format!("Cancel failed: {e}"), true);
                }
                refresh_all(&mut app, &b).await;
            }
            Action::Retry { id } => {
                if let Err(e) = b.retry(id).await {
                    app.set_toast(format!("Retry failed: {e}"), true);
                }
                refresh_all(&mut app, &b).await;
            }
            Action::Remove { id } => {
                if let Err(e) = b.remove(id).await {
                    app.set_toast(format!("Remove failed: {e}"), true);
                }
                refresh_all(&mut app, &b).await;
            }
            Action::Send { to, paths, message } => {
                let (b, done) = (b.clone(), done.clone());
                tokio::spawn(async move {
                    if to.starts_with(Group::SCHEME) {
                        let what = SendParams {
                            to,
                            paths,
                            message,
                            ..Default::default()
                        };
                        let sent = Group::send(&*b, what).await;
                        let _ = done.send(Box::new(move |app| match sent {
                            Ok(all) => match Sent::missed(&all) {
                                Some(why) => app.set_toast(why, true),
                                None => {
                                    app.set_toast(format!("Offered to {} people", all.len()), false)
                                }
                            },
                            Err(e) => app.set_toast(format!("Send failed: {e}"), true),
                        }));
                        return;
                    }
                    let sent = b.send(to, paths, message).await;
                    let _ = done.send(Box::new(move |app| match sent {
                        Ok(id) => app.set_toast(format!("Offer sent: {id}"), false),
                        Err(e) => app.set_toast(format!("Send failed: {e}"), true),
                    }));
                });
            }
            Action::ToggleVerify { peer, verified } => {
                let params = PeersUpdateParams {
                    verified: Some(verified),
                    ..PeersUpdateParams::of(peer)
                };
                if let Err(e) = b.peers_update(params).await {
                    app.set_toast(format!("Update peer failed: {e}"), true);
                }
                refresh_all(&mut app, &b).await;
            }
            Action::ToggleAutoAccept { peer, auto_accept } => {
                let params = serde_json::json!({ "way": peer, "accept": auto_accept });
                let done = b.call_ext("people.accept", params).await;
                refresh_all(&mut app, &b).await;
                let is = app
                    .peers
                    .iter()
                    .any(|p| p.peer == Some(peer) && p.auto_accept);
                match done {
                    Err(e) => app.set_toast(format!("Update peer failed: {e}"), true),
                    Ok(_) if auto_accept && !is => {
                        app.set_toast("Verify the device first (v)", true)
                    }
                    Ok(_) => {}
                }
            }
            Action::AnswerGroup { group, yes } => {
                let answer = serde_json::json!({ "group": group, "yes": yes });
                if let Err(e) = b.call_ext("groups.answer", answer).await {
                    app.set_toast(format!("Group answer failed: {e}"), true);
                }
                refresh_all(&mut app, &b).await;
            }
            Action::CreateCode => match b.code_create(Some(600)).await {
                Ok(res) => {
                    if let Some(Modal::CodePair(ref mut c)) = app.modal {
                        c.generated_code = Some(res.code);
                        c.generated_qr_uri = Some(res.qr_uri);
                    }
                }
                Err(e) => app.set_toast(format!("Code creation failed: {e}"), true),
            },
            Action::PairCode { code } => {
                let (b, done) = (b.clone(), done.clone());
                tokio::spawn(async move {
                    let is_link = parse_qr_uri(&code).is_ok();
                    let paired = b.code_pair(code).await;
                    let _ = done.send(Box::new(move |app| match (paired, &mut app.modal) {
                        (Ok(peer), modal) => {
                            if matches!(modal, Some(Modal::CodePair(_))) {
                                *modal = None;
                            }
                            let who = peer.fingerprint();
                            let done = match is_link {
                                true => format!(
                                    "Added {who}, not verified: anyone may have made that link"
                                ),
                                false => format!("Paired & verified {who}"),
                            };
                            app.set_toast(done, false);
                        }
                        (Err(e), Some(Modal::CodePair(c))) => {
                            c.status_line = Some(format!("Failed: {e}"));
                        }
                        (Err(e), _) => app.set_toast(format!("Pairing failed: {e}"), true),
                    }));
                });
            }
            Action::LoadMyQr => match b.qr_mine().await {
                Ok(uri) => {
                    if let Some(Modal::CodePair(ref mut c)) = app.modal {
                        c.my_qr_uri = Some(uri);
                    }
                }
                Err(e) => app.set_toast(format!("QR load failed: {e}"), true),
            },
            Action::LoadRelays => {
                load_relays(&mut app, &b).await;
            }
            Action::DiscoverRelays => {
                match b.call_ext("relay.discover", serde_json::json!({})).await {
                    Ok(_) => load_relays(&mut app, &b).await,
                    Err(e) => {
                        if let Some(Modal::Relays(ref mut r)) = app.modal {
                            r.loading = false;
                            r.status_line = Some(format!("Discover failed: {e}"));
                        }
                    }
                }
            }
            Action::StarRelay { url, starred } => {
                match b
                    .call_ext(
                        "relay.star",
                        serde_json::json!({ "url": url, "starred": starred }),
                    )
                    .await
                {
                    Ok(_) => load_relays(&mut app, &b).await,
                    Err(e) => {
                        if let Some(Modal::Relays(ref mut r)) = app.modal {
                            r.loading = false;
                            r.status_line = Some(format!("Star update failed: {e}"));
                        }
                    }
                }
            }
            Action::LoadIdentities => {
                load_identities(&mut app, &b).await;
            }
            Action::CreateIdentity { label } => {
                match b
                    .call_ext("identities.create", serde_json::json!({ "label": label }))
                    .await
                {
                    Ok(_) => load_identities(&mut app, &b).await,
                    Err(e) => {
                        if let Some(Modal::Identities(ref mut id_state)) = app.modal {
                            id_state.status_line = Some(format!("Create failed: {e}"));
                        }
                    }
                }
            }
            Action::SetDefaultIdentity { slug } => {
                match b
                    .call_ext(
                        "identities.set_default",
                        serde_json::json!({ "slug": slug }),
                    )
                    .await
                {
                    Ok(_) => {
                        load_identities(&mut app, &b).await;
                        if let Some(Modal::Identities(ref mut id_state)) = app.modal {
                            let when = "is the default once FileShare starts again";
                            id_state.status_line = Some(format!("{slug} {when}"));
                        }
                    }
                    Err(e) => {
                        if let Some(Modal::Identities(ref mut id_state)) = app.modal {
                            id_state.status_line = Some(format!("Set default failed: {e}"));
                        }
                    }
                }
            }
            Action::DeleteIdentity { slug } => {
                match b
                    .call_ext("identities.delete", serde_json::json!({ "slug": slug }))
                    .await
                {
                    Ok(_) => load_identities(&mut app, &b).await,
                    Err(e) => {
                        if let Some(Modal::Identities(ref mut id_state)) = app.modal {
                            id_state.status_line = Some(format!("Delete failed: {e}"));
                        }
                    }
                }
            }
        }
    }
    Ok(())
}
