use clap::Parser;
use crossterm::{
    event::{self, Event as TermEvent},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use fileshare_core::{
    engine::NodeBuilder,
    transport::{tcp::TcpTransport, Transport},
    Identity,
};
use fileshare_ipc::{
    endpoint::default_endpoint_with_state, Backend, EmbeddedBackend, Endpoint, IpcBackend,
};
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

async fn connect_backend(args: &Args) -> Result<(Arc<dyn Backend>, bool, PathBuf), String> {
    let (def_state, def_dl) = fileshare_core::engine::default_dirs("fileshare");
    let state = args.state_dir.clone().unwrap_or(def_state);
    let download = args.download_dir.clone().unwrap_or(def_dl);
    let endpoint = match args.socket.as_deref() {
        Some(s) => Endpoint::from_user_arg(s),
        None => default_endpoint_with_state(&state),
    };

    if !args.one_shot {
        match IpcBackend::connect(endpoint).await {
            Ok(client) => return Ok((Arc::new(client), false, download)),
            Err(e) if e.is_not_running() => {}
            Err(e) => return Err(e.to_string()),
        }
    }

    let identity =
        Identity::load_or_create(&state.join("identity.key")).map_err(|e| e.to_string())?;
    let mut cfg = fileshare_core::engine::NodeConfig::new(state, download.clone());
    cfg.display_name = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .ok()
        .filter(|s| !s.trim().is_empty());
    let tcp: Arc<dyn Transport> = Arc::new(TcpTransport {
        bind: "0.0.0.0:0".parse().expect("valid bind addr"),
    });
    let node = NodeBuilder::new(identity, cfg)
        .transport(tcp)
        .start()
        .await
        .map_err(|e| e.to_string())?;
    let backend = Arc::new(EmbeddedBackend::new(node).with_version(env!("CARGO_PKG_VERSION")));
    Ok((backend, true, download))
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    let (backend, embedded, download_dir) = match connect_backend(&args).await {
        Ok(b) => b,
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

    let run_res = run_loop(&mut terminal, backend.clone(), embedded, download_dir).await;

    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
    let _ = terminal.show_cursor();

    if embedded {
        let _ = backend.shutdown().await;
    }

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
    let peers = b.peers_list().await.unwrap_or_default();
    let nearby = b.peers_nearby().await.unwrap_or_default();
    app.update_peers(peers, nearby);
    if let Ok(transfers) = b.transfers_list().await {
        app.update_transfers(transfers);
    }
}

async fn run_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    b: Arc<dyn Backend>,
    embedded: bool,
    download_dir: PathBuf,
) -> Result<(), String> {
    let mut app = App::new(embedded, download_dir);
    refresh_all(&mut app, &b).await;
    let mut ev_rx = b.subscribe().await.map_err(|e| e.to_string())?;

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
                if let Ok(transfers) = b.transfers_list().await {
                    app.update_transfers(transfers);
                }
                Action::None
            }
            ev = ev_rx.recv() => {
                if let Ok(ev) = ev {
                    app.on_event(ev);
                }
                Action::None
            }
            Some(key) = key_rx.recv() => app.handle_key(key),
        };

        match action {
            Action::None => {}
            Action::Quit => break,
            Action::Refresh => refresh_all(&mut app, &b).await,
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
            Action::Send { to, paths, message } => match b.send(to, paths, message).await {
                Ok(id) => {
                    app.set_toast(format!("Offer sent: {id}"), false);
                    refresh_all(&mut app, &b).await;
                }
                Err(e) => app.set_toast(format!("Send failed: {e}"), true),
            },
            Action::ToggleVerify { peer, verified } => {
                let params = app.apply_update_params(peer, Some(verified), None);
                if let Err(e) = b.peers_update(params).await {
                    app.set_toast(format!("Update peer failed: {e}"), true);
                }
                refresh_all(&mut app, &b).await;
            }
            Action::ToggleAutoAccept { peer, auto_accept } => {
                let params = app.apply_update_params(peer, None, Some(auto_accept));
                if let Err(e) = b.peers_update(params).await {
                    app.set_toast(format!("Update peer failed: {e}"), true);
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
            Action::PairCode { code } => match b.code_pair(code).await {
                Ok(peer) => {
                    app.modal = None;
                    app.set_toast(format!("Paired & verified {}", peer.fingerprint()), false);
                    refresh_all(&mut app, &b).await;
                }
                Err(e) => {
                    if let Some(Modal::CodePair(ref mut c)) = app.modal {
                        c.status_line = Some(format!("Failed: {e}"));
                    }
                }
            },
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
                    Ok(_) => load_identities(&mut app, &b).await,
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
