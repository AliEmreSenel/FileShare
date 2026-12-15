//! Tauri 2 application bootstrap, tray menu, deep-link routing, and event streaming.
// Desktop-only items (daemon backend, tray, window controls) are unused on mobile.
#![cfg_attr(any(target_os = "ios", target_os = "android"), allow(unused))]

pub mod backend;
pub mod background;
pub mod commands;
pub mod in_place;
#[cfg(target_os = "ios")]
mod ios_log;
pub mod offer_notice;
pub mod picked;
pub mod prefs;
pub mod qr_svg;
mod reveal;
pub mod share;

use crate::{
    backend::{connect_backend, BackendMode},
    commands::{AppState, BackendService},
};
use fileshare_core::{engine::Event, store::Status};
use std::{path::PathBuf, sync::Arc};
use tauri::{Emitter, Manager};
use tauri_plugin_deep_link::DeepLinkExt;
use tauri_plugin_notification::NotificationExt;

#[cfg(not(any(target_os = "ios", target_os = "android")))]
use tauri::{
    menu::{MenuBuilder, MenuItemBuilder},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
};

fn resolve_app_dirs(app: &tauri::App) -> (PathBuf, PathBuf) {
    #[cfg(any(target_os = "ios", target_os = "android"))]
    {
        let state_dir = app
            .path()
            .app_local_data_dir()
            .or_else(|_| app.path().app_data_dir())
            .unwrap_or_else(|_| fileshare_core::engine::default_dirs("fileshare").0);
        // iOS: Documents, which the Files app shows (UIFileSharingEnabled).
        #[cfg(target_os = "ios")]
        let dl_dir = app
            .path()
            .document_dir()
            .unwrap_or_else(|_| state_dir.join("Downloads"));
        #[cfg(target_os = "android")]
        let dl_dir = app
            .path()
            .download_dir()
            .unwrap_or_else(|_| state_dir.join("Downloads"));
        (state_dir, dl_dir)
    }
    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    {
        let _ = app;
        fileshare_core::engine::default_dirs("fileshare")
    }
}

/// Route URLs and paths handed to the app by the OS: `fileshare://share`
/// (a phone share sheet finished staging files), other `fileshare://` links,
/// and local files from "Open with", "Send to" or the dock.
fn handle_incoming_urls(app: &tauri::AppHandle, service: &BackendService, urls: Vec<String>) {
    let args = share::classify_args(urls);
    let mut shared = !args.paths.is_empty();
    if shared {
        service.push_shared_paths(args.paths);
    }
    for link in args.links {
        if link.starts_with("fileshare://share") {
            shared = true;
            continue;
        }
        service.push_deep_link(link.clone());
        let _ = app.emit("fileshare://deep-link", link);
    }
    if shared {
        let _ = app.emit("fileshare://shared", ());
    }
    focus_main_window(app);
}

/// The share-sheet inbox: named by the iOS/Android shell, or the app cache.
fn share_inbox(app: &tauri::App) -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os(share::INBOX_ENV).filter(|d| !d.is_empty()) {
        return Some(PathBuf::from(dir));
    }
    #[cfg(any(target_os = "ios", target_os = "android"))]
    if let Ok(cache) = app.path().app_cache_dir() {
        return Some(cache.join("share-inbox"));
    }
    let _ = app;
    None
}

fn focus_main_window(app: &tauri::AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        #[cfg(not(any(target_os = "ios", target_os = "android")))]
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}

#[cfg(not(any(target_os = "ios", target_os = "android")))]
fn setup_desktop_tray(
    app: &tauri::AppHandle,
    mode: BackendMode,
) -> tauri::Result<tauri::menu::MenuItem<tauri::Wry>> {
    let mode_label = match mode {
        BackendMode::Daemon => "Status: Connected to daemon",
        BackendMode::Embedded => "Status: Embedded mode",
    };
    let status_item = MenuItemBuilder::with_id("tray_status", mode_label)
        .enabled(false)
        .build(app)?;
    let send_item = MenuItemBuilder::with_id("tray_send", "Send files…").build(app)?;
    let show_item = MenuItemBuilder::with_id("tray_show", "Open FileShare").build(app)?;
    let quit_item = MenuItemBuilder::with_id("tray_quit", "Quit").build(app)?;

    let menu = MenuBuilder::new(app)
        .item(&status_item)
        .separator()
        .item(&send_item)
        .item(&show_item)
        .separator()
        .item(&quit_item)
        .build()?;

    let tray_icon_bytes = include_bytes!("../icons/tray.png");
    let icon = tauri::image::Image::from_bytes(tray_icon_bytes)?;

    TrayIconBuilder::with_id("main-tray")
        .icon(icon)
        .tooltip("FileShare")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "tray_send" => {
                focus_main_window(app);
                let _ = app.emit("fileshare://tray-send", ());
            }
            "tray_show" => {
                focus_main_window(app);
            }
            "tray_quit" => {
                app.exit(0);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                focus_main_window(tray.app_handle());
            }
        })
        .build(app)?;

    Ok(status_item)
}

fn spawn_event_stream(
    app: tauri::AppHandle,
    service: Arc<BackendService>,
    #[cfg(not(any(target_os = "ios", target_os = "android")))] tray_status: Option<
        tauri::menu::MenuItem<tauri::Wry>,
    >,
) {
    tauri::async_runtime::spawn(async move {
        let mut rx = match service.backend().subscribe().await {
            Ok(rx) => rx,
            Err(e) => {
                tracing::error!("failed to subscribe to backend events: {e}");
                return;
            }
        };

        let mut active_count: usize = 0;
        // Offers whose notification may still be on screen.
        let mut notified = std::collections::HashSet::new();
        loop {
            match rx.recv().await {
                Ok(ev) => {
                    background::observe(&ev);
                    match &ev {
                        Event::OfferReceived { transfer } => {
                            if service.should_notify_offer() {
                                offer_notice::show(&app, transfer);
                                notified.insert(transfer.id);
                            }
                        }
                        Event::TransferUpdated { transfer } => {
                            if transfer.status != Status::AwaitingDecision
                                && notified.remove(&transfer.id)
                            {
                                offer_notice::clear(&app, &transfer.id);
                            }
                            if transfer.role == fileshare_core::wire::Role::Sender
                                && transfer.status.is_terminal()
                            {
                                service.prune_picked().await;
                            }
                            if transfer.status == Status::Completed
                                && service.should_notify_completion()
                            {
                                let peer = transfer
                                    .peer_name
                                    .as_deref()
                                    .unwrap_or(&transfer.peer_fingerprint);
                                let _ = app
                                    .notification()
                                    .builder()
                                    .title("Transfer complete")
                                    .body(format!("Finished transfer with {peer}"))
                                    .show();
                            }
                            if let Ok(all) = service.list_transfers().await {
                                active_count = all
                                    .iter()
                                    .filter(|t| {
                                        matches!(
                                            t.status,
                                            Status::Active
                                                | Status::Offered
                                                | Status::AwaitingDecision
                                        )
                                    })
                                    .count();
                            }
                        }
                        _ => {}
                    }

                    #[cfg(not(any(target_os = "ios", target_os = "android")))]
                    if let Some(ref item) = tray_status {
                        let base = match service.mode() {
                            BackendMode::Daemon => "Daemon",
                            BackendMode::Embedded => "Embedded",
                        };
                        let text = if active_count > 0 {
                            format!("Status: {base} · {active_count} active")
                        } else {
                            format!("Status: {base} · Idle")
                        };
                        let _ = item.set_text(text);
                    }

                    let _ = app.emit("fileshare://event", &ev);
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                    tracing::warn!("event stream lagged by {n} messages");
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    let _ = app.emit(CONNECTION_EVENT, Connection::Unavailable);
                    break;
                }
            }
        }
    });
}

/// Tells the page how the connection to `fileshared` is doing.
const CONNECTION_EVENT: &str = "fileshare://connection";

#[derive(Clone, Copy, serde::Serialize)]
#[serde(rename_all = "lowercase")]
enum Connection {
    /// Lost; reconnecting.
    Lost,
    /// Back: everything shown may be stale.
    Back,
    /// Gone, and it could not be started again.
    Unavailable,
}

/// Follow the connection to `fileshared`: tell the page when it is lost and
/// back, and start `fileshared` again when it stopped instead of restarting.
#[cfg(not(any(target_os = "ios", target_os = "android")))]
fn watch_daemon(
    app: tauri::AppHandle,
    service: Arc<BackendService>,
    tray_status: Option<tauri::menu::MenuItem<tauri::Wry>>,
) {
    let Some(mut up) = service.backend().connection_state() else {
        return;
    };
    let set_tray = move |text: &str| {
        if let Some(item) = &tray_status {
            let _ = item.set_text(text);
        }
    };
    tauri::async_runtime::spawn(async move {
        loop {
            if up.wait_for(|u| !*u).await.is_err() {
                return;
            }
            let _ = app.emit(CONNECTION_EVENT, Connection::Lost);
            set_tray("Status: Reconnecting to fileshared…");
            // A restart (an update, `systemctl restart`) is back within a
            // few seconds; otherwise it stopped, so start it again.
            let back = tokio::time::timeout(std::time::Duration::from_secs(4), up.wait_for(|u| *u))
                .await
                .is_ok();
            if !back {
                tracing::warn!("fileshared stopped; starting it again");
                if !backend::restart_daemon() {
                    let _ = app.emit(CONNECTION_EVENT, Connection::Unavailable);
                    set_tray("Status: fileshared stopped");
                }
            }
            if up.wait_for(|u| *u).await.is_err() {
                return;
            }
            let _ = app.emit(CONNECTION_EVENT, Connection::Back);
            set_tray("Status: Connected to daemon");
        }
    });
}

/// When the app runs the daemon itself, closing the window must not stop
/// transfers: hide it to the tray instead. Quit from the tray menu.
#[cfg(not(any(target_os = "ios", target_os = "android")))]
fn close_to_tray(app: &tauri::AppHandle) {
    let Some(win) = app.get_webview_window("main") else {
        return;
    };
    let w = win.clone();
    let told = std::sync::atomic::AtomicBool::new(false);
    let app = app.clone();
    win.on_window_event(move |event| {
        if let tauri::WindowEvent::CloseRequested { api, .. } = event {
            api.prevent_close();
            let _ = w.hide();
            if !told.swap(true, std::sync::atomic::Ordering::Relaxed) {
                let _ = app
                    .notification()
                    .builder()
                    .title("FileShare is still running")
                    .body("It keeps sending and receiving in the background. Quit it from the tray icon.")
                    .show();
            }
        }
    });
}

/// Daemon extensions for the in-app daemon on phones (see [`run_with_extensions`]).
#[cfg(any(target_os = "ios", target_os = "android"))]
static EXTENSIONS: std::sync::OnceLock<Vec<Arc<dyn fileshare_daemon::extension::DaemonExtension>>> =
    std::sync::OnceLock::new();

#[cfg(any(target_os = "ios", target_os = "android"))]
pub(crate) fn daemon_extensions() -> Vec<Arc<dyn fileshare_daemon::extension::DaemonExtension>> {
    EXTENSIONS.get().cloned().unwrap_or_default()
}

/// The daemon crate, for builds that add extensions.
#[cfg(any(target_os = "ios", target_os = "android"))]
pub use fileshare_daemon;

/// Run the app with extensions plugged into the in-app daemon. A build that
/// adds extensions disables the `mobile-entry` feature and exports its own
/// `start_app` calling this.
#[cfg(any(target_os = "ios", target_os = "android"))]
pub fn run_with_extensions(extensions: Vec<Arc<dyn fileshare_daemon::extension::DaemonExtension>>) {
    let _ = EXTENSIONS.set(extensions);
    run();
}

#[cfg_attr(all(mobile, feature = "mobile-entry"), tauri::mobile_entry_point)]
pub fn run() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    // iOS apps have no visible stderr: log and report panics to the system log.
    #[cfg(target_os = "ios")]
    let _ = {
        ios_log::install_panic_hook();
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_ansi(false)
            .with_writer(ios_log::Syslog)
            .try_init()
    };
    #[cfg(not(target_os = "ios"))]
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();

    let mut builder = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_deep_link::init());

    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    {
        builder = builder.plugin(tauri_plugin_single_instance::init(|app, args, _cwd| {
            // The first argument is the executable.
            let urls: Vec<String> = args.into_iter().skip(1).collect();
            if let Some(state) = app.try_state::<AppState>() {
                handle_incoming_urls(app, &state.0, urls);
            } else {
                focus_main_window(app);
            }
        }));
    }

    builder
        .setup(|app| {
            let (state_dir, download_dir) = resolve_app_dirs(app);
            // Files sent from where they are (iOS) must be readable before
            // the engine resumes the transfers reading them.
            in_place::restore_all(&commands::access_dir(&state_dir));
            let connected =
                tauri::async_runtime::block_on(connect_backend(state_dir.clone(), download_dir))
                    .map_err(std::io::Error::other)?;

            let service = Arc::new(BackendService::new(
                connected.backend,
                connected.mode,
                state_dir,
                connected.download_dir,
            ));

            app.manage(AppState(service.clone()));
            offer_notice::install(app.handle(), service.clone());

            service.set_share_inbox(share_inbox(app));
            {
                let service = service.clone();
                tauri::async_runtime::spawn(async move { service.prune_picked().await });
            }

            // Startup arguments: `fileshare://` links and files to send
            // ("Open with", "Send to", `fileshare-desktop <files>`).
            let launch = share::classify_args(std::env::args().skip(1));
            for u in launch.links {
                if !u.starts_with("fileshare://share") {
                    service.push_deep_link(u);
                }
            }
            if !launch.paths.is_empty() {
                service.push_shared_paths(launch.paths);
            }

            // Register deep-link listener for runtime URL invocations (macOS/mobile/desktop).
            let handle_for_dl = app.handle().clone();
            let svc_for_dl = service.clone();
            app.deep_link().on_open_url(move |event| {
                let urls: Vec<String> = event.urls().into_iter().map(|u| u.to_string()).collect();
                handle_incoming_urls(&handle_for_dl, &svc_for_dl, urls);
            });

            if let Ok(Some(urls)) = app.deep_link().get_current() {
                for u in urls {
                    let u = u.to_string();
                    if !u.starts_with("fileshare://share") {
                        service.push_deep_link(u);
                    }
                }
            }

            #[cfg(not(any(target_os = "ios", target_os = "android")))]
            let tray_status = match setup_desktop_tray(app.handle(), connected.mode) {
                Ok(item) => Some(item),
                Err(e) => {
                    tracing::warn!("desktop tray icon unavailable: {e}");
                    None
                }
            };

            #[cfg(not(any(target_os = "ios", target_os = "android")))]
            {
                // Without a tray icon a hidden window could never be quit.
                if connected.mode == BackendMode::Embedded && tray_status.is_some() {
                    close_to_tray(app.handle());
                }
                watch_daemon(app.handle().clone(), service.clone(), tray_status.clone());
            }

            {
                let service = service.clone();
                tauri::async_runtime::spawn(async move { service.migrate_gui_prefs().await });
            }

            spawn_event_stream(
                app.handle().clone(),
                service,
                #[cfg(not(any(target_os = "ios", target_os = "android")))]
                tray_status,
            );

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_status,
            commands::list_transfers,
            commands::get_transfer,
            commands::transfer_map,
            commands::send_files,
            commands::claim_picked,
            commands::take_dropped,
            commands::pick_in_place,
            commands::accept_transfer,
            commands::reject_transfer,
            commands::pause_transfer,
            commands::set_transfer_limit,
            commands::set_file_priority,
            commands::allow_metered,
            commands::get_activity,
            commands::resume_transfer,
            commands::retry_transfer,
            commands::cancel_transfer,
            commands::remove_transfer,
            commands::list_peers,
            commands::list_nearby_peers,
            commands::update_peer,
            commands::add_peer,
            commands::remove_peer,
            commands::block_peer,
            commands::revoke_code,
            commands::reveal_path,
            commands::open_path,
            commands::restart_app,
            commands::peer_sas,
            commands::create_code,
            commands::pair_code,
            commands::my_qr,
            commands::import_qr,
            commands::get_config,
            commands::set_config,
            commands::preview_offer_paths,
            commands::take_pending_deep_links,
            commands::take_pending_shared_paths,
            commands::take_pending_share,
            commands::blip_status,
            commands::blip_request_code,
            commands::blip_login,
            commands::blip_logout,
            commands::blip_set_level,
            commands::blip_people,
            commands::blip_search,
            commands::blip_save_contact,
            commands::blip_forget_contact,
            commands::blip_send,
            commands::call_ext,
        ])
        .build(tauri::generate_context!())
        .expect("error while building FileShare")
        .run(|app, event| {
            // macOS: files dropped on the dock icon or opened with FileShare.
            // `fileshare://` links arrive through the deep-link plugin instead.
            #[cfg(any(target_os = "macos", target_os = "ios"))]
            if let tauri::RunEvent::Opened { urls } = &event {
                let files: Vec<String> = urls
                    .iter()
                    .filter(|u| u.scheme() == "file")
                    .map(|u| u.to_string())
                    .collect();
                if !files.is_empty() {
                    if let Some(state) = app.try_state::<AppState>() {
                        handle_incoming_urls(app, &state.0, files);
                    }
                }
            }
            let _ = (app, event);
        });
}
