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
mod reveal;
pub mod share;

use crate::{
    backend::connect_backend,
    commands::{AppState, BackendService},
};
use fileshare_app::BackendMode;
use fileshare_core::engine::{Event, Status};
use std::{path::PathBuf, sync::Arc};
use tauri::{Emitter, Manager};
use tauri_plugin_deep_link::DeepLinkExt;
use tauri_plugin_dialog::{DialogExt, MessageDialogKind};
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

/// For the page, at once or when it's there.
fn show_link(app: &tauri::AppHandle, service: &BackendService, link: String) {
    service.push_deep_link(link);
    let _ = app.emit("fileshare://deep-link", ());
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
        show_link(app, service, link);
    }
    if shared {
        let _ = app.emit("fileshare://shared", ());
    }
    focus_main_window(app);
}

/// Started with the computer: only the tray icon shows.
const HIDDEN: &str = "--hidden";

/// What came while FileShare was still starting. A Mac hands over the files the
/// app is opened with before anything of it runs.
static EARLY: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// [`handle_incoming_urls`], as soon as that's possible.
fn incoming_urls(app: &tauri::AppHandle, urls: Vec<String>) {
    let mut early = EARLY.lock().unwrap();
    match app.try_state::<AppState>() {
        Some(state) => {
            drop(early);
            handle_incoming_urls(app, &state.0, urls);
        }
        None => early.extend(urls),
    }
}

/// Without FileShare the app is of no use: say why, and end.
fn cannot_start(app: &tauri::AppHandle, why: String) {
    tracing::error!("FileShare can't start: {why}");
    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.hide();
    }
    let ends = app.clone();
    app.dialog()
        .message(why)
        .title("FileShare can't start")
        .kind(MessageDialogKind::Error)
        .show(move |_| ends.exit(1));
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

        // Groups whose question may still be on screen.
        let mut news = fileshare_daemon::notify::News::default();
        #[cfg(not(any(target_os = "ios", target_os = "android")))]
        let mut tray_says = String::new();
        // What was there before this heard of anything.
        let mut next = Some(Event::Missed);
        let mut missed = Vec::new().into_iter();
        loop {
            match next {
                Some(ev) => {
                    background::observe(&ev);
                    let mut note = None;
                    match &ev {
                        Event::Missed => match service.list_transfers().await {
                            Ok(all) => {
                                background::catch_up(&all);
                                missed = news.missed(all).into_iter();
                            }
                            Err(e) => tracing::warn!("asking for the transfers: {e}"),
                        },
                        Event::OfferReceived { transfer } => {
                            if news.offered(transfer) && service.should_notify_offer() {
                                offer_notice::show(&app, transfer);
                            }
                        }
                        Event::TransferUpdated { transfer } => {
                            if transfer.role == fileshare_core::wire::Role::Sender
                                && transfer.status == Status::Completed
                            {
                                service.prune_picked().await;
                            }
                            note = news.of(transfer);
                        }
                        Event::TransferRemoved { id, .. } => {
                            news.removed(id);
                            service.prune_picked().await;
                        }
                        _ => {}
                    }
                    for id in news.settled() {
                        offer_notice::clear(&app, &id);
                    }
                    if let Some(note) = note.filter(|_| service.should_notify_completion()) {
                        offer_notice::tell(&app, note);
                    }
                    let groups = match ev {
                        Event::Missed | Event::GroupsChanged => {
                            // Not knowing isn't that nobody asks any more.
                            fileshare_ipc::Group::all(&**service.backend()).await.ok()
                        }
                        _ => None,
                    };
                    if let Some(all) = groups {
                        let (new, over) = news.asked(&all);
                        for g in new.into_iter().filter(|_| service.should_notify_offer()) {
                            offer_notice::invite(&app, g);
                        }
                        for id in over {
                            offer_notice::clear(&app, &id);
                        }
                    }

                    #[cfg(not(any(target_os = "ios", target_os = "android")))]
                    if let Some(ref item) = tray_status {
                        // It says other things while the service is away.
                        if matches!(ev, Event::Missed) {
                            tray_says.clear();
                        }
                        let base = match service.mode() {
                            BackendMode::Daemon => "Daemon",
                            BackendMode::Embedded => "Embedded",
                        };
                        let text = match background::open() {
                            0 => format!("Status: {base} · Idle"),
                            n => format!("Status: {base} · {n} active"),
                        };
                        if text != tray_says {
                            let _ = item.set_text(&text);
                            tray_says = text;
                        }
                    }

                    let _ = app.emit("fileshare://event", &ev);
                }
                None => {
                    let _ = app.emit(CONNECTION_EVENT, Connection::Unavailable);
                    break;
                }
            }
            next = match missed.next() {
                Some(ev) => Some(ev),
                None => Event::next(&mut rx).await,
            };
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
            let mut back = async |within| {
                tokio::time::timeout(within, up.wait_for(|u| *u))
                    .await
                    .is_ok()
            };
            if !back(std::time::Duration::from_secs(4)).await {
                tracing::warn!("fileshared stopped; starting it again");
                // Started isn't running: it may end at once, as before.
                if !backend::restart_daemon(false) || !back(backend::AUTOSTART_WAIT).await {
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
/// transfers, and one that starts with the computer is meant to stay: hide it to
/// the tray instead. Quit from the tray menu.
#[cfg(not(any(target_os = "ios", target_os = "android")))]
fn close_to_tray(app: &tauri::AppHandle, mode: BackendMode) {
    let Some(win) = app.get_webview_window("main") else {
        return;
    };
    let w = win.clone();
    let told = std::sync::atomic::AtomicBool::new(false);
    let app = app.clone();
    win.on_window_event(move |event| {
        if let tauri::WindowEvent::CloseRequested { api, .. } = event {
            use tauri_plugin_autostart::ManagerExt;
            if mode == BackendMode::Daemon && !app.autolaunch().is_enabled().unwrap_or(false) {
                return;
            }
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

/// What the daemon in the app has besides the built-in modules (see
/// [`run_with`]).
#[cfg(any(target_os = "ios", target_os = "android"))]
static MODULES: std::sync::OnceLock<Vec<Arc<dyn fileshare_daemon::module::Module>>> =
    std::sync::OnceLock::new();

#[cfg(any(target_os = "ios", target_os = "android"))]
pub(crate) fn modules() -> Vec<Arc<dyn fileshare_daemon::module::Module>> {
    MODULES.get().cloned().unwrap_or_default()
}

/// The daemon crate, for builds that add modules.
#[cfg(any(target_os = "ios", target_os = "android"))]
pub use fileshare_daemon;

/// Run the app with more modules compiled in (`docs/MODULES.md`): what's
/// native is faster, and an app store may want it so. Such a build disables the
/// `mobile-entry` feature and exports its own `start_app` calling this.
#[cfg(any(target_os = "ios", target_os = "android"))]
pub fn run_with(modules: Vec<Arc<dyn fileshare_daemon::module::Module>>) {
    let _ = MODULES.set(modules);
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

    // For lib/api.ts. A browser's name says less, and not always the truth.
    let os = format!("window.__FILESHARE_OS__ = {:?};", std::env::consts::OS);
    #[allow(unused_mut)]
    let mut context = tauri::generate_context!();
    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    if std::env::args().any(|a| a == HIDDEN) {
        for window in &mut context.config_mut().app.windows {
            window.visible = false;
        }
    }
    let mut builder = tauri::Builder::default()
        .append_invoke_initialization_script(os)
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_deep_link::init());

    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    {
        builder = builder.plugin(tauri_plugin_single_instance::init(|app, args, _cwd| {
            if !args.iter().any(|a| a == HIDDEN) {
                // The first argument is the executable.
                incoming_urls(app, args.into_iter().skip(1).collect());
            }
        }));
        let at_login = tauri_plugin_autostart::Builder::new().arg(HIDDEN);
        builder = builder.plugin(at_login.build());
    }

    builder
        .setup(|app| {
            let (state_dir, download_dir) = resolve_app_dirs(app);
            // Files sent from where they are (iOS) must be readable before
            // the engine resumes the transfers reading them.
            in_place::restore_all(&commands::access_dir(&state_dir));
            let connected = connect_backend(state_dir.clone(), download_dir);
            let connected = match tauri::async_runtime::block_on(connected) {
                Ok(connected) => connected,
                Err(why) => {
                    cannot_start(app.handle(), why);
                    return Ok(());
                }
            };

            let service = Arc::new(BackendService::new(
                connected.backend,
                connected.mode,
                state_dir,
                connected.download_dir,
            ));

            app.manage(AppState(service.clone()));
            let early = std::mem::take(&mut *EARLY.lock().unwrap());
            if !early.is_empty() {
                handle_incoming_urls(app.handle(), &service, early);
            }
            if let Some(daemon) = connected.daemon {
                // `fsh daemon stop`: nothing works without it.
                let (app_, mut stop) = (app.handle().clone(), daemon.shutdown_signal());
                tauri::async_runtime::spawn(async move {
                    if stop.changed().await.is_ok() {
                        app_.exit(0);
                    }
                });
                app.manage(daemon);
            }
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

            // On a Mac files too, though they came before (see `EARLY`).
            if let Ok(Some(urls)) = app.deep_link().get_current() {
                let links = urls.iter().filter(|u| u.scheme() != "file");
                let links = links.map(|u| u.to_string()).collect();
                handle_incoming_urls(app.handle(), &service, links);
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
                match tray_status.is_some() {
                    true => close_to_tray(app.handle(), connected.mode),
                    false => focus_main_window(app.handle()),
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
            commands::call,
            commands::open_path,
            commands::reveal_path,
            commands::free_space,
            commands::restart_app,
            commands::take_pending_deep_links,
            commands::take_pending_share,
            commands::pick_in_place,
            commands::take_dropped,
            commands::claim_picked,
            commands::start_at_login,
        ])
        .build(context)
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
                    incoming_urls(app, files);
                }
            }
            if let tauri::RunEvent::Exit = event {
                if let Some(daemon) = app.try_state::<fileshare_daemon::EmbeddedDaemon>() {
                    daemon.shutdown();
                }
            }
        });
}
