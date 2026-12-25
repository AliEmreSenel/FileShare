mod config;
mod stun;

use axum::{
    body::Body,
    extract::{ConnectInfo, DefaultBodyLimit, Multipart, Path, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use chacha20::{
    cipher::{KeyIvInit, StreamCipher},
    XChaCha20, XNonce,
};
use config::ServerConfig;
use fileshare_core::Identity;
use fileshare_rendezvous::server::{axum_handler, forwarded_ip, Hub, HubConfig};
use rand::{distr::Alphanumeric, Rng};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{sqlite::SqlitePoolOptions, FromRow, Pool, Sqlite};
use std::{
    net::SocketAddr,
    path::{Path as StdPath, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    fs::{self, File, OpenOptions},
    io::{AsyncReadExt, AsyncWriteExt},
    net::UdpSocket,
    sync::watch,
};

#[cfg(test)]
const MAX_SIZE: usize = 100 * 1024 * 1024; // 100 MB default

// Import the separate HTML files at compile time
const HTML_UPLOAD: &str = include_str!("../templates/upload.html");
const HTML_FILE: &str = include_str!("../templates/file.html");
const HTML_P2P: &str = include_str!("../templates/p2p.html");

#[derive(Clone)]
struct AppState {
    pool: Option<Pool<Sqlite>>,
    upload_dir: PathBuf,
    max_upload_size: usize,
    legacy_enabled: bool,
    hub: Option<Arc<Hub>>,
    trust_proxy_headers: bool,
}

#[derive(Default, Deserialize)]
struct UploadOptions {
    one_time: Option<String>,
}

impl UploadOptions {
    fn one_time(&self) -> Result<bool, AppError> {
        match self.one_time.as_deref() {
            None | Some("0" | "false") => Ok(false),
            Some("1" | "true") => Ok(true),
            Some(_) => Err(AppError::BadRequest),
        }
    }
}

#[derive(Serialize)]
struct UploadResponse {
    download_url: String,
    expires_at: i64,
}

struct StoredUpload {
    token: String,
    filename: String,
    size: usize,
    path: PathBuf,
}

fn parse_config_arg() -> Option<PathBuf> {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--config" || arg == "-c" {
            return args.next().map(PathBuf::from);
        }
        if let Some(rest) = arg.strip_prefix("--config=") {
            return Some(PathBuf::from(rest));
        }
    }
    None
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "fileshare_server=info,fileshare_rendezvous=info".into()),
        )
        .init();

    let cfg = ServerConfig::load(parse_config_arg().as_deref())
        .map_err(|e| format!("configuration error: {e}"))?;

    fs::create_dir_all(&cfg.data_dir).await.map_err(|e| {
        eprintln!(
            "CRITICAL: Failed to create data dir '{}': {}",
            cfg.data_dir.display(),
            e
        );
        e
    })?;

    let upload_dir = cfg.upload_dir();
    let pool = if cfg.legacy.enabled {
        fs::create_dir_all(&upload_dir).await.map_err(|e| {
            eprintln!(
                "CRITICAL: Failed to create upload dir '{}': {}",
                upload_dir.display(),
                e
            );
            e
        })?;
        let db_url = cfg.db_url();
        let pool = SqlitePoolOptions::new()
            .connect(&db_url)
            .await
            .map_err(|e| {
                eprintln!(
                    "CRITICAL: Failed to connect/create DB at '{}': {}",
                    db_url, e
                );
                e
            })?;
        initialize_schema(&pool).await?;
        Some(pool)
    } else {
        None
    };

    let mut hub_identity = None;
    let hub = if cfg.rendezvous.enabled {
        let id_path = cfg.identity_path();
        let identity = Identity::load_or_create(&id_path).map_err(|e| {
            eprintln!(
                "CRITICAL: Failed to load/create server identity '{}': {}",
                id_path.display(),
                e
            );
            e
        })?;
        tracing::info!(peer_id = %identity.peer_id(), "rendezvous hub identity ready");
        let relay = cfg
            .rendezvous
            .relay
            .to_policy(identity.peer_id())
            .map_err(|e| {
                eprintln!("CRITICAL: invalid [rendezvous.relay] config: {e}");
                std::io::Error::new(std::io::ErrorKind::InvalidInput, e)
            })?;
        tracing::info!(
            access = ?relay.access,
            issuers = relay.trusted_issuers.len(),
            overrides = relay.peers.len(),
            "relay policy loaded"
        );
        let hub_cfg = HubConfig {
            limits: cfg.effective_limits(),
            names: vec![cfg.public_host.clone().unwrap_or("*".into())],
            relay_enabled: cfg.rendezvous.relay_enabled,
            mailbox_enabled: cfg.rendezvous.mailbox_enabled,
            max_connections_per_peer: cfg.rendezvous.max_connections_per_peer,
            max_total_records: cfg.rendezvous.max_total_records,
            max_total_mailbox_bytes: cfg.rendezvous.max_total_mailbox_bytes,
            max_total_connections: cfg.rendezvous.max_total_connections,
            max_connections_per_ip: cfg.rendezvous.max_connections_per_ip,
            nameplate_misses_per_ip: cfg.rendezvous.nameplate_misses_per_ip,
            trust_proxy_headers: cfg.rendezvous.trust_proxy_headers,
            relay,
            turn: cfg.turn_issuer(),
            ..HubConfig::default()
        };
        if let Some(t) = &hub_cfg.turn {
            tracing::info!(urls = ?t.urls, "issuing TURN logins to clients");
        } else if cfg.turn.enabled {
            tracing::info!("TURN runs without turn.shared_secret: clients get no TURN logins");
        }
        if cfg.public_host.is_none() {
            tracing::warn!("public_host isn't set: any other server that a device uses can log in here in its place");
        }
        hub_identity = Some(identity.clone());
        let hub = Hub::new(identity, hub_cfg);
        let usage_path = cfg.data_dir.join("relay-usage.json");
        if let Ok(bytes) = std::fs::read(&usage_path) {
            match serde_json::from_slice::<Vec<fileshare_rendezvous::server::UsageRecord>>(&bytes) {
                Ok(records) => hub.load_relay_usage(records),
                Err(e) => tracing::warn!("ignoring unreadable {}: {e}", usage_path.display()),
            }
        }
        Some(hub)
    } else {
        None
    };

    let turn_handle = if cfg.turn.enabled {
        start_turn(&cfg.turn)
    } else {
        None
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let stun_handle = if cfg.stun.enabled {
        let udp = UdpSocket::bind(cfg.stun.bind).await.map_err(|e| {
            eprintln!(
                "CRITICAL: Failed to bind STUN UDP socket {}: {e}",
                cfg.stun.bind
            );
            e
        })?;
        tracing::info!(bind = %cfg.stun.bind, "STUN Binding UDP server listening");
        Some(tokio::spawn(stun::run_stun_server(
            udp,
            shutdown_rx.clone(),
        )))
    } else {
        None
    };

    let quic_handle = if cfg.rendezvous.quic_enabled {
        match (hub.clone(), hub_identity) {
            (Some(h), Some(id)) => {
                let sans: Vec<String> = cfg.public_host.iter().cloned().collect();
                let ep = fileshare_rendezvous::quic::bind_quic_server(
                    cfg.rendezvous.quic_bind,
                    &id,
                    &sans,
                )
                .map_err(|e| {
                    eprintln!(
                        "CRITICAL: Failed to bind QUIC relay UDP socket {}: {e}",
                        cfg.rendezvous.quic_bind
                    );
                    std::io::Error::other(e.to_string())
                })?;
                let bound = ep.local_addr().unwrap_or(cfg.rendezvous.quic_bind);
                tracing::info!(bind = %bound, "QUIC relay server listening");
                Some(tokio::spawn(fileshare_rendezvous::quic::serve_quic(
                    ep,
                    h,
                    shutdown_rx.clone(),
                )))
            }
            _ => None,
        }
    } else {
        None
    };

    // Purge expired hub state and persist relay quotas once a minute.
    let hub_maint = hub.clone().map(|h| {
        let path = cfg.data_dir.join("relay-usage.json");
        let mut shut = shutdown_rx.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(60));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                let stop = tokio::select! {
                    _ = shut.changed() => true,
                    _ = ticker.tick() => false,
                };
                h.purge_expired();
                save_relay_usage(&h, &path).await;
                if stop {
                    break;
                }
            }
        })
    });

    let sweeper_handle = if let Some(ref pool) = pool {
        let p = pool.clone();
        let dir = upload_dir.clone();
        let interval = Duration::from_secs(cfg.legacy.cleanup_interval_secs.max(1));
        let mut shut = shutdown_rx.clone();
        Some(tokio::spawn(async move {
            // Initial sweep on startup
            if let Err(e) = sweep_expired_uploads(&p, &dir, unix_timestamp()).await {
                tracing::warn!("initial upload cleanup sweep failed: {e}");
            }
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = shut.changed() => break,
                    _ = ticker.tick() => {
                        match sweep_expired_uploads(&p, &dir, unix_timestamp()).await {
                            Ok(n) if n > 0 => tracing::info!(removed = n, "swept expired/consumed uploads"),
                            Ok(_) => {}
                            Err(e) => tracing::warn!("upload cleanup sweep failed: {e}"),
                        }
                    }
                }
            }
        }))
    } else {
        None
    };

    let state = Arc::new(AppState {
        pool,
        upload_dir,
        max_upload_size: cfg.legacy.max_upload_size,
        legacy_enabled: cfg.legacy.enabled,
        hub: hub.clone(),
        trust_proxy_headers: cfg.rendezvous.trust_proxy_headers,
    });
    let app = build_app(state);

    let listener = tokio::net::TcpListener::bind(cfg.http_bind).await?;
    tracing::info!(bind = %cfg.http_bind, "HTTP/WebSocket server listening");

    let hub_shut = hub.clone();
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        shutdown_signal().await;
        tracing::info!("shutdown signal received, draining server");
        shutdown_tx.send_replace(true);
        if let Some(h) = hub_shut {
            h.shutdown();
        }
    })
    .await?;

    if let Some(h) = turn_handle {
        h.abort();
    }
    if let Some(h) = hub_maint {
        let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
    }
    if let Some(h) = stun_handle {
        let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
    }
    if let Some(h) = quic_handle {
        let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
    }
    if let Some(h) = sweeper_handle {
        let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
    }

    Ok(())
}

async fn save_relay_usage(hub: &Hub, path: &StdPath) {
    let records = hub.relay_usage_snapshot();
    if records.is_empty() && !path.exists() {
        return;
    }
    let Ok(json) = serde_json::to_vec(&records) else {
        return;
    };
    let tmp = path.with_extension("json.tmp");
    let res = async {
        fs::write(&tmp, &json).await?;
        fs::rename(&tmp, path).await
    }
    .await;
    if let Err(e) = res {
        tracing::warn!("could not save {}: {e}", path.display());
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

async fn share_target_without_worker() -> Response {
    (
        StatusCode::SEE_OTHER,
        [(axum::http::header::LOCATION, "/?share=unavailable")],
    )
        .into_response()
}

fn build_app(state: Arc<AppState>) -> Router {
    let max_upload = state.max_upload_size;
    let mut router = Router::new()
        .route("/", get(serve_app_index))
        .route("/assets/{file}", get(serve_app_asset))
        .route("/{file}", get(serve_app_root_file))
        // The PWA's share target. The service worker answers this POST and
        // keeps the files; this only runs before it is installed.
        .route("/share-target", post(share_target_without_worker))
        .route("/p2p", get(show_p2p))
        .route("/static/v2/{file}", get(serve_v2_static))
        .route("/ws", get(ws_gone));

    if state.legacy_enabled {
        router = router
            .route("/upload", get(show_upload))
            .route("/u", post(handle_upload))
            .route("/f/{token}", get(show_file))
            .route(
                "/d/{token}",
                get(download_file).head(|| async { StatusCode::METHOD_NOT_ALLOWED }),
            );
    }

    if let Some(ref hub) = state.hub {
        router = router.route("/v2/ws", axum_handler(hub.clone()));
    }

    router
        .layer(DefaultBodyLimit::max(max_upload))
        .with_state(state)
}

async fn initialize_schema(pool: &Pool<Sqlite>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS shares (
            token TEXT PRIMARY KEY,
            filename TEXT NOT NULL,
            size INTEGER,
            created_at INTEGER,
            expires_at INTEGER,
            ip TEXT,
            one_time INTEGER NOT NULL DEFAULT 0,
            downloaded_at INTEGER
        )",
    )
    .execute(pool)
    .await?;

    let columns: Vec<String> = sqlx::query_scalar("SELECT name FROM pragma_table_info('shares')")
        .fetch_all(pool)
        .await?;

    if !columns.iter().any(|column| column == "one_time") {
        sqlx::query("ALTER TABLE shares ADD COLUMN one_time INTEGER NOT NULL DEFAULT 0")
            .execute(pool)
            .await?;
    }
    if !columns.iter().any(|column| column == "downloaded_at") {
        sqlx::query("ALTER TABLE shares ADD COLUMN downloaded_at INTEGER")
            .execute(pool)
            .await?;
    }

    Ok(())
}

async fn sweep_expired_uploads(
    pool: &Pool<Sqlite>,
    upload_dir: &StdPath,
    now: i64,
) -> Result<usize, sqlx::Error> {
    let tokens: Vec<String> = sqlx::query_scalar(
        "SELECT token FROM shares
         WHERE expires_at < ? OR (one_time = 1 AND downloaded_at IS NOT NULL)",
    )
    .bind(now)
    .fetch_all(pool)
    .await?;

    let mut cleaned = 0usize;
    for token in tokens {
        if token.is_empty() || !token.chars().all(|c| c.is_ascii_alphanumeric()) {
            continue;
        }
        let path = upload_dir.join(&token);
        match fs::remove_file(&path).await {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                tracing::warn!("failed to delete upload file '{}': {e}", path.display());
                continue;
            }
        }
        let res = sqlx::query("DELETE FROM shares WHERE token = ?")
            .bind(&token)
            .execute(pool)
            .await?;
        if res.rows_affected() > 0 {
            cleaned += 1;
        }
    }
    Ok(cleaned)
}

fn gen_nonce() -> String {
    rand::rng()
        .sample_iter(&Alphanumeric)
        .take(24)
        .map(char::from)
        .collect()
}

fn unix_timestamp() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock must be after the Unix epoch")
        .as_secs() as i64
}

fn accepts_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value.split(',').any(|item| {
                item.split(';')
                    .next()
                    .is_some_and(|media_type| media_type.trim() == "application/json")
            })
        })
}

fn escape_html_text(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for character in input.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(character),
        }
    }
    escaped
}

fn content_disposition(filename: &str) -> HeaderValue {
    let fallback: String = filename
        .chars()
        .take(150)
        .map(|character| {
            if character.is_ascii_alphanumeric()
                || matches!(character, ' ' | '.' | '_' | '-' | '(' | ')')
            {
                character
            } else {
                '_'
            }
        })
        .collect();
    let fallback = if fallback.trim().is_empty() {
        "download"
    } else {
        fallback.as_str()
    };

    let mut encoded = String::new();
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for byte in filename.chars().take(255).collect::<String>().bytes() {
        if byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'!' | b'#' | b'$' | b'&' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
            )
        {
            encoded.push(byte as char);
        } else {
            encoded.push('%');
            encoded.push(HEX[(byte >> 4) as usize] as char);
            encoded.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }

    let value = format!("attachment; filename=\"{fallback}\"; filename*=UTF-8''{encoded}");
    HeaderValue::from_str(&value)
        .unwrap_or_else(|_| HeaderValue::from_static("attachment; filename=\"download\""))
}

// --- HELPER: Extract Real IP ---
fn get_real_ip(state: &AppState, headers: &HeaderMap, addr: SocketAddr) -> String {
    let forwarded = state.trust_proxy_headers.then(|| forwarded_ip(headers));
    forwarded.flatten().unwrap_or(addr.ip()).to_string()
}

async fn show_upload() -> Html<String> {
    let nonce = gen_nonce();
    Html(HTML_UPLOAD.replace("{{nonce}}", &nonce))
}

async fn show_p2p() -> Html<String> {
    let nonce = gen_nonce();
    Html(HTML_P2P.replace("{{nonce}}", &nonce))
}

/// The web app (apps/desktop built with `--mode web`, see
/// apps/desktop/scripts/build-web.sh).
static WEB_APP: include_dir::Dir<'static> =
    include_dir::include_dir!("$CARGO_MANIFEST_DIR/static/app");

const APP_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; \
    img-src 'self' data: blob:; connect-src 'self' wss: ws:; worker-src 'self'; manifest-src 'self'; \
    base-uri 'self'; frame-ancestors 'none'";

fn app_file(path: &str, cache: &'static str) -> Response {
    let Some(file) = WEB_APP.get_file(path) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let kind = match path.rsplit_once('.').map(|(_, ext)| ext) {
        Some("html") => "text/html; charset=utf-8",
        Some("js") => "application/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("png") => "image/png",
        Some("svg") => "image/svg+xml",
        Some("webmanifest") => "application/manifest+json",
        _ => "application/octet-stream",
    };
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, kind),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::CACHE_CONTROL, cache),
            (header::CONTENT_SECURITY_POLICY, APP_CSP),
        ],
        file.contents(),
    )
        .into_response()
}

async fn serve_app_index() -> Response {
    app_file("index.html", "no-cache")
}

/// Hashed bundle files never change.
async fn serve_app_asset(Path(file): Path<String>) -> Response {
    app_file(
        &format!("assets/{file}"),
        "public, max-age=31536000, immutable",
    )
}

async fn serve_app_root_file(Path(file): Path<String>) -> Response {
    match file.as_str() {
        "sw.js"
        | "manifest.webmanifest"
        | "icon-192.png"
        | "icon-512.png"
        | "apple-touch-icon.png" => app_file(&file, "no-cache"),
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn serve_v2_static(Path(file): Path<String>) -> Response {
    let body = match file.as_str() {
        "app.js" => Some(include_str!("../static/v2/app.js")),
        "bytes.js" => Some(include_str!("../static/v2/bytes.js")),
        "client.js" => Some(include_str!("../static/v2/client.js")),
        "identity.js" => Some(include_str!("../static/v2/identity.js")),
        "noise.js" => Some(include_str!("../static/v2/noise.js")),
        "pool.js" => Some(include_str!("../static/v2/pool.js")),
        "rendezvous.js" => Some(include_str!("../static/v2/rendezvous.js")),
        "vendor.js" => Some(include_str!("../static/v2/vendor.js")),
        "wire.js" => Some(include_str!("../static/v2/wire.js")),
        "words.js" => Some(include_str!("../static/v2/words.js")),
        _ => None,
    };
    match body {
        Some(js) => (
            StatusCode::OK,
            [
                (
                    header::CONTENT_TYPE,
                    "application/javascript; charset=utf-8",
                ),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                (header::CACHE_CONTROL, "no-cache"),
            ],
            js,
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn ws_gone() -> impl IntoResponse {
    (
        StatusCode::GONE,
        "Legacy /ws signalling has been removed; use /v2/ws",
    )
}

async fn handle_upload(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Query(options): Query<UploadOptions>,
    headers: HeaderMap, // Extract headers to look for X-Forwarded-For
    mut multipart: Multipart,
) -> Result<Response, AppError> {
    let pool = state.pool.as_ref().ok_or(AppError::NotFound)?;
    let one_time = options.one_time()?;
    let return_json = accepts_json(&headers);
    let mut ttl_days = 1;
    let mut stored: Option<StoredUpload> = None;

    // Resolve IP immediately
    let user_ip = get_real_ip(&state, &headers, addr);

    let parse_result: Result<(), AppError> = async {
        while let Some(mut field) = multipart
            .next_field()
            .await
            .map_err(|_| AppError::BadRequest)?
        {
            let name = field.name().unwrap_or("").to_string();

            if name == "ttl" {
                let txt = field.text().await.map_err(|_| AppError::BadRequest)?;
                let days = txt.parse::<u64>().map_err(|_| AppError::BadRequest)?;
                if ![1, 2, 5, 7, 14, 30, 60, 90, 365].contains(&days) {
                    return Err(AppError::BadRequest);
                }
                ttl_days = days;
            } else if name == "file" {
                if stored.is_some() {
                    return Err(AppError::BadRequest);
                }

                let filename = field.file_name().unwrap_or("unknown").to_string();
                let (token, path, mut file) = loop {
                    let token: String = rand::rng()
                        .sample_iter(&Alphanumeric)
                        .take(16)
                        .map(char::from)
                        .collect();
                    let path = state.upload_dir.join(&token);
                    match OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&path)
                        .await
                    {
                        Ok(file) => break (token, path, file),
                        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                        Err(error) => return Err(AppError::Io(error)),
                    }
                };

                let max_size = state.max_upload_size;
                let write_result: Result<usize, AppError> = async {
                    let key = Sha256::digest(token.as_bytes());
                    let mut nonce = [0u8; 24];
                    rand::rng().fill(&mut nonce);
                    let mut cipher = XChaCha20::new(&key, XNonce::from_slice(&nonce));

                    file.write_all(&nonce).await.map_err(AppError::Io)?;

                    let mut size = 0;
                    while let Some(chunk) = field.chunk().await.map_err(|_| AppError::BadRequest)? {
                        if size + chunk.len() > max_size {
                            return Err(AppError::BadRequest);
                        }
                        let mut buf = chunk.to_vec();
                        cipher.apply_keystream(&mut buf);
                        file.write_all(&buf).await.map_err(AppError::Io)?;
                        size += chunk.len();
                    }
                    file.flush().await.map_err(AppError::Io)?;
                    if size == 0 {
                        return Err(AppError::BadRequest);
                    }
                    Ok(size)
                }
                .await;

                let size = match write_result {
                    Ok(size) => size,
                    Err(error) => {
                        drop(file);
                        let _ = fs::remove_file(&path).await;
                        return Err(error);
                    }
                };

                stored = Some(StoredUpload {
                    token,
                    filename,
                    size,
                    path,
                });
            }
        }
        Ok(())
    }
    .await;

    if let Err(error) = parse_result {
        if let Some(upload) = stored {
            let _ = fs::remove_file(upload.path).await;
        }
        return Err(error);
    }

    let upload = stored.ok_or(AppError::BadRequest)?;
    let now = unix_timestamp();
    let expires_at = now + (ttl_days * 86400) as i64;

    let insert_result = sqlx::query(
        "INSERT INTO shares
            (token, filename, size, created_at, expires_at, ip, one_time, downloaded_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, NULL)",
    )
    .bind(&upload.token)
    .bind(&upload.filename)
    .bind(upload.size as i64)
    .bind(now)
    .bind(expires_at)
    .bind(&user_ip)
    .bind(one_time)
    .execute(pool)
    .await;

    if let Err(error) = insert_result {
        let _ = fs::remove_file(upload.path).await;
        return Err(AppError::Db(error));
    }

    let download_url = format!("/d/{}", upload.token);
    if return_json {
        let mut response = (
            StatusCode::CREATED,
            Json(UploadResponse {
                download_url: download_url.clone(),
                expires_at,
            }),
        )
            .into_response();
        response.headers_mut().insert(
            header::LOCATION,
            HeaderValue::from_str(&download_url).expect("generated download URL is a valid header"),
        );
        Ok(response)
    } else {
        Ok(Response::builder()
            .status(StatusCode::SEE_OTHER)
            .header(header::LOCATION, format!("/f/{}", upload.token))
            .body(Body::empty())
            .expect("generated redirect is valid"))
    }
}

async fn show_file(
    State(state): State<Arc<AppState>>,
    Path(token): Path<String>,
) -> Result<Html<String>, AppError> {
    let pool = state.pool.as_ref().ok_or(AppError::NotFound)?;
    let row: ShareRow = sqlx::query_as(
        "SELECT token, filename, size, created_at, expires_at, one_time, downloaded_at
         FROM shares WHERE token = ?",
    )
    .bind(&token)
    .fetch_optional(pool)
    .await
    .map_err(AppError::Db)?
    .ok_or(AppError::NotFound)?;

    if unix_timestamp() > row.expires_at || (row.one_time && row.downloaded_at.is_some()) {
        return Err(AppError::NotFound);
    }

    let ttl_secs = row.expires_at.saturating_sub(row.created_at);
    let ttl_days = std::cmp::max(1, ((ttl_secs + 86399) / 86400) as i64);

    let nonce = gen_nonce();
    let html = HTML_FILE
        .replace("{{nonce}}", &nonce)
        .replace("{{filename}}", &escape_html_text(&row.filename))
        .replace("{{token}}", &row.token)
        .replace("{{size}}", &row.size.to_string())
        .replace("{{expires}}", &row.expires_at.to_string())
        .replace("{{uploaded}}", &row.created_at.to_string())
        .replace("{{ttl_days}}", &ttl_days.to_string())
        .replace("{{downloads}}", "—");

    Ok(Html(html))
}

async fn download_file(
    State(state): State<Arc<AppState>>,
    Path(token): Path<String>,
) -> Result<Response, AppError> {
    let pool = state.pool.as_ref().ok_or(AppError::NotFound)?;
    let row: ShareRow = sqlx::query_as(
        "SELECT token, filename, size, created_at, expires_at, one_time, downloaded_at
         FROM shares WHERE token = ?",
    )
    .bind(&token)
    .fetch_optional(pool)
    .await
    .map_err(AppError::Db)?
    .ok_or(AppError::NotFound)?;

    let now = unix_timestamp();
    if now > row.expires_at || (row.one_time && row.downloaded_at.is_some()) {
        return Err(AppError::NotFound);
    }

    let path = state.upload_dir.join(&token);
    let mut file = File::open(path).await.map_err(|_| AppError::NotFound)?;
    let mut data = Vec::new();
    file.read_to_end(&mut data).await.map_err(AppError::Io)?;

    if row.size < 0 || data.len() != row.size as usize + 24 {
        return Err(AppError::EncryptionError);
    }

    let mut ciphertext = data.split_off(24);
    let nonce = data.as_slice();

    let key = Sha256::digest(token.as_bytes());
    let mut cipher = XChaCha20::new(&key, XNonce::from_slice(nonce));
    cipher.apply_keystream(&mut ciphertext);

    if row.one_time {
        let result = sqlx::query(
            "UPDATE shares
             SET downloaded_at = ?, expires_at = MIN(expires_at, ?)
             WHERE token = ? AND one_time = 1 AND downloaded_at IS NULL AND expires_at >= ?",
        )
        .bind(now)
        .bind(now + 600)
        .bind(&token)
        .bind(now)
        .execute(pool)
        .await
        .map_err(AppError::Db)?;

        if result.rows_affected() != 1 {
            return Err(AppError::NotFound);
        }
    }

    let mut response = Response::new(Body::from(ciphertext));
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        content_disposition(&row.filename),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    Ok(response)
}

#[derive(FromRow)]
struct ShareRow {
    token: String,
    filename: String,
    size: i64,
    created_at: i64,
    expires_at: i64,
    one_time: bool,
    downloaded_at: Option<i64>,
}

enum AppError {
    Io(std::io::Error),
    Db(sqlx::Error),
    BadRequest,
    NotFound,
    EncryptionError,
}
impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (status, msg) = match self {
            AppError::Io(e) => {
                // PRINT THE ERROR so you can see it in docker logs
                eprintln!(">> IO ERROR: {}", e);
                (StatusCode::INTERNAL_SERVER_ERROR, "Server Error")
            }
            AppError::Db(e) => {
                // PRINT THE ERROR
                eprintln!(">> DB ERROR: {}", e);
                (StatusCode::INTERNAL_SERVER_ERROR, "Server Error")
            }
            AppError::EncryptionError => {
                eprintln!(">> Encryption Error: File too short or corrupted");
                (StatusCode::INTERNAL_SERVER_ERROR, "Server Error")
            }
            AppError::BadRequest => (StatusCode::BAD_REQUEST, "Bad Request"),
            AppError::NotFound => (StatusCode::NOT_FOUND, "Not Found"),
        };
        (status, msg.to_string()).into_response()
    }
}

/// Start the built-in TURN relay. Misconfiguration is logged, not fatal, so
/// the HTTP and rendezvous services stay up.
fn start_turn(t: &config::TurnConfig) -> Option<tokio::task::JoinHandle<()>> {
    use fileshare_nat::{datagram::NativeSocket, turn};
    let Some(relay_ip) = t.relay_ip else {
        tracing::error!("turn.enabled=true but turn.relay_ip is not set; TURN disabled");
        return None;
    };
    let bind = t.bind.unwrap_or_else(|| "0.0.0.0:3479".parse().unwrap());
    let creds = turn::Credentials {
        users: t.users.clone().into_iter().collect(),
        rest_secret: t.shared_secret.as_ref().map(|s| s.as_bytes().to_vec()),
    };
    let mut tc = turn::TurnConfig::new(
        t.realm.clone().unwrap_or_else(|| "fileshare".into()),
        creds,
        relay_ip,
    );
    if let Some(ip) = t.advertise_ip {
        tc.relay_advertise_ip = ip;
    }
    tc.allow_private_peers = t.allow_private_peers;
    tc.relay_ports = t.relay_ports.map(|[lo, hi]| (lo, hi));
    let socket = match NativeSocket::bind(bind) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(%bind, "failed to bind TURN socket: {e}");
            return None;
        }
    };
    tracing::info!(%bind, %relay_ip, "TURN relay listening");
    Some(tokio::spawn(async move {
        if let Err(e) = turn::serve(std::sync::Arc::new(socket), tc).await {
            tracing::error!("TURN relay stopped: {e}");
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{Request, Uri};
    use fileshare_core::discovery::{Discovery, PeerRecord};
    use fileshare_rendezvous::client::RendezvousClient;
    use http_body_util::BodyExt;
    use std::collections::HashMap;
    use tower::ServiceExt;

    struct TestApp {
        router: Router,
        state: Arc<AppState>,
        upload_dir: PathBuf,
    }

    impl Drop for TestApp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.upload_dir);
        }
    }

    impl TestApp {
        async fn new() -> Self {
            let suffix: String = rand::rng()
                .sample_iter(&Alphanumeric)
                .take(16)
                .map(char::from)
                .collect();
            let upload_dir = std::env::temp_dir().join(format!("fileshare-test-{suffix}"));
            fs::create_dir_all(&upload_dir).await.unwrap();

            let pool = SqlitePoolOptions::new()
                .max_connections(1)
                .connect("sqlite::memory:")
                .await
                .unwrap();
            initialize_schema(&pool).await.unwrap();

            let hub = Hub::new(Identity::generate(), HubConfig::default());
            let state = Arc::new(AppState {
                pool: Some(pool),
                upload_dir: upload_dir.clone(),
                max_upload_size: MAX_SIZE,
                legacy_enabled: true,
                hub: Some(hub),
                trust_proxy_headers: false,
            });
            let router = build_app(state.clone());

            Self {
                router,
                state,
                upload_dir,
            }
        }

        fn pool(&self) -> &Pool<Sqlite> {
            self.state.pool.as_ref().unwrap()
        }

        async fn upload(
            &self,
            one_time: bool,
            json: bool,
            filename: &str,
            contents: &[u8],
        ) -> Response {
            self.router
                .clone()
                .oneshot(upload_request(one_time, json, "1", &[(filename, contents)]))
                .await
                .unwrap()
        }
    }

    fn upload_request(
        one_time: bool,
        json: bool,
        ttl: &str,
        files: &[(&str, &[u8])],
    ) -> Request<Body> {
        const BOUNDARY: &str = "fileshare-test-boundary";
        let mut body = Vec::new();
        body.extend_from_slice(
            format!(
                "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"ttl\"\r\n\r\n{ttl}\r\n"
            )
            .as_bytes(),
        );
        for (filename, contents) in files {
            body.extend_from_slice(
                format!(
                    "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
                )
                .as_bytes(),
            );
            body.extend_from_slice(contents);
            body.extend_from_slice(b"\r\n");
        }
        body.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());

        let uri: Uri = if one_time { "/u?one_time=1" } else { "/u" }
            .parse()
            .unwrap();
        let mut builder = Request::builder().method("POST").uri(uri).header(
            header::CONTENT_TYPE,
            format!("multipart/form-data; boundary={BOUNDARY}"),
        );
        if json {
            builder = builder.header(header::ACCEPT, "application/json");
        }
        let mut request = builder.body(Body::from(body)).unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 12345))));
        request
    }

    async fn body_bytes(response: Response) -> axum::body::Bytes {
        response.into_body().collect().await.unwrap().to_bytes()
    }

    async fn json_download_url(response: Response) -> String {
        assert_eq!(response.status(), StatusCode::CREATED);
        let value: serde_json::Value = serde_json::from_slice(&body_bytes(response).await).unwrap();
        value["download_url"].as_str().unwrap().to_string()
    }

    fn token_from_download_url(download_url: &str) -> &str {
        download_url.strip_prefix("/d/").unwrap()
    }

    #[tokio::test]
    async fn migrates_existing_share_table_without_changing_old_rows() {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::query(
            "CREATE TABLE shares (
                token TEXT PRIMARY KEY, filename TEXT NOT NULL, size INTEGER,
                created_at INTEGER, expires_at INTEGER, ip TEXT
            )",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO shares VALUES ('old', 'old.txt', 3, 1, 9999999999, '127.0.0.1')")
            .execute(&pool)
            .await
            .unwrap();

        initialize_schema(&pool).await.unwrap();

        let row: (bool, Option<i64>) =
            sqlx::query_as("SELECT one_time, downloaded_at FROM shares WHERE token = 'old'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(row, (false, None));
    }

    #[tokio::test]
    async fn browser_upload_keeps_redirect_behavior() {
        let app = TestApp::new().await;
        let response = app.upload(false, false, "plain.txt", b"plain").await;

        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert!(response
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("/f/"));
    }

    #[tokio::test]
    async fn regular_api_upload_remains_downloadable_more_than_once() {
        let app = TestApp::new().await;
        let payload = b"repeatable file";
        let download_url =
            json_download_url(app.upload(false, true, "repeatable.txt", payload).await).await;

        for _ in 0..2 {
            let response = app
                .router
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(&download_url)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(body_bytes(response).await.as_ref(), payload);
        }
    }

    #[tokio::test]
    async fn one_time_upload_returns_json_and_downloads_once() {
        let app = TestApp::new().await;
        let payload = b"download me once";
        let upload_response = app.upload(true, true, "once.txt", payload).await;
        assert!(upload_response.headers().contains_key(header::LOCATION));
        let download_url = json_download_url(upload_response).await;

        let head = app
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("HEAD")
                    .uri(&download_url)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(head.status(), StatusCode::METHOD_NOT_ALLOWED);

        let first = app
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&download_url)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(first.status(), StatusCode::OK);
        assert_eq!(first.headers()[header::CACHE_CONTROL], "private, no-store");
        assert_eq!(body_bytes(first).await.as_ref(), payload);

        let second = app
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&download_url)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(second.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn first_download_shortens_expiry_to_ten_minutes() {
        let app = TestApp::new().await;
        let download_url =
            json_download_url(app.upload(true, true, "once.txt", b"data").await).await;
        let token = token_from_download_url(&download_url);

        let response = app
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&download_url)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let (downloaded_at, expires_at): (Option<i64>, i64) =
            sqlx::query_as("SELECT downloaded_at, expires_at FROM shares WHERE token = ?")
                .bind(token)
                .fetch_one(app.pool())
                .await
                .unwrap();
        let downloaded_at = downloaded_at.unwrap();
        assert_eq!(expires_at, downloaded_at + 600);
    }

    #[tokio::test]
    async fn first_download_never_extends_a_nearer_deadline() {
        let app = TestApp::new().await;
        let download_url =
            json_download_url(app.upload(true, true, "once.txt", b"data").await).await;
        let token = token_from_download_url(&download_url);
        let near_deadline = unix_timestamp() + 60;
        sqlx::query("UPDATE shares SET expires_at = ? WHERE token = ?")
            .bind(near_deadline)
            .bind(token)
            .execute(app.pool())
            .await
            .unwrap();

        let response = app
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&download_url)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let expires_at: i64 = sqlx::query_scalar("SELECT expires_at FROM shares WHERE token = ?")
            .bind(token)
            .fetch_one(app.pool())
            .await
            .unwrap();
        assert_eq!(expires_at, near_deadline);
    }

    #[tokio::test]
    async fn concurrent_downloads_allow_only_one_success() {
        let app = TestApp::new().await;
        let download_url =
            json_download_url(app.upload(true, true, "once.txt", b"data").await).await;
        let request = || {
            Request::builder()
                .uri(&download_url)
                .body(Body::empty())
                .unwrap()
        };

        let (first, second) = tokio::join!(
            app.router.clone().oneshot(request()),
            app.router.clone().oneshot(request())
        );
        let mut statuses = [first.unwrap().status(), second.unwrap().status()];
        statuses.sort();
        assert_eq!(statuses, [StatusCode::OK, StatusCode::NOT_FOUND]);
    }

    #[tokio::test]
    async fn invalid_or_duplicate_files_are_rejected_without_leftovers() {
        let app = TestApp::new().await;

        let empty = app.upload(true, true, "empty.txt", b"").await;
        assert_eq!(empty.status(), StatusCode::BAD_REQUEST);

        let duplicate = app
            .router
            .clone()
            .oneshot(upload_request(
                true,
                true,
                "1",
                &[("one.txt", b"one"), ("two.txt", b"two")],
            ))
            .await
            .unwrap();
        assert_eq!(duplicate.status(), StatusCode::BAD_REQUEST);

        let mut entries = fs::read_dir(&app.upload_dir).await.unwrap();
        assert!(entries.next_entry().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn database_failure_removes_the_new_file() {
        let app = TestApp::new().await;
        app.pool().close().await;

        let response = app.upload(true, true, "orphan.txt", b"data").await;
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let mut entries = fs::read_dir(&app.upload_dir).await.unwrap();
        assert!(entries.next_entry().await.unwrap().is_none());
    }

    #[test]
    fn filename_output_is_safe() {
        assert_eq!(
            escape_html_text("<script>'&\"</script>"),
            "&lt;script&gt;&#39;&amp;&quot;&lt;/script&gt;"
        );

        let header = content_disposition("résumé\"\r\nX-Evil: yes.txt");
        let header = header.to_str().unwrap();
        assert!(!header.contains('\r'));
        assert!(!header.contains('\n'));
        assert!(header.contains("filename*=UTF-8''"));
        assert!(header.contains("%0D%0A"));
    }

    // --- New v2 / server feature tests ---

    #[tokio::test]
    async fn legacy_ws_returns_410_and_p2p_still_serves_page() {
        let app = TestApp::new().await;

        let ws_resp = app
            .router
            .clone()
            .oneshot(Request::builder().uri("/ws").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(ws_resp.status(), StatusCode::GONE);

        let p2p_resp = app
            .router
            .clone()
            .oneshot(Request::builder().uri("/p2p").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(p2p_resp.status(), StatusCode::OK);
        let html = String::from_utf8(body_bytes(p2p_resp).await.to_vec()).unwrap();
        assert!(html.contains("P2P TRANSFER"));
    }

    #[tokio::test]
    async fn sweeper_removes_expired_and_consumed_uploads_only() {
        let app = TestApp::new().await;
        let now = unix_timestamp();

        // 1. Live regular upload -> preserved
        let live_url =
            json_download_url(app.upload(false, true, "live.txt", b"keep-me").await).await;
        let live_token = token_from_download_url(&live_url).to_string();

        // 2. Expired regular upload -> deleted
        let exp_url = json_download_url(app.upload(false, true, "expired.txt", b"old").await).await;
        let exp_token = token_from_download_url(&exp_url).to_string();
        sqlx::query("UPDATE shares SET expires_at = ? WHERE token = ?")
            .bind(now - 5)
            .bind(&exp_token)
            .execute(app.pool())
            .await
            .unwrap();

        // 3. Consumed one-time upload -> deleted even before shortened deadline
        let once_url = json_download_url(app.upload(true, true, "once.txt", b"secret").await).await;
        let once_token = token_from_download_url(&once_url).to_string();
        let dl_resp = app
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&once_url)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dl_resp.status(), StatusCode::OK);

        // 4. Unconsumed non-expired one-time upload -> preserved
        let pending_once_url =
            json_download_url(app.upload(true, true, "pending.txt", b"wait").await).await;
        let pending_once_token = token_from_download_url(&pending_once_url).to_string();

        // 5. Expired DB row whose file is already missing on disk -> DB row still cleaned
        sqlx::query(
            "INSERT INTO shares (token, filename, size, created_at, expires_at, ip, one_time, downloaded_at)
             VALUES ('missingfile123', 'gone.txt', 1, 1, ?, '127.0.0.1', 0, NULL)",
        )
        .bind(now - 10)
        .execute(app.pool())
        .await
        .unwrap();

        let cleaned = sweep_expired_uploads(app.pool(), &app.upload_dir, now)
            .await
            .unwrap();
        assert_eq!(cleaned, 3);

        assert!(app.upload_dir.join(&live_token).exists());
        assert!(app.upload_dir.join(&pending_once_token).exists());
        assert!(!app.upload_dir.join(&exp_token).exists());
        assert!(!app.upload_dir.join(&once_token).exists());

        let remaining: Vec<String> = sqlx::query_scalar("SELECT token FROM shares ORDER BY token")
            .fetch_all(app.pool())
            .await
            .unwrap();
        let mut expected = vec![live_token, pending_once_token];
        expected.sort();
        assert_eq!(remaining, expected);
    }

    #[tokio::test]
    async fn stun_server_replies_with_xor_mapped_address_and_ignores_garbage() {
        let srv_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_sock.local_addr().unwrap();
        let (shut_tx, shut_rx) = watch::channel(false);
        let task = tokio::spawn(stun::run_stun_server(srv_sock, shut_rx));

        let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_sock.local_addr().unwrap();

        // Send non-STUN garbage; server must ignore without crashing.
        client_sock.send_to(b"not stun", srv_addr).await.unwrap();

        // Build RFC 5389 Binding Request
        let tx_id: [u8; 12] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let mut req = Vec::with_capacity(20);
        req.extend_from_slice(&stun::STUN_BINDING_REQUEST.to_be_bytes());
        req.extend_from_slice(&0u16.to_be_bytes());
        req.extend_from_slice(&stun::STUN_MAGIC_COOKIE.to_be_bytes());
        req.extend_from_slice(&tx_id);

        client_sock.send_to(&req, srv_addr).await.unwrap();

        let mut buf = [0u8; 256];
        let (n, from) =
            tokio::time::timeout(Duration::from_secs(2), client_sock.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(from, srv_addr);
        assert_eq!(n, 32);
        assert_eq!(
            u16::from_be_bytes([buf[0], buf[1]]),
            stun::STUN_BINDING_RESPONSE
        );
        assert_eq!(u16::from_be_bytes([buf[2], buf[3]]), 12);
        assert_eq!(&buf[4..8], &stun::STUN_MAGIC_COOKIE.to_be_bytes());
        assert_eq!(&buf[8..20], &tx_id);
        assert_eq!(
            u16::from_be_bytes([buf[20], buf[21]]),
            stun::ATTR_XOR_MAPPED_ADDRESS
        );
        assert_eq!(u16::from_be_bytes([buf[22], buf[23]]), 8);
        assert_eq!(buf[25], 0x01); // IPv4
        let decoded_port = u16::from_be_bytes([buf[26], buf[27]]) ^ 0x2112;
        let decoded_ip = std::net::Ipv4Addr::from(
            u32::from_be_bytes([buf[28], buf[29], buf[30], buf[31]]) ^ stun::STUN_MAGIC_COOKIE,
        );
        assert_eq!(SocketAddr::from((decoded_ip, decoded_port)), client_addr);

        shut_tx.send_replace(true);
        let _ = task.await;
    }

    #[tokio::test]
    async fn mounted_v2_ws_serves_rendezvous_clients() {
        let hub = Hub::new(Identity::generate(), HubConfig::default());
        let state = Arc::new(AppState {
            pool: None,
            upload_dir: PathBuf::from("data/files"),
            max_upload_size: MAX_SIZE,
            legacy_enabled: false,
            hub: Some(hub.clone()),
            trust_proxy_headers: false,
        });
        let app = build_app(state);

        // The web app is at the root; the legacy upload page is off.
        let root_resp = app
            .clone()
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(root_resp.status(), StatusCode::OK);
        let upload_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/upload")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(upload_resp.status(), StatusCode::NOT_FOUND);
        for path in ["/manifest.webmanifest", "/sw.js", "/icon-192.png"] {
            let resp = app
                .clone()
                .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{path}");
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shut_tx, shut_rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                let _ = shut_rx.await;
            })
            .await
            .unwrap();
        });

        let id = Identity::generate();
        let client = RendezvousClient::connect(format!("ws://{addr}/v2/ws"), id.clone())
            .await
            .unwrap();
        let rec = PeerRecord {
            peer: id.peer_id(),
            seq: 1,
            expires_at: u64::MAX / 2,
            name: Some("node".into()),
            handle: None,
            addresses: vec![client.relay_address()],
        }
        .sign(&id)
        .unwrap();
        client.publish(&rec).await.unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(client.lookup(&id.peer_id()).await.unwrap(), vec![rec]);

        client.shutdown();
        hub.shutdown();
        let _ = shut_tx.send(());
    }

    #[test]
    fn config_toml_and_env_overrides() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("server.toml");
        std::fs::write(
            &path,
            r#"
http_bind = "127.0.0.1:9090"
public_host = "files.example.com"
data_dir = "/var/lib/fileshare"

[legacy]
enabled = false
cleanup_interval_secs = 120

[rendezvous]
mailbox_enabled = false

[rendezvous.limits]
relay_max_channels = 4

[stun]
enabled = true
bind = "0.0.0.0:3478"
"#,
        )
        .unwrap();

        let mut cfg = ServerConfig::load(Some(&path)).unwrap();
        assert_eq!(cfg.http_bind, SocketAddr::from(([127, 0, 0, 1], 9090)));
        assert!(!cfg.legacy.enabled);
        assert_eq!(cfg.legacy.cleanup_interval_secs, 120);
        assert!(!cfg.rendezvous.mailbox_enabled);
        assert_eq!(cfg.rendezvous.limits.relay_max_channels, 4);
        assert_eq!(
            cfg.effective_limits().stun,
            vec!["stun:files.example.com:3478".to_string()]
        );

        let overrides: HashMap<&str, &str> = HashMap::from([
            ("FILESHARE_LEGACY_ENABLED", "true"),
            ("FILESHARE_LIMITS_RELAY_MAX_CHANNELS", "12"),
            ("FILESHARE_STUN_ENABLED", "false"),
        ]);
        cfg.apply_env_with(|k| overrides.get(k).map(|s| (*s).to_string()))
            .unwrap();
        assert!(cfg.legacy.enabled);
        assert_eq!(cfg.rendezvous.limits.relay_max_channels, 12);
        assert!(!cfg.stun.enabled);
    }

    #[tokio::test]
    async fn p2p_serves_v2_modules_and_rejects_unknown_static_paths() {
        let app = TestApp::new().await;

        for name in [
            "app.js",
            "bytes.js",
            "client.js",
            "identity.js",
            "noise.js",
            "pool.js",
            "rendezvous.js",
            "vendor.js",
            "wire.js",
            "words.js",
        ] {
            let resp = app
                .router
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("/static/v2/{name}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{name}");
            let ct = resp
                .headers()
                .get(header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap();
            assert!(ct.contains("javascript"), "{name}: {ct}");
        }

        let missing = app
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/static/v2/nonexistent.js")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    }
}
