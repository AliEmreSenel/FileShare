use axum::{
    body::Body,
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        ConnectInfo, DefaultBodyLimit, Multipart, Path, Query, State,
    },
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use chacha20::{
    cipher::{KeyIvInit, StreamCipher},
    XChaCha20, XNonce,
};
use futures::{SinkExt, StreamExt};
use rand::{distr::Alphanumeric, Rng};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{sqlite::SqlitePoolOptions, FromRow, Pool, Sqlite};
use std::{
    collections::HashMap,
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::{
    fs::{self, File, OpenOptions},
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{mpsc, RwLock},
};

// --- CONFIG ---
const UPLOAD_DIR: &str = "data/files";
const DB_URL: &str = "sqlite://data/db.sqlite?mode=rwc";
const MAX_SIZE: usize = 100 * 1024 * 1024; // 100 MB

// Import the separate HTML files at compile time
const HTML_UPLOAD: &str = include_str!("../templates/upload.html");
const HTML_FILE: &str = include_str!("../templates/file.html");
const HTML_P2P: &str = include_str!("../templates/p2p.html");

// --- P2P Signaling ---
type PeerTx = mpsc::UnboundedSender<String>;
type PeerMap = Arc<RwLock<HashMap<String, PeerTx>>>;

#[derive(Serialize, Deserialize)]
struct SignalMsg {
    #[serde(rename = "type")]
    msg_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<serde_json::Value>,
}

#[derive(Clone)]
struct AppState {
    pool: Pool<Sqlite>,
    peers: PeerMap,
    upload_dir: PathBuf,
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

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    fs::create_dir_all(UPLOAD_DIR).await.map_err(|e| {
        eprintln!(
            "CRITICAL: Failed to create upload dir '{}': {}",
            UPLOAD_DIR, e
        );
        e
    })?;

    // Connect to DB (creates file if missing due to mode=rwc)
    let pool = SqlitePoolOptions::new()
        .connect(DB_URL)
        .await
        .map_err(|e| {
            eprintln!(
                "CRITICAL: Failed to connect/create DB at '{}': {}",
                DB_URL, e
            );
            e
        })?;

    initialize_schema(&pool).await?;

    // Note: We still need ConnectInfo for the fallback IP
    let peers: PeerMap = Arc::new(RwLock::new(HashMap::new()));

    let state = Arc::new(AppState {
        pool,
        peers,
        upload_dir: PathBuf::from(UPLOAD_DIR),
    });
    let app = build_app(state);

    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080").await?;
    println!("Listening on http://0.0.0.0:8080");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}

fn build_app(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(show_upload))
        .route("/u", post(handle_upload))
        .route("/f/{token}", get(show_file))
        .route(
            "/d/{token}",
            get(download_file).head(|| async { StatusCode::METHOD_NOT_ALLOWED }),
        )
        .route("/p2p", get(show_p2p))
        .route("/ws", get(ws_handler))
        .layer(DefaultBodyLimit::max(MAX_SIZE))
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
fn get_real_ip(headers: &HeaderMap, addr: SocketAddr) -> String {
    if let Some(val) = headers.get("x-forwarded-for") {
        if let Ok(s) = val.to_str() {
            // X-Forwarded-For can be "client, proxy1, proxy2". We want the first one.
            if let Some(first) = s.split(',').next() {
                return first.trim().to_string();
            }
        }
    }
    // Fallback to the direct connection IP (Docker gateway) if header is missing
    addr.ip().to_string()
}

async fn show_upload() -> Html<String> {
    let nonce = gen_nonce();
    Html(HTML_UPLOAD.replace("{{nonce}}", &nonce))
}

async fn show_p2p() -> Html<String> {
    let nonce = gen_nonce();
    Html(HTML_P2P.replace("{{nonce}}", &nonce))
}

// --- WebSocket Signaling for P2P ---
async fn ws_handler(ws: WebSocketUpgrade, State(state): State<Arc<AppState>>) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_ws(socket, state.peers.clone()))
}

async fn handle_ws(socket: WebSocket, peers: PeerMap) {
    let (mut sender, mut receiver) = socket.split();
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();

    // Generate 6-digit code
    let code: String = (0..6)
        .map(|_| rand::rng().random_range(0..=9).to_string())
        .collect();

    // Register peer
    peers.write().await.insert(code.clone(), tx);

    // Send code to client
    let welcome = serde_json::json!({ "type": "code", "code": code });
    let _ = sender.send(Message::Text(welcome.to_string().into())).await;

    // Task to forward messages from channel to websocket
    let code_clone = code.clone();
    let send_task = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            if sender.send(Message::Text(msg.into())).await.is_err() {
                break;
            }
        }
        code_clone
    });

    // Handle incoming messages
    let peers_clone = peers.clone();
    let code_clone = code.clone();
    while let Some(Ok(msg)) = receiver.next().await {
        if let Message::Text(text) = msg {
            if let Ok(signal) = serde_json::from_str::<SignalMsg>(&text) {
                if let Some(target) = &signal.target {
                    let peers_read = peers_clone.read().await;
                    if let Some(target_tx) = peers_read.get(target) {
                        // Forward with sender's code
                        let forward = serde_json::json!({
                            "type": signal.msg_type,
                            "from": code_clone,
                            "data": signal.data
                        });
                        let _ = target_tx.send(forward.to_string());
                    }
                }
            }
        }
    }

    // Cleanup
    peers.write().await.remove(&code);
    send_task.abort();
}

async fn handle_upload(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Query(options): Query<UploadOptions>,
    headers: HeaderMap, // Extract headers to look for X-Forwarded-For
    mut multipart: Multipart,
) -> Result<Response, AppError> {
    let one_time = options.one_time()?;
    let return_json = accepts_json(&headers);
    let mut ttl_days = 1;
    let mut stored: Option<StoredUpload> = None;

    // Resolve IP immediately
    let user_ip = get_real_ip(&headers, addr);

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

                let write_result: Result<usize, AppError> = async {
                    let key = Sha256::digest(token.as_bytes());
                    let mut nonce = [0u8; 24];
                    rand::rng().fill(&mut nonce);
                    let mut cipher = XChaCha20::new(&key, XNonce::from_slice(&nonce));

                    file.write_all(&nonce).await.map_err(AppError::Io)?;

                    let mut size = 0;
                    while let Some(chunk) = field.chunk().await.map_err(|_| AppError::BadRequest)? {
                        if size + chunk.len() > MAX_SIZE {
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
    .execute(&state.pool)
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
    let row: ShareRow = sqlx::query_as(
        "SELECT token, filename, size, created_at, expires_at, one_time, downloaded_at
         FROM shares WHERE token = ?",
    )
    .bind(&token)
    .fetch_optional(&state.pool)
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
    let row: ShareRow = sqlx::query_as(
        "SELECT token, filename, size, created_at, expires_at, one_time, downloaded_at
         FROM shares WHERE token = ?",
    )
    .bind(&token)
    .fetch_optional(&state.pool)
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
        .execute(&state.pool)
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

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{Request, Uri};
    use http_body_util::BodyExt;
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

            let state = Arc::new(AppState {
                pool,
                peers: Arc::new(RwLock::new(HashMap::new())),
                upload_dir: upload_dir.clone(),
            });
            let router = build_app(state.clone());

            Self {
                router,
                state,
                upload_dir,
            }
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
                .fetch_one(&app.state.pool)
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
            .execute(&app.state.pool)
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
            .fetch_one(&app.state.pool)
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
        app.state.pool.close().await;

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
}
