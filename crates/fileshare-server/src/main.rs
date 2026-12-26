mod config;
mod stun;

use axum::{
    extract::Path,
    http::{header, HeaderName, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    serve::ListenerExt,
    Router,
};
use config::ServerConfig;
use fileshare_core::Identity;
use fileshare_rendezvous::server::{axum_handler, Hub, HubConfig};
use std::{
    net::SocketAddr,
    path::{Path as StdPath, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{net::UdpSocket, sync::watch};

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

    std::fs::create_dir_all(&cfg.data_dir).map_err(|e| {
        eprintln!(
            "CRITICAL: Failed to create data dir '{}': {}",
            cfg.data_dir.display(),
            e
        );
        e
    })?;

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
            mailbox_dir: Some(cfg.data_dir.join("mailbox")),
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

    let app = build_app(hub.clone());

    let listener = tokio::net::TcpListener::bind(cfg.http_bind).await?;
    // Small messages don't wait for the last one to have arrived.
    let listener = listener.tap_io(|tcp| drop(tcp.set_nodelay(true)));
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
    if let Err(e) = fileshare_core::store::write_atomic(path, &json) {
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

fn build_app(hub: Option<Arc<Hub>>) -> Router {
    let mut router = Router::new()
        .route("/", get(serve_app_index))
        .route("/assets/{file}", get(serve_app_asset))
        .route("/{file}", get(serve_app_root_file))
        // The PWA's share target. The service worker answers this POST and
        // keeps the files; this only runs before it is installed.
        .route("/share-target", post(share_target_without_worker));
    if let Some(hub) = hub {
        router = router.route("/v2/ws", axum_handler(hub));
    }
    router
}

/// The web app, which apps/desktop/scripts/build-web.sh puts here. Nothing, if
/// it hasn't run (see build.rs).
static WEB_APP: include_dir::Dir<'static> = include_dir::include_dir!("$WEB_APP");

const APP_CSP: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; \
    style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self' wss: ws:; \
    worker-src 'self'; manifest-src 'self'; base-uri 'self'; frame-ancestors 'none'";

fn app_file(path: &str, cache: &'static str) -> Response {
    // The large ones are there compressed, which every browser takes.
    let (file, encoding) = match WEB_APP.get_file(path) {
        Some(file) => (file, "identity"),
        None => match WEB_APP.get_file(format!("{path}.gz")) {
            Some(file) => (file, "gzip"),
            None => return StatusCode::NOT_FOUND.into_response(),
        },
    };
    let kind = match path.rsplit_once('.').map(|(_, ext)| ext) {
        Some("html") => "text/html; charset=utf-8",
        Some("js") => "application/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("wasm") => "application/wasm",
        Some("png") => "image/png",
        Some("svg") => "image/svg+xml",
        Some("woff2") => "font/woff2",
        Some("webmanifest") => "application/manifest+json",
        _ => "application/octet-stream",
    };
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, kind),
            (header::CONTENT_ENCODING, encoding),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::CACHE_CONTROL, cache),
            (header::CONTENT_SECURITY_POLICY, APP_CSP),
            // A page with threads has to be on its own.
            (
                HeaderName::from_static("cross-origin-opener-policy"),
                "same-origin",
            ),
            (
                HeaderName::from_static("cross-origin-embedder-policy"),
                "require-corp",
            ),
        ],
        file.contents(),
    )
        .into_response()
}

async fn serve_app_index() -> Response {
    if WEB_APP.files().next().is_none() {
        let why =
            "This server was built without the web app: see apps/desktop/scripts/build-web.sh.";
        return (StatusCode::NOT_FOUND, why).into_response();
    }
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
    use axum::{body::Body, http::Request};
    use fileshare_core::discovery::{Discovery, PeerRecord};
    use fileshare_rendezvous::client::RendezvousClient;
    use std::collections::HashMap;
    use tower::ServiceExt;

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
        let app = build_app(Some(hub.clone()));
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
        assert!(!cfg.rendezvous.mailbox_enabled);
        assert_eq!(cfg.rendezvous.limits.relay_max_channels, 4);
        assert_eq!(
            cfg.effective_limits().stun,
            vec!["stun:files.example.com:3478".to_string()]
        );

        let overrides: HashMap<&str, &str> = HashMap::from([
            ("FILESHARE_LIMITS_RELAY_MAX_CHANNELS", "12"),
            ("FILESHARE_STUN_ENABLED", "false"),
        ]);
        cfg.apply_env_with(|k| overrides.get(k).map(|s| (*s).to_string()))
            .unwrap();
        assert_eq!(cfg.rendezvous.limits.relay_max_channels, 12);
        assert!(!cfg.stun.enabled);
    }

    #[tokio::test]
    async fn the_web_app_may_have_threads() {
        let get = |path: &str| Request::builder().uri(path).body(Body::empty()).unwrap();
        let ask = |path| build_app(None).oneshot(get(path));
        assert_eq!(
            ask("/upload").await.unwrap().status(),
            StatusCode::NOT_FOUND
        );
        let page = ask("/").await.unwrap();
        if WEB_APP.files().next().is_none() {
            assert_eq!(page.status(), StatusCode::NOT_FOUND);
            return;
        }
        assert_eq!(page.status(), StatusCode::OK);
        assert_eq!(page.headers()["cross-origin-opener-policy"], "same-origin");
        assert_eq!(
            page.headers()["cross-origin-embedder-policy"],
            "require-corp"
        );
        for path in ["/manifest.webmanifest", "/sw.js", "/icon-192.png"] {
            assert_eq!(ask(path).await.unwrap().status(), StatusCode::OK, "{path}");
        }
        let program = WEB_APP.get_dir("assets").unwrap().files();
        let program = program.map(|f| f.path().to_str().unwrap());
        let program = program
            .into_iter()
            .find(|p| p.ends_with(".wasm.gz"))
            .unwrap();
        let program = format!("/{}", program.strip_suffix(".gz").unwrap());
        let program = build_app(None).oneshot(get(&program)).await.unwrap();
        assert_eq!(program.headers()[header::CONTENT_TYPE], "application/wasm");
        assert_eq!(program.headers()[header::CONTENT_ENCODING], "gzip");
    }
}
