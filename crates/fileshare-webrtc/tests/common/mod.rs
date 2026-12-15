use fileshare_core::Identity;
use fileshare_rendezvous::server::{axum_handler, Hub, HubConfig};

pub async fn hub() -> (String, tokio::task::JoinHandle<std::io::Result<()>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hub = Hub::new(Identity::generate(), HubConfig::default());
    let app = axum::Router::new().route("/v2/ws", axum_handler(hub));
    (
        format!("ws://{addr}/v2/ws"),
        tokio::spawn(async move { axum::serve(listener, app).await }),
    )
}
