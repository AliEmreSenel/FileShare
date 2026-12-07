#[tokio::main]
async fn main() {
    fileshare_daemon::cli::cli_main(Vec::new()).await;
}
