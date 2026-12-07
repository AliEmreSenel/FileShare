use clap::Parser;
use fileshare_cli::commands::{run, Cli};

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    if run(cli).await.is_err() {
        std::process::exit(1);
    }
}
