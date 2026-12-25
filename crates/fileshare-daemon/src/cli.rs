//! Shared `fileshared` entry point (also used by out-of-tree builds).

use crate::{
    config::{default_config_path, DaemonConfig},
    module::Module,
    run_daemon_with, DaemonOptions,
};
use clap::Parser;
use std::path::PathBuf;
use std::sync::Arc;
use tracing_subscriber::{fmt, layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

#[derive(Debug, Parser)]
#[command(name = "fileshared", version, about = "FileShare v2 background daemon")]
struct Args {
    /// Path to TOML configuration file.
    #[arg(long, value_name = "PATH")]
    config: Option<PathBuf>,

    /// Override state directory (identity, transfer state, logs, lock).
    #[arg(long, value_name = "DIR")]
    state_dir: Option<PathBuf>,

    /// Override default download directory.
    #[arg(long, value_name = "DIR")]
    download_dir: Option<PathBuf>,

    /// Override IPC socket path (Unix) or named pipe (Windows).
    #[arg(long, value_name = "ENDPOINT")]
    socket: Option<String>,

    /// Override TCP bind address (e.g. 0.0.0.0:7000).
    #[arg(long, value_name = "ADDR")]
    listen: Option<String>,

    /// Override display name advertised to peers.
    #[arg(long, value_name = "NAME")]
    name: Option<String>,
}

fn init_logging(
    log_dir: &std::path::Path,
    default_level: &str,
) -> Option<tracing_appender::non_blocking::WorkerGuard> {
    let env_filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_level));

    let stderr_layer = fmt::layer().with_writer(std::io::stderr).with_target(false);

    let appender = || {
        tracing_appender::rolling::Builder::new()
            .rotation(tracing_appender::rolling::Rotation::DAILY)
            .filename_prefix("fileshared.log")
            .max_log_files(14)
            .build(log_dir)
    };
    if let (Ok(()), Ok(appender)) = (std::fs::create_dir_all(log_dir), appender()) {
        let (non_blocking, guard) = tracing_appender::non_blocking(appender);
        let file_layer = fmt::layer().with_ansi(false).with_writer(non_blocking);
        tracing_subscriber::registry()
            .with(env_filter)
            .with(stderr_layer)
            .with(file_layer)
            .init();
        Some(guard)
    } else {
        tracing_subscriber::registry()
            .with(env_filter)
            .with(stderr_layer)
            .init();
        None
    }
}

/// The `fileshared` command line: parse arguments, set up logging and run
/// the daemon, with modules besides the built-in ones, until shutdown.
pub async fn cli_main(extra: Vec<Arc<dyn Module>>) {
    let args = Args::parse();
    let config_path = args.config.unwrap_or_else(default_config_path);
    let pre_cfg = DaemonConfig::load_or_default(&config_path).unwrap_or_default();
    let (def_state, _) = pre_cfg.resolve_dirs();
    let state_dir = args.state_dir.clone().unwrap_or(def_state);
    let log_dir = pre_cfg
        .logging
        .log_dir
        .clone()
        .unwrap_or_else(|| state_dir.join("logs"));

    let log_guard = init_logging(&log_dir, &pre_cfg.logging.level);

    let opts = DaemonOptions {
        config_path,
        // A daemon on the default state dir is the user's device; one on a
        // chosen dir (tests, extra instances) keeps its own key file.
        keychain: args.state_dir.is_none(),
        bundled_modules: None,
        state_dir: args.state_dir,
        // It's saved in transfers, which go on from wherever that's started.
        download_dir: args
            .download_dir
            .map(|dir| std::path::absolute(&dir).unwrap_or(dir)),
        socket: args.socket,
        tcp_bind: args.listen,
        display_name: args.name,
    };

    let ended = run_daemon_with(opts, extra).await;
    if let Err(e) = &ended {
        tracing::error!("fileshared exited with error: {e}");
    }
    drop(log_guard);
    // Everything is saved. Returning would still wait for whoever reads a
    // large file, or a network drive that doesn't answer.
    std::process::exit(ended.is_err().into());
}
