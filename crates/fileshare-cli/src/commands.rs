//! CLI command definitions (`clap`) and handlers for both `fileshare` and `fsh`.

use crate::{
    format::{
        format_full_offer, format_group, format_interface, format_module, format_module_details,
        format_modules, format_nearby, format_peers, format_person, format_status,
        format_transfer_row, peer_entry_to_json, peer_record_to_json, render_qr_unicode,
        status_to_json, transfer_to_json,
    },
    session::connect_or_embedded,
};
use clap::{Args, Parser, Subcommand, ValueEnum};
use fileshare_core::{
    engine::{Event, TransferSummary},
    id::PeerId,
    manifest::TransferId,
    store::Status,
    transport::Address,
    wire::Role,
};
use fileshare_ipc::{
    error::codes,
    lock::{self, endpoint_of},
    parse_qr_uri, Backend, Endpoint, Group, IpcBackend, IpcError, Known, PeersUpdateParams,
    SendParams, Sent,
};
use futures::future::join_all;
use indicatif::{MultiProgress, ProgressBar, ProgressStyle};
use std::{
    collections::{HashMap, HashSet},
    io::{self, BufRead, Write},
    path::{Path, PathBuf},
    pin::pin,
    process::{ExitCode, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};

#[derive(Debug, Parser)]
#[command(
    name = "fileshare",
    version,
    about = "FileShare v2 encrypted peer-to-peer file transfer CLI",
    after_help = "Ends with 0 if what you asked for is done, 130 if you stopped it, 3 if the service \
                  isn't running (`daemon status`), and 1 otherwise."
)]
pub struct Cli {
    /// Emit machine-readable JSON on stdout.
    #[arg(long, global = true)]
    pub json: bool,

    /// Auto-confirm interactive prompts (e.g. accept).
    #[arg(short = 'y', long, global = true)]
    pub yes: bool,

    /// Override daemon IPC socket path (Unix) or named pipe (Windows).
    #[arg(long, global = true, value_name = "ENDPOINT")]
    pub socket: Option<String>,

    /// Override state directory (used by one-shot embedded mode).
    #[arg(long, global = true, value_name = "DIR")]
    pub state_dir: Option<PathBuf>,

    /// Override download directory (used by one-shot embedded mode).
    #[arg(long, global = true, value_name = "DIR")]
    pub download_dir: Option<PathBuf>,

    /// Run in one-shot embedded mode even if a daemon is running.
    #[arg(long, global = true)]
    pub one_shot: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Send files or directories to a peer, handle, or transfer code.
    Send {
        /// Paths to files or directories to send.
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Target peer ID, handle, contact or group name, QR URI, or transfer code.
        #[arg(long)]
        to: String,
        /// Optional message shown to the receiver.
        #[arg(short, long)]
        message: Option<String>,
        /// Local identity slug to send from (default: contact's preferred or active default).
        #[arg(long)]
        from: Option<String>,
        /// Have this module change what's sent, besides those that always do.
        #[arg(long, value_name = "MODULE")]
        with: Vec<String>,
        /// Don't have this module change what's sent.
        #[arg(long, value_name = "MODULE")]
        without: Vec<String>,
        /// Queue the offer and return immediately instead of waiting for completion.
        #[arg(long)]
        no_wait: bool,
    },
    /// Wait for incoming offers (optionally creating a pairing code).
    Receive {
        /// Create and display a one-off PAKE transfer code + QR URI.
        #[arg(long)]
        code: bool,
        /// Destination directory for accepted files.
        #[arg(long, value_name = "DIR")]
        dir: Option<PathBuf>,
        /// Code lifetime in seconds (default: 600).
        #[arg(long, default_value_t = 600)]
        ttl: u64,
    },
    /// List transfers.
    #[command(alias = "list")]
    Ls,
    /// Show detailed status and file list for a transfer.
    Show { id: String },
    /// Accept an incoming transfer offer (displays full offer and confirms unless --yes).
    Accept {
        id: String,
        /// Comma-separated 0-based file indices to accept (e.g. 0,2).
        #[arg(long, value_delimiter = ',')]
        only: Option<Vec<u32>>,
        /// Destination directory override.
        #[arg(long, value_name = "DIR")]
        to: Option<PathBuf>,
    },
    /// Reject an incoming transfer offer.
    Reject {
        id: String,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Pause an active transfer.
    Pause { id: String },
    /// Resume a paused transfer.
    Resume {
        id: String,
        /// In one-shot mode, return immediately instead of waiting for completion.
        #[arg(long)]
        no_wait: bool,
    },
    /// Cancel a transfer.
    Cancel {
        id: String,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Retry a failed transfer.
    Retry { id: String },
    /// Limit one transfer's speed, e.g. `fsh limit <id> 2MB/s` (`off` lifts it).
    /// Device and app-wide limits also apply; the lowest one wins.
    Limit { id: String, rate: String },
    /// Set download priority of files in an incoming transfer, like a
    /// torrent client: `high` files finish first, `skip` ones aren't fetched.
    Priority {
        id: String,
        /// high, normal, low or skip.
        priority: String,
        /// File indices (see `fsh show`) or path endings; none = all files.
        files: Vec<String>,
    },
    /// Let a transfer continue on a metered network (mobile data).
    UseMetered {
        id: String,
        /// Stop allowing it again.
        #[arg(long)]
        no: bool,
    },
    /// Show or set app-wide speed limits, e.g. `fsh limits --up 1MB/s --down off`.
    Limits {
        #[arg(long)]
        up: Option<String>,
        #[arg(long)]
        down: Option<String>,
        /// Hold transfers on metered networks: on or off.
        #[arg(long)]
        pause_on_metered: Option<String>,
    },
    /// Network and disk activity, like a download manager's graph:
    /// now, average, peak and total, with the last minute drawn.
    Activity {
        /// How many seconds to cover (up to 300).
        #[arg(long, default_value_t = 60)]
        seconds: usize,
        /// Keep updating every second until Ctrl-C.
        #[arg(long)]
        watch: bool,
    },
    /// Remove a finished transfer from history (keeps downloaded files).
    Rm { id: String },
    /// Manage known and nearby peers.
    Peers(PeersCmd),
    /// Send to several people at once, who pass on to each other what they have.
    Groups(GroupsCmd),
    /// Mark a peer as trusted/verified (optionally enabling auto-accept).
    Trust {
        peer: String,
        #[arg(long)]
        auto_accept: bool,
        #[arg(long)]
        no_auto_accept: bool,
        #[arg(long, value_name = "D")]
        dir: Option<PathBuf>,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        unverify: bool,
    },
    /// Create a PAKE transfer code or pair with one.
    Code(CodeCmd),
    /// Display or import peer QR codes.
    Qr(QrCmd),
    /// Show local node identity, listeners, and active discovery backends.
    Status,
    /// Watch live transfer progress bars.
    Watch {
        #[arg(long)]
        id: Option<String>,
    },
    /// Manage the background `fileshared` daemon.
    Daemon(DaemonCmd),
    /// Inspect or modify daemon configuration.
    Config(ConfigCmd),
    /// Relay passes and relay usage.
    Relay(crate::relay::RelayCmd),
    /// What FileShare is made of, and other ways to send and receive: list,
    /// install, use or remove modules.
    Module(ModuleCmd),
    /// Manage multiple local device identities (`fsh id list|create|rename|delete|default`).
    #[command(visible_alias = "identity")]
    Id(IdCmd),
}

#[derive(Debug, Args)]
pub struct IdCmd {
    #[command(subcommand)]
    pub sub: Option<IdSub>,
}

#[derive(Debug, Subcommand)]
pub enum IdSub {
    /// List configured device identities.
    List,
    /// Create a new device identity keypair.
    Create {
        label: String,
        #[arg(long)]
        slug: Option<String>,
    },
    /// Rename an identity label.
    Rename { slug: String, label: String },
    /// Delete a non-default identity and its keypair.
    Delete { slug: String },
    /// Set the default identity slug for future sessions and outbound sends.
    Default { slug: String },
}

#[derive(Debug, Args)]
pub struct PeersCmd {
    #[command(subcommand)]
    pub sub: Option<PeersSub>,
}

#[derive(Debug, Subcommand)]
pub enum PeersSub {
    /// List known peers.
    List,
    /// Add or update addresses for a peer.
    Add {
        peer: String,
        #[arg(required = true)]
        addresses: Vec<String>,
        #[arg(long)]
        name: Option<String>,
    },
    /// Show nearby peers seen on LAN / discovery.
    Nearby,
    /// List people with every way to reach them; the first is the one used.
    People,
    /// Make several ways to reach someone one person: `fsh send` then uses the
    /// first, whichever of their names it's given.
    Join {
        /// Contact names, peer IDs, or a module's addresses (blah://...).
        #[arg(required = true)]
        ways: Vec<String>,
    },
    /// Make one way to reach someone a person of its own again.
    Split { way: String },
    /// Take nothing from a device any more, and end what's going on with it. It
    /// isn't told.
    Block { peer: String },
    /// Take connections from a blocked device again.
    Unblock { peer: String },
    /// Forget a contact, with its name and settings. It can still offer files,
    /// as a stranger.
    Remove { peer: String },
    /// Accept files from this contact without asking, or ask again. For all
    /// contacts: `fsh config set node.accept_from_contacts true`.
    Accept {
        who: String,
        #[arg(value_parser = clap::builder::BoolishValueParser::new(), action = clap::ArgAction::Set)]
        on: bool,
    },
    /// Update peer metadata.
    Update {
        peer: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        verified: Option<bool>,
        #[arg(long)]
        auto_accept: Option<bool>,
        #[arg(long)]
        dest_dir: Option<PathBuf>,
        /// Preferred local identity slug for outbound transfers to this peer (empty clears).
        #[arg(long)]
        identity: Option<String>,
        /// Speed limit sending to this device, e.g. 1MB/s (off lifts it).
        #[arg(long)]
        upload_limit: Option<String>,
        /// Speed limit receiving from this device.
        #[arg(long)]
        download_limit: Option<String>,
    },
}

#[derive(Debug, Args)]
pub struct GroupsCmd {
    #[command(subcommand)]
    pub sub: Option<GroupsSub>,
}

#[derive(Debug, Subcommand)]
pub enum GroupsSub {
    /// List the groups you're in, and those you're asked to join.
    List,
    /// Make a group. Everyone in it is asked whether they want to be.
    Create {
        name: String,
        /// Contact names, peer IDs, or a module's addresses (blah://...).
        #[arg(required = true)]
        people: Vec<String>,
    },
    /// Add people to a group of yours, or ask those again who said no.
    Add {
        group: String,
        #[arg(required = true)]
        people: Vec<String>,
    },
    /// Remove people from a group of yours.
    Remove {
        group: String,
        #[arg(required = true)]
        people: Vec<String>,
    },
    Rename {
        group: String,
        name: String,
    },
    /// Say yes to being in a group: what's sent to it is passed on by everyone
    /// who did, and they see that you're in it.
    Join {
        group: String,
    },
    /// Leave a group, or say no to being in it. One you made is gone for all.
    Leave {
        group: String,
    },
}

#[derive(Debug, Args)]
pub struct CodeCmd {
    #[command(subcommand)]
    pub sub: Option<CodeSub>,
}

#[derive(Debug, Subcommand)]
pub enum CodeSub {
    /// Generate a new one-off transfer code.
    Create {
        #[arg(long)]
        ttl: Option<u64>,
    },
    /// Pair with a peer using a transfer code.
    Pair { code: String },
}

#[derive(Debug, Args)]
pub struct QrCmd {
    #[command(subcommand)]
    pub sub: Option<QrSub>,
}

#[derive(Debug, Subcommand)]
pub enum QrSub {
    /// Display this device's QR code in the terminal.
    Mine,
    /// Import and verify a peer QR URI (`fileshare://peer/...` or `fileshare://code/...`).
    Import { uri: String },
}

#[derive(Debug, Args)]
pub struct DaemonCmd {
    #[command(subcommand)]
    pub sub: DaemonSub,
}

#[derive(Debug, Subcommand)]
pub enum DaemonSub {
    /// Start `fileshared` (background by default, or `--foreground`).
    Start {
        #[arg(long)]
        foreground: bool,
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Stop the running `fileshared` daemon via IPC `shutdown`.
    Stop,
    /// Check whether `fileshared` is running.
    Status,
}

#[derive(Debug, Args)]
pub struct ConfigCmd {
    #[command(subcommand)]
    pub sub: ConfigSub,
}

#[derive(Debug, Subcommand)]
pub enum ConfigSub {
    Get { key: Option<String> },
    Set { key: String, value: String },
}

#[derive(Debug, Args)]
pub struct ModuleCmd {
    #[command(subcommand)]
    pub sub: Option<ModuleSub>,
}

#[derive(Debug, Subcommand)]
pub enum ModuleSub {
    /// The modules, built in and installed: whom they reach and what they do.
    List,
    /// All there is to know about one: its type, what it can do, which version
    /// of the interface it's made for, what it's allowed.
    Show { id: String },
    /// The interface between FileShare and its modules: every function, type,
    /// capability and permission.
    Interface,
    /// Install or update one: a GitHub project (`owner/name`), an https://
    /// link to a package, or a package file.
    Install {
        from: String,
        /// Don't ask first.
        #[arg(long, short)]
        yes: bool,
    },
    /// Look for a newer version of one that came from the internet, or of
    /// all. It's installed if it wants no more than the one that's here.
    Update { id: Option<String> },
    /// Remove a module, its settings and its helper.
    Remove {
        id: String,
        /// Leave its helper on this computer.
        #[arg(long)]
        leave_helper: bool,
    },
    /// Let a module do whatever a module can, also what newer versions of it
    /// want, or only what it was allowed.
    Trust {
        id: String,
        on: Switch,
        /// Don't ask first.
        #[arg(long, short)]
        yes: bool,
    },
    /// Which folders a module may use, if it asks for any. This replaces the
    /// ones it had.
    Folders { id: String, folders: Vec<PathBuf> },
    /// Whether a module that changes files does so with all you send and
    /// receive, or only when it's picked (`fsh send --with`).
    Always { id: String, on: Switch },
    /// Set up a module's helper, the part of it that runs outside FileShare
    /// as administrator, or remove it.
    Helper { id: String, on: Switch },
    /// Do one of the things a module offers, as `list` shows them.
    Use {
        id: String,
        action: String,
        /// `on` or `off` for a switch, or the text it needs (asked for if
        /// it's missing).
        value: Option<String>,
    },
    /// Call one of a module's own methods, which it documents itself.
    Call {
        id: String,
        method: String,
        /// What it takes, as JSON.
        params: Option<serde_json::Value>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Switch {
    On,
    Off,
}

/// Why it isn't done, and what to end with.
struct Undone {
    code: u8,
    /// Nothing, if that has been said.
    why: String,
}

impl<S: Into<String>> From<S> for Undone {
    fn from(why: S) -> Self {
        let why = why.into();
        Self { code: 1, why }
    }
}

/// The user changed their mind.
const DECLINED: Undone = Undone {
    code: 1,
    why: String::new(),
};
/// Ctrl-C, as the shell has it.
const STOPPED: Undone = Undone {
    code: 130,
    why: String::new(),
};
/// As `systemctl status` has it.
const NOT_RUNNING: Undone = Undone {
    code: 3,
    why: String::new(),
};

pub async fn run(cli: Cli) -> ExitCode {
    // `fsh ls | head` ends quietly once nobody reads on.
    #[cfg(unix)]
    // SAFETY: restores the default action; no handler of ours is involved.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    let json_mode = cli.json;
    match execute(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(Undone { code, why }) => {
            if why.is_empty() {
            } else if json_mode {
                eprintln!("{}", serde_json::json!({ "error": why }));
            } else {
                eprintln!("error: {why}");
            }
            code.into()
        }
    }
}

async fn execute(cli: Cli) -> Result<(), Undone> {
    if let Command::Daemon(d) = cli.command {
        return handle_daemon(
            d,
            cli.json,
            cli.socket.as_deref(),
            cli.state_dir.as_deref(),
            cli.download_dir.as_deref(),
        )
        .await;
    }

    let session = connect_or_embedded(
        cli.socket.as_deref(),
        cli.state_dir.clone(),
        cli.download_dir.clone(),
        cli.one_shot,
    )
    .await
    .map_err(|e| e.to_string())?;

    let b = session.backend.clone();
    let res = match cli.command {
        Command::Status => {
            let st = b.status().await.map_err(|e| e.to_string())?;
            if cli.json {
                print_json(&status_to_json(&st))?;
            } else {
                print!("{}", format_status(&st));
            }
            Ok(())
        }
        Command::Ls => {
            let list = b.transfers_list().await.map_err(|e| e.to_string())?;
            if cli.json {
                let mapped: Vec<_> = list.iter().map(transfer_to_json).collect();
                print_json(&mapped)?;
            } else if list.is_empty() {
                println!("No transfers.");
            } else {
                for t in &list {
                    println!("{}", format_transfer_row(t));
                }
            }
            Ok(())
        }
        Command::Show { id } => {
            let tid = parse_transfer_id(&id)?;
            let t = b.transfers_get(tid).await.map_err(|e| e.to_string())?;
            if cli.json {
                print_json(&transfer_to_json(&t))?;
            } else {
                print!("{}", format_full_offer(&t, None, None));
            }
            Ok(())
        }
        Command::Send {
            paths,
            to,
            message,
            from,
            with,
            without,
            no_wait,
        } => {
            let p = SendParams {
                to: to.clone(),
                paths: resolve_abs_paths(&paths)?,
                message,
                from_identity: from,
                modules: picked(&*b, with, without).await?,
                share: None,
            };
            if let Some(g) = group_called(&*b, &to).await? {
                let how = (!no_wait, session.embedded, cli.json);
                return send_to_group(b.clone(), SendParams { to: g.to, ..p }, how).await;
            }
            let tid = b.send_as(p).await.map_err(|e| e.to_string())?;
            if !cli.json {
                // Someone may be reached another way than by the one named.
                if let Ok(t) = b.transfers_get(tid).await {
                    let by = &t.peer_fingerprint;
                    if *by != to {
                        println!("To {} ({by})", t.peer_name.as_deref().unwrap_or(&to));
                    }
                }
            }
            let wait_for_done = !no_wait;
            if !wait_for_done && session.embedded {
                // Without a daemon nothing runs after we exit: hash the
                // files now, so the offer is saved and goes out later.
                wait_prepared(&MultiProgress::new(), b.clone(), tid, cli.json).await?;
            }
            if !wait_for_done {
                if cli.json {
                    print_json(&serde_json::json!({ "id": tid.to_string() }))?;
                } else {
                    println!("Transfer created: {tid}");
                }
                Ok(())
            } else {
                wait_one_shot_transfer(b.clone(), tid, cli.json, !session.embedded).await
            }
        }
        Command::Receive { code, dir, ttl } => {
            handle_receive(
                b.clone(),
                code,
                dir,
                ttl,
                cli.yes,
                cli.json,
                !session.embedded,
            )
            .await
        }
        Command::Accept { id, only, to } => {
            let tid = parse_transfer_id(&id)?;
            let summary = b.transfers_get(tid).await.map_err(|e| e.to_string())?;

            if !cli.json {
                print!(
                    "{}",
                    format_full_offer(&summary, only.as_deref(), to.as_deref())
                );
            }
            if !cli.yes {
                if cli.json {
                    return Err(
                        "interactive confirmation required before accepting (re-run with --yes)"
                            .into(),
                    );
                }
                if !prompt_confirm("Accept this transfer? [y/N] ").await? {
                    println!("Aborted.");
                    return Err(DECLINED);
                }
            }

            let abs_dest = to.map(absolutize_path).transpose()?;
            b.accept(tid, only, abs_dest)
                .await
                .map_err(|e| e.to_string())?;

            if session.embedded {
                wait_one_shot_transfer(b.clone(), tid, cli.json, !session.embedded).await?;
            } else if cli.json {
                let updated = b.transfers_get(tid).await.map_err(|e| e.to_string())?;
                print_json(&transfer_to_json(&updated))?;
            } else {
                println!("Accepted {tid}.");
            }
            Ok(())
        }
        Command::Reject { id, reason } => {
            let tid = parse_transfer_id(&id)?;
            b.reject(tid, reason).await.map_err(|e| e.to_string())?;
            print_ok(
                cli.json,
                &serde_json::json!({ "ok": true, "id": tid.to_string() }),
                &format!("Rejected {tid}."),
            )
        }
        Command::Pause { id } => {
            let tid = parse_transfer_id(&id)?;
            b.pause(tid).await.map_err(|e| e.to_string())?;
            print_ok(
                cli.json,
                &serde_json::json!({ "ok": true, "id": tid.to_string() }),
                &format!("Paused {tid}."),
            )
        }
        Command::Resume { id, no_wait } => {
            let tid = parse_transfer_id(&id)?;
            b.resume(tid).await.map_err(|e| e.to_string())?;
            if session.embedded && !no_wait {
                wait_one_shot_transfer(b.clone(), tid, cli.json, !session.embedded).await
            } else {
                print_ok(
                    cli.json,
                    &serde_json::json!({ "ok": true, "id": tid.to_string() }),
                    &format!("Resumed {tid}."),
                )
            }
        }
        Command::Cancel { id, reason } => {
            let tid = parse_transfer_id(&id)?;
            b.cancel(tid, reason).await.map_err(|e| e.to_string())?;
            print_ok(
                cli.json,
                &serde_json::json!({ "ok": true, "id": tid.to_string() }),
                &format!("Cancelled {tid}."),
            )
        }
        Command::Retry { id } => {
            let tid = parse_transfer_id(&id)?;
            b.retry(tid).await.map_err(|e| e.to_string())?;
            print_ok(
                cli.json,
                &serde_json::json!({ "ok": true, "id": tid.to_string() }),
                &format!("Retrying {tid}."),
            )
        }
        Command::Limit { id, rate } => {
            let tid = parse_transfer_id(&id)?;
            let limit = crate::format::parse_rate(&rate)?;
            b.transfers_set_limit(tid, limit)
                .await
                .map_err(|e| e.to_string())?;
            print_ok(
                cli.json,
                &serde_json::json!({ "ok": true, "id": tid.to_string(), "limit": limit }),
                &format!(
                    "Speed limit for {tid}: {}.",
                    crate::format::human_rate(limit)
                ),
            )
        }
        Command::Priority {
            id,
            priority,
            files,
        } => {
            let tid = parse_transfer_id(&id)?;
            let prio: fileshare_core::store::FilePriority = serde_json::from_value(
                serde_json::json!(priority.to_lowercase()),
            )
            .map_err(|_| format!("unknown priority {priority:?}: use high, normal, low or skip"))?;
            let t = b.transfers_get(tid).await.map_err(|e| e.to_string())?;
            let indices = pick_files(&t, &files)?;
            b.transfers_set_priority(tid, indices.clone(), prio)
                .await
                .map_err(|e| e.to_string())?;
            print_ok(
                cli.json,
                &serde_json::json!({ "ok": true, "id": tid.to_string(), "files": indices, "priority": prio }),
                &format!(
                    "Set {} file(s) of {tid} to {}.",
                    indices.len(),
                    priority.to_lowercase()
                ),
            )
        }
        Command::UseMetered { id, no } => {
            let tid = parse_transfer_id(&id)?;
            b.transfers_allow_metered(tid, !no)
                .await
                .map_err(|e| e.to_string())?;
            let msg = if no {
                format!("{tid} will wait for an unmetered network again.")
            } else {
                format!("{tid} may now use metered networks (mobile data).")
            };
            print_ok(
                cli.json,
                &serde_json::json!({ "ok": true, "id": tid.to_string(), "allow": !no }),
                &msg,
            )
        }
        Command::Limits {
            up,
            down,
            pause_on_metered,
        } => {
            if let Some(up) = up {
                let v = crate::format::parse_rate(&up)?;
                b.config_set("node.upload_limit".into(), serde_json::json!(v))
                    .await
                    .map_err(|e| e.to_string())?;
            }
            if let Some(down) = down {
                let v = crate::format::parse_rate(&down)?;
                b.config_set("node.download_limit".into(), serde_json::json!(v))
                    .await
                    .map_err(|e| e.to_string())?;
            }
            if let Some(p) = pause_on_metered {
                let on = match p.to_lowercase().as_str() {
                    "on" | "yes" | "true" => true,
                    "off" | "no" | "false" => false,
                    _ => {
                        return Err(format!("--pause-on-metered takes on or off, not {p:?}").into())
                    }
                };
                b.config_set("node.pause_on_metered".into(), serde_json::json!(on))
                    .await
                    .map_err(|e| e.to_string())?;
            }
            let st = b.status().await.map_err(|e| e.to_string())?;
            print_ok(
                cli.json,
                &serde_json::json!({ "limits": st.limits, "metered": st.metered, "pause_on_metered": st.pause_on_metered }),
                &format!(
                    "Upload:   {}\nDownload: {}\nNetwork:  {}{}",
                    crate::format::human_rate(st.limits.upload),
                    crate::format::human_rate(st.limits.download),
                    if st.metered { "metered" } else { "not metered" },
                    if st.pause_on_metered {
                        " (transfers wait on metered networks)"
                    } else {
                        ""
                    },
                ),
            )
        }
        Command::Activity { seconds, watch } => {
            loop {
                let snap = b.activity(seconds).await.map_err(|e| e.to_string())?;
                if cli.json {
                    print_json(&serde_json::to_value(&snap).map_err(|e| e.to_string())?)?;
                    return Ok(());
                }
                let text = crate::format::format_activity(&snap);
                if !watch {
                    print!("{text}");
                    return Ok(());
                }
                // Redraw in place.
                print!("\x1b[2J\x1b[H{text}\n(Ctrl-C to stop)\n");
                use std::io::Write as _;
                let _ = std::io::stdout().flush();
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => return Ok(()),
                    _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                }
            }
        }
        Command::Rm { id } => {
            let tid = parse_transfer_id(&id)?;
            b.remove(tid).await.map_err(|e| e.to_string())?;
            print_ok(
                cli.json,
                &serde_json::json!({ "ok": true, "id": tid.to_string() }),
                &format!("Removed {tid}."),
            )
        }
        Command::Peers(cmd) => handle_peers(b.clone(), cmd, cli.json).await,
        Command::Groups(cmd) => handle_groups(b.clone(), cmd, cli.json).await,
        Command::Trust {
            peer,
            auto_accept,
            no_auto_accept,
            dir,
            name,
            unverify,
        } => {
            let peer_id = parse_peer_id(&peer)?;
            let auto = if auto_accept {
                Some(true)
            } else if no_auto_accept {
                Some(false)
            } else {
                None
            };
            let dest_dir = match dir {
                Some(d) => Some(Some(absolutize_path(d)?)),
                None => None,
            };
            b.peers_update(PeersUpdateParams {
                peer: peer_id,
                name,
                verified: Some(!unverify),
                auto_accept: auto,
                dest_dir,
                preferred_identity: None,
                limits: None,
                asks: None,
            })
            .await
            .map_err(|e| e.to_string())?;
            print_ok(
                cli.json,
                &serde_json::json!({ "ok": true, "peer": peer_id.to_string(), "verified": !unverify }),
                &format!(
                    "Updated trust for {} (verified={}).",
                    peer_id.fingerprint(),
                    !unverify
                ),
            )
        }
        Command::Code(cmd) => handle_code(b.clone(), cmd, cli.json).await,
        Command::Qr(cmd) => handle_qr(b.clone(), cmd, cli.json).await,
        Command::Watch { id } => {
            let filter_id = id.as_deref().map(parse_transfer_id).transpose()?;
            handle_watch(b.clone(), filter_id, cli.json).await
        }
        Command::Config(cmd) => handle_config(b.clone(), cmd, cli.json).await,
        Command::Relay(cmd) => Ok(crate::relay::handle_relay(b.clone(), cmd, cli.json).await?),
        Command::Module(cmd) => handle_module(b.clone(), cmd, cli.json).await,
        Command::Id(cmd) => handle_id(b.clone(), cmd, cli.json).await,
        Command::Daemon(_) => unreachable!(),
    };

    session.finish().await;
    res
}

/// What a module's action asks for, if it needs text.
fn needs_text(modules: &serde_json::Value, id: &str, action: &str) -> Option<String> {
    let named = |list: &serde_json::Value, id: &str| {
        let list = list.as_array()?;
        list.iter().find(|x| x["id"] == id).cloned()
    };
    let action = named(&named(modules, id)?["view"]["actions"], action)?;
    let hint = action["input"]["hint"].as_str()?;
    Some(if hint.is_empty() { "Text" } else { hint }.to_string())
}

/// The modules that change what's sent: those that always do, with and
/// without some.
async fn picked(
    b: &dyn Backend,
    with: Vec<String>,
    without: Vec<String>,
) -> Result<Option<Vec<String>>, String> {
    if with.is_empty() && without.is_empty() {
        return Ok(None);
    }
    let all = b.call_ext("module.list", serde_json::Value::Null).await;
    let all = all.map_err(|e| e.to_string())?;
    let changes = |m: &&serde_json::Value| {
        let can = m["capabilities"].as_array().into_iter().flatten();
        let mut can = can.filter_map(|c| c.as_str());
        !m["always"].is_null() && can.any(|c| ["prepare", "pack"].contains(&c))
    };
    let all = all.as_array().into_iter().flatten().filter(changes);
    let all: Vec<_> = all
        .filter_map(|m| Some((m["id"].as_str()?, m["always"] == true)))
        .collect();
    if let Some(no) = with
        .iter()
        .chain(&without)
        .find(|id| !all.iter().any(|m| m.0 == **id))
    {
        return Err(format!(
            "There's no module {no:?} that changes what's sent."
        ));
    }
    let picked = |(id, always): &(&str, bool)| {
        let named = |list: &[String]| list.iter().any(|x| x == id);
        (*always || named(&with)) && !named(&without)
    };
    let picked = all.iter().filter(|m| picked(m));
    Ok(Some(picked.map(|(id, _)| id.to_string()).collect()))
}

/// Wait until a module's helper is set up, or gone with the module.
async fn helper_done(b: &dyn Backend, id: &str) -> Result<(), Undone> {
    println!("Your computer asks for your password.");
    loop {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let all = b.call_ext("module.list", serde_json::Value::Null).await;
        let all = all.map_err(|e| e.to_string())?;
        let module = all.as_array().into_iter().flatten().find(|m| m["id"] == id);
        let Some(helper) = module.map(|m| &m["helper"]) else {
            return Ok(());
        };
        if helper["busy"] != true {
            return match helper["note"].as_str() {
                Some(note) => Err(note.to_string().into()),
                None => Ok(()),
            };
        }
    }
}

/// What the user is asked before a package is installed.
fn print_offer(offer: &serde_json::Value) {
    let text = |k: &str| offer[k].as_str().unwrap_or("");
    println!("{} {}", text("name"), text("version"));
    for line in ["description", "homepage", "from"].map(text) {
        if !line.is_empty() {
            println!("  {line}");
        }
    }
    if let Some(old) = offer["installed"].as_str() {
        println!("  Replaces version {old}.");
    }
    let asks = offer["asks"].as_array().into_iter().flatten();
    let asks: Vec<_> = asks.filter_map(|a| a.as_str()).collect();
    match (asks.is_empty(), offer["installed"].is_null()) {
        (false, true) => println!("  It wants to:"),
        (false, false) => println!("  This version also wants to:"),
        (true, true) => println!("  It wants nothing but what it's used with."),
        (true, false) => println!("  It may do no more than before."),
    }
    asks.iter().for_each(|a| println!("    - {a}"));
    if let Some(helper) = offer["service"]["says"].as_str().filter(|s| !s.is_empty()) {
        println!("  Its helper, set up only when you say so: {helper}");
    }
}

async fn handle_module(b: Arc<dyn Backend>, cmd: ModuleCmd, json: bool) -> Result<(), Undone> {
    let call = |method: &'static str, params: serde_json::Value| {
        let b = b.clone();
        async move { b.call_ext(method, params).await.map_err(|e| e.to_string()) }
    };
    let nothing = serde_json::Value::Null;
    match cmd.sub.unwrap_or(ModuleSub::List) {
        ModuleSub::List => {
            let v = call("module.list", nothing).await?;
            if json {
                return print_json(&v);
            }
            print!("{}", format_modules(&v));
        }
        ModuleSub::Show { id } => {
            let all = call("module.list", nothing.clone()).await?;
            let module = all
                .as_array()
                .into_iter()
                .flatten()
                .find(|m| m["id"] == *id);
            let module = module.ok_or_else(|| format!("There's no module {id:?}."))?;
            if json {
                return print_json(module);
            }
            let interface = call("module.interface", nothing).await?;
            print!("{}", format_module_details(module, &interface));
        }
        ModuleSub::Interface => {
            let interface = call("module.interface", nothing).await?;
            if json {
                return print_json(&interface);
            }
            print!("{}", format_interface(&interface));
        }
        ModuleSub::Install { from, yes } => {
            // The daemon runs elsewhere.
            let from = std::fs::canonicalize(&from)
                .map(|p| p.display().to_string())
                .unwrap_or(from);
            let offer = call("module.fetch", serde_json::json!({ "from": from })).await?;
            if !json {
                print_offer(&offer);
                let with = offer["with"].as_array().into_iter().flatten();
                for other in with {
                    print!("It needs this one too: ");
                    print_offer(other);
                }
            }
            if !yes && !prompt_confirm("Install it? [y/N] ").await? {
                return Err("not installed".into());
            }
            let token = serde_json::json!({ "token": offer["token"] });
            call("module.install", token).await?;
            if json {
                return print_json(&offer);
            }
            println!("Installed. `fsh module` shows what it does.");
        }
        ModuleSub::Update { id } => {
            let all = call("module.list", nothing).await?;
            let all = all.as_array().into_iter().flatten();
            let named = |m: &&serde_json::Value| match &id {
                Some(id) => m["id"] == **id,
                None => m["from"].is_string(),
            };
            for m in all.filter(named) {
                call("module.update", serde_json::json!({ "id": m["id"] })).await?;
            }
            let all = call("module.list", serde_json::Value::Null).await?;
            if json {
                return print_json(&all);
            }
            print!("{}", format_modules(&all));
        }
        ModuleSub::Remove { id, leave_helper } => {
            let what = serde_json::json!({ "id": id, "leave_helper": leave_helper });
            if call("module.remove", what).await?["removed"] == false {
                helper_done(&*b, &id).await?;
            }
        }
        ModuleSub::Trust { id, on, yes } => {
            let on = on == Switch::On;
            let ask = "It can then see and change all your files, run programs and use your \
                       network, and so can newer versions of it. Trust it fully? [y/N] ";
            if on && !yes && !prompt_confirm(ask).await? {
                return Err("not trusted".into());
            }
            let what = serde_json::json!({ "id": id, "trusted": on });
            call("module.choose", what).await?;
        }
        ModuleSub::Folders { id, folders } => {
            let folders = match folders.is_empty() {
                true => Vec::new(),
                false => resolve_abs_paths(&folders)?,
            };
            let what = serde_json::json!({ "id": id, "folders": folders });
            call("module.choose", what).await?;
        }
        ModuleSub::Always { id, on } => {
            let what = serde_json::json!({ "id": id, "always": on == Switch::On });
            call("module.choose", what).await?;
        }
        ModuleSub::Helper { id, on } => {
            let what = serde_json::json!({ "id": id, "on": on == Switch::On });
            call("module.helper", what).await?;
            helper_done(&*b, &id).await?;
        }
        ModuleSub::Use { id, action, value } => {
            let text = match value {
                Some(v) => Some(v),
                None => {
                    let all = call("module.list", nothing.clone()).await?;
                    match needs_text(&all, &id, &action) {
                        Some(hint) => Some(typed(&format!("{hint}: ")).await?.unwrap_or_default()),
                        None => None,
                    }
                }
            };
            let on = match text.as_deref() {
                Some("on") => Some(true),
                Some("off") => Some(false),
                _ => None,
            };
            let act = serde_json::json!({ "id": id, "action": action, "on": on, "text": text });
            call("module.act", act).await?;
            // What takes a while shows in the module's view until it's done.
            loop {
                let all = call("module.list", serde_json::Value::Null).await?;
                let all = all.as_array().cloned().unwrap_or_default();
                let Some(module) = all.into_iter().find(|p| p["id"] == id.as_str()) else {
                    return Ok(());
                };
                let actions = module["view"]["actions"].as_array();
                let busy = |a: &serde_json::Value| a["id"] == action.as_str() && a["busy"] == true;
                if actions.is_some_and(|all| all.iter().any(busy)) {
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    continue;
                }
                if json {
                    return print_json(&module);
                }
                print!("{}", format_module(&module));
                break;
            }
        }
        ModuleSub::Call { id, method, params } => {
            let ask = serde_json::json!({ "id": id, "method": method, "params": params });
            return print_json(&call("module.call", ask).await?);
        }
    }
    Ok(())
}

/// The one way that `who` means: one itself, or the only one with that name.
fn the_way(all: &[Known], who: &str) -> Result<String, String> {
    let ways = || all.iter().flat_map(|p| &p.ways);
    if ways().any(|w| w.to == who) {
        return Ok(who.into());
    }
    let named = Known::ways_called(all, who).into_iter();
    match named.map(|w| w.to.as_str()).collect::<Vec<_>>()[..] {
        [] => Err(format!("no contact {who:?}; see `fsh peers people`")),
        [one] => Ok(one.into()),
        ref all => Err(format!(
            "{who:?} may be any of {}; say which",
            all.join(", ")
        )),
    }
}

/// None, where there's no such thing: with `--one-shot`.
fn or_none<T>(all: fileshare_ipc::Result<Vec<T>>) -> Result<Vec<T>, String> {
    match all {
        Err(IpcError::Rpc { code, .. }) if code == codes::METHOD_NOT_FOUND => Ok(Vec::new()),
        all => all.map_err(|e| e.to_string()),
    }
}

/// The group `to` means, if that's not what a contact is called.
async fn group_called(b: &dyn Backend, to: &str) -> Result<Option<Group>, String> {
    let known = or_none(Known::all(b).await)?;
    if !Known::called(&known, to).is_empty() {
        return Ok(None);
    }
    let mut all = or_none(Group::all(b).await)?;
    all.retain(|g| !g.asks);
    match the_groups(&all, to)[..] {
        [] => Ok(None),
        _ => the_group(&all, to).cloned().map(Some),
    }
}

fn the_groups<'a>(all: &'a [Group], called: &str) -> Vec<&'a Group> {
    let is = |g: &&Group| g.name == called || g.to == called;
    all.iter().filter(is).collect()
}

/// Several people may each have one with that name.
fn the_group<'a>(all: &'a [Group], called: &str) -> Result<&'a Group, String> {
    match the_groups(all, called)[..] {
        [] => Err(format!("no group {called:?}; see `fsh groups`")),
        [one] => Ok(one),
        ref more => {
            let to: Vec<_> = more.iter().map(|g| g.to.as_str()).collect();
            let to = to.join(", ");
            Err(format!("{called:?} may be any of {to}; say which"))
        }
    }
}

/// The same to everyone in a group: `wait`, unless what's said is enough.
async fn send_to_group(
    b: Arc<dyn Backend>,
    p: SendParams,
    (wait, embedded, json): (bool, bool, bool),
) -> Result<(), Undone> {
    let sent = Group::send(&*b, p).await.map_err(|e| e.to_string())?;
    let missed = Sent::missed(&sent);
    let mut failed = missed.map(|why| {
        eprintln!("{why}");
        Undone::from("")
    });
    let ids: Vec<_> = sent.iter().filter_map(|s| s.id).collect();
    match json && !wait {
        true => print_json(&sent)?,
        false if !json => println!("To {} people.", ids.len()),
        false => {}
    }
    // Whoever's away holds up nobody.
    let bars = &MultiProgress::new();
    let all = ids.into_iter().map(|id| {
        let b = b.clone();
        async move {
            let done = match wait {
                true => wait_among(bars, b, id, json, !embedded).await,
                // Without a daemon nothing runs after we exit.
                false if embedded => wait_prepared(bars, b, id, json).await,
                false => Ok(()),
            };
            done.map_err(|e| {
                if !e.why.is_empty() {
                    bars.suspend(|| eprintln!("{}", e.why));
                }
                Undone {
                    why: String::new(),
                    ..e
                }
            })
        }
    });
    for done in join_all(all).await {
        failed = done.err().or(failed);
    }
    failed.map_or(Ok(()), Err)
}

async fn handle_groups(b: Arc<dyn Backend>, cmd: GroupsCmd, json: bool) -> Result<(), Undone> {
    let say = async |method: &str, params: serde_json::Value| {
        let done = b.call_ext(&format!("groups.{method}"), params).await;
        done.map_err(|e| e.to_string())
    };
    let all = Group::all(&*b).await.map_err(|e| e.to_string())?;
    let the = |called: &str| the_group(&all, called);
    let known = Known::all(&*b).await.map_err(|e| e.to_string())?;
    let everyone = |people: Vec<String>| -> Result<Vec<String>, String> {
        let one = |who: String| {
            let named = known.iter().filter(|p| p.name.as_ref() == Some(&who));
            match named.collect::<Vec<_>>()[..] {
                [one] => Ok(one.in_groups().unwrap_or(&who).to_string()),
                _ => the_way(&known, &who),
            }
        };
        people.into_iter().map(one).collect()
    };
    let ok = serde_json::json!({ "ok": true });
    match cmd.sub.unwrap_or(GroupsSub::List) {
        GroupsSub::List if json => print_json(&all),
        GroupsSub::List => {
            all.iter().for_each(|g| print!("{}", format_group(g)));
            if all.is_empty() {
                println!("No groups. Make one with `fsh groups create <name> <people>`.");
            }
            Ok(())
        }
        GroupsSub::Create { name, people } => {
            let new = serde_json::json!({ "name": name, "people": everyone(people)? });
            let made = say("create", new).await?;
            print_ok(
                json,
                &made,
                &format!("{name}: everyone in it is asked now."),
            )
        }
        GroupsSub::Add { group, people } => {
            let add = serde_json::json!({ "group": the(&group)?.to, "add": everyone(people)? });
            say("change", add).await?;
            print_ok(json, &ok, &format!("They're asked to join {group} now."))
        }
        GroupsSub::Remove { group, people } => {
            let g = the(&group)?;
            // Some may not be contacts any more.
            let one = |who: &String| {
                let mut them = g.people.iter();
                let they = them.find(|p| p.to == *who || p.name.as_ref() == Some(who));
                they.map(|p| p.to.clone())
                    .ok_or_else(|| format!("{who:?} isn't in {group}"))
            };
            let remove: Result<Vec<_>, _> = people.iter().map(one).collect();
            say(
                "change",
                serde_json::json!({ "group": g.to, "remove": remove? }),
            )
            .await?;
            print_ok(json, &ok, &format!("They aren't in {group} any more."))
        }
        GroupsSub::Rename { group, name } => {
            let new = serde_json::json!({ "group": the(&group)?.to, "name": name });
            say("change", new).await?;
            print_ok(json, &ok, &format!("{group} is {name} now."))
        }
        GroupsSub::Join { group } => {
            let yes = serde_json::json!({ "group": the(&group)?.to, "yes": true });
            say("answer", yes).await?;
            print_ok(json, &ok, &format!("You're in {group}."))
        }
        GroupsSub::Leave { group } => {
            let g = the(&group)?;
            say("leave", serde_json::json!({ "group": g.to })).await?;
            let what = match g.owner {
                Some(_) => format!("You aren't in {group}."),
                None => format!("{group} is gone, for everyone."),
            };
            print_ok(json, &ok, &what)
        }
    }
}

async fn handle_peers(b: Arc<dyn Backend>, cmd: PeersCmd, json: bool) -> Result<(), Undone> {
    let say = async |method: &str, params: serde_json::Value| {
        let done = b.call_ext(method, params).await;
        done.map(drop).map_err(|e| e.to_string())
    };
    let everyone = async || Known::all(&*b).await.map_err(|e| e.to_string());
    match cmd.sub.unwrap_or(PeersSub::List) {
        PeersSub::People => {
            let all = everyone().await?;
            if json {
                return print_json(&all);
            }
            all.iter().for_each(|p| println!("{}", format_person(p)));
            Ok(())
        }
        PeersSub::Join { ways } => {
            let all = everyone().await?;
            let ways: Result<Vec<_>, _> = ways.iter().map(|w| the_way(&all, w)).collect();
            let ways = ways?;
            say("people.join", serde_json::json!({ "ways": ways })).await?;
            let done = serde_json::json!({ "ok": true, "ways": ways });
            print_ok(
                json,
                &done,
                &format!("One person, reached through {}.", ways[0]),
            )
        }
        PeersSub::Split { way } => {
            let way = the_way(&everyone().await?, &way)?;
            say("people.split", serde_json::json!({ "way": way })).await?;
            let done = serde_json::json!({ "ok": true, "way": way });
            print_ok(json, &done, &format!("{way} is a person of its own."))
        }
        PeersSub::Accept { who, on } => {
            let way = the_way(&everyone().await?, &who)?;
            let accept = serde_json::json!({ "way": way, "accept": on });
            say("people.accept", accept).await?;
            let done = serde_json::json!({ "ok": true, "way": way, "accept": on });
            let how = if on {
                "accepted without asking"
            } else {
                "asked about"
            };
            print_ok(json, &done, &format!("Files from {who} are {how}."))
        }
        PeersSub::Block { peer } => {
            let peer = parse_peer_id(&peer)?;
            let done = b.peers_block(peer, true).await;
            done.map_err(|e| e.to_string())?;
            let done = serde_json::json!({ "ok": true, "peer": peer, "blocked": true });
            print_ok(json, &done, &format!("Blocked {peer}."))
        }
        PeersSub::Unblock { peer } => {
            let peer = parse_peer_id(&peer)?;
            let done = b.peers_block(peer, false).await;
            done.map_err(|e| e.to_string())?;
            let done = serde_json::json!({ "ok": true, "peer": peer, "blocked": false });
            print_ok(json, &done, &format!("{peer} isn't blocked any more."))
        }
        PeersSub::Remove { peer } => {
            let peer = parse_peer_id(&peer)?;
            b.peers_remove(peer).await.map_err(|e| e.to_string())?;
            let done = serde_json::json!({ "ok": true, "peer": peer, "removed": true });
            print_ok(json, &done, &format!("Removed {peer}."))
        }
        PeersSub::List => {
            let list = Known::devices(&*b).await.map_err(|e| e.to_string())?;
            if json {
                let mapped: Vec<_> = list.iter().map(peer_entry_to_json).collect();
                print_json(&mapped)?;
            } else {
                print!("{}", format_peers(&list));
            }
            Ok(())
        }
        PeersSub::Nearby => {
            let list = b.peers_nearby().await.map_err(|e| e.to_string())?;
            if json {
                let mapped: Vec<_> = list.iter().map(peer_record_to_json).collect();
                print_json(&mapped)?;
            } else {
                print!("{}", format_nearby(&list));
            }
            Ok(())
        }
        PeersSub::Add {
            peer,
            addresses,
            name,
        } => {
            let peer_id = parse_peer_id(&peer)?;
            let parsed_addrs: Vec<Address> = addresses
                .into_iter()
                .map(|a| Address::new(a).map_err(|e| e.to_string()))
                .collect::<Result<_, _>>()?;
            b.peers_add(peer_id, parsed_addrs, name)
                .await
                .map_err(|e| e.to_string())?;
            print_ok(
                json,
                &serde_json::json!({ "ok": true, "peer": peer_id.to_string() }),
                &format!("Added peer {peer_id}."),
            )
        }
        PeersSub::Update {
            peer,
            name,
            verified,
            auto_accept,
            dest_dir,
            identity,
            upload_limit,
            download_limit,
        } => {
            let peer_id = parse_peer_id(&peer)?;
            // Only the direction given changes; the other keeps its limit.
            let limits = if upload_limit.is_some() || download_limit.is_some() {
                let current = b
                    .peers_list()
                    .await
                    .map_err(|e| e.to_string())?
                    .into_iter()
                    .find(|p| p.peer == Some(peer_id))
                    .map(|p| p.limits)
                    .unwrap_or_default();
                Some(fileshare_core::store::RateLimits {
                    upload: match upload_limit {
                        Some(r) => crate::format::parse_rate(&r)?,
                        None => current.upload,
                    },
                    download: match download_limit {
                        Some(r) => crate::format::parse_rate(&r)?,
                        None => current.download,
                    },
                })
            } else {
                None
            };
            let dest_dir = match dest_dir {
                Some(d) => Some(Some(absolutize_path(d)?)),
                None => None,
            };
            let preferred_identity = identity.map(|s| {
                let t = s.trim().to_string();
                if t.is_empty() {
                    None
                } else {
                    Some(t)
                }
            });
            b.peers_update(PeersUpdateParams {
                peer: peer_id,
                name,
                verified,
                auto_accept,
                dest_dir,
                preferred_identity,
                limits,
                asks: None,
            })
            .await
            .map_err(|e| e.to_string())?;
            print_ok(
                json,
                &serde_json::json!({ "ok": true, "peer": peer_id.to_string() }),
                &format!("Updated peer {peer_id}."),
            )
        }
    }
}

/// File indices from `fsh show` numbers or path endings; none means all.
fn pick_files(t: &TransferSummary, wanted: &[String]) -> Result<Vec<u32>, String> {
    if wanted.is_empty() {
        return Ok(t.files.iter().map(|f| f.index).collect());
    }
    let mut out = Vec::new();
    for w in wanted {
        if let Ok(i) = w.parse::<u32>() {
            if t.files.iter().any(|f| f.index == i) {
                out.push(i);
                continue;
            }
        }
        let hits: Vec<u32> = t
            .files
            .iter()
            .filter(|f| f.path.ends_with(w.as_str()))
            .map(|f| f.index)
            .collect();
        match hits.len() {
            0 => {
                return Err(format!(
                    "no file in {} matches {w:?} (see `fsh show {}`)",
                    t.id, t.id
                ))
            }
            1 => out.push(hits[0]),
            n => {
                return Err(format!(
                    "{w:?} matches {n} files; use the numbers from `fsh show {}`",
                    t.id
                ))
            }
        }
    }
    Ok(out)
}

async fn handle_id(b: Arc<dyn Backend>, cmd: IdCmd, json: bool) -> Result<(), Undone> {
    match cmd.sub.unwrap_or(IdSub::List) {
        IdSub::List => {
            let res = b
                .call_ext("identities.list", serde_json::json!({}))
                .await
                .map_err(|e| e.to_string())?;
            if json {
                print_json(&res)?;
            } else {
                let def = res["default"].as_str().unwrap_or("default");
                for r in res["identities"].as_array().cloned().unwrap_or_default() {
                    let slug = r["slug"].as_str().unwrap_or("?");
                    let star = if slug == def { "*" } else { " " };
                    println!(
                        "{star} {:<16} {} [{}] {}",
                        slug,
                        r["label"].as_str().unwrap_or(""),
                        r["fingerprint"].as_str().unwrap_or(""),
                        r["peer_id"].as_str().unwrap_or(""),
                    );
                }
            }
            Ok(())
        }
        IdSub::Create { label, slug } => {
            let res = b
                .call_ext(
                    "identities.create",
                    serde_json::json!({ "label": label, "slug": slug }),
                )
                .await
                .map_err(|e| e.to_string())?;
            if json {
                print_json(&res)?;
            } else {
                println!(
                    "Created identity {} ({}) [{}]",
                    res["slug"].as_str().unwrap_or("?"),
                    res["label"].as_str().unwrap_or(""),
                    res["fingerprint"].as_str().unwrap_or(""),
                );
            }
            Ok(())
        }
        IdSub::Rename { slug, label } => {
            let res = b
                .call_ext(
                    "identities.rename",
                    serde_json::json!({ "slug": slug, "label": label }),
                )
                .await
                .map_err(|e| e.to_string())?;
            print_ok(json, &res, &format!("Renamed identity {slug}."))
        }
        IdSub::Delete { slug } => {
            let res = b
                .call_ext("identities.delete", serde_json::json!({ "slug": slug }))
                .await
                .map_err(|e| e.to_string())?;
            print_ok(json, &res, &format!("Deleted identity {slug}."))
        }
        IdSub::Default { slug } => {
            let res = b
                .call_ext(
                    "identities.set_default",
                    serde_json::json!({ "slug": slug }),
                )
                .await
                .map_err(|e| e.to_string())?;
            print_ok(
                json,
                &res,
                &format!("{slug} is the default once FileShare starts again."),
            )
        }
    }
}

async fn handle_code(b: Arc<dyn Backend>, cmd: CodeCmd, json: bool) -> Result<(), Undone> {
    match cmd.sub.unwrap_or(CodeSub::Create { ttl: None }) {
        CodeSub::Create { ttl } => {
            let res = b.code_create(ttl).await.map_err(|e| e.to_string())?;
            if json {
                print_json(&res)?;
            } else {
                println!("Transfer code: {}", res.code);
                println!("QR URI:        {}", res.qr_uri);
                if let Ok(art) = render_qr_unicode(&res.qr_uri) {
                    println!("\n{art}");
                }
            }
            Ok(())
        }
        CodeSub::Pair { code } => {
            let is_link = parse_qr_uri(&code).is_ok();
            let peer = b.code_pair(code).await.map_err(|e| e.to_string())?;
            let print = peer.fingerprint();
            print_ok(
                json,
                &serde_json::json!({ "peer": peer.to_string() }),
                &match is_link {
                    true => format!(
                        "Added peer {peer} ({print}). It isn't verified: anyone may have made that link."
                    ),
                    false => format!("Paired and verified peer {peer} ({print})."),
                },
            )
        }
    }
}

async fn handle_qr(b: Arc<dyn Backend>, cmd: QrCmd, json: bool) -> Result<(), Undone> {
    match cmd.sub.unwrap_or(QrSub::Mine) {
        QrSub::Mine => {
            let uri = b.qr_mine().await.map_err(|e| e.to_string())?;
            if json {
                print_json(&serde_json::json!({ "uri": uri }))?;
            } else {
                let art = render_qr_unicode(&uri)?;
                println!("{art}");
                println!("{uri}");
            }
            Ok(())
        }
        QrSub::Import { uri } => {
            // Whatever way it came here, someone may have put another in its place.
            let link = serde_json::json!({ "uri": uri });
            let added = b
                .call_ext(fileshare_ipc::protocol::methods::LINK_OPEN, link)
                .await;
            let added = added.map_err(|e| e.to_string())?;
            print_ok(
                json,
                &added,
                &format!(
                    "Added {}. If that's the ID their device shows, tell FileShare so with `fsh trust <ID>`.",
                    added["peer"].as_str().unwrap_or_default()
                ),
            )
        }
    }
}

async fn handle_config(b: Arc<dyn Backend>, cmd: ConfigCmd, json: bool) -> Result<(), Undone> {
    match cmd.sub {
        ConfigSub::Get { key } => {
            let val = b.config_get(key).await.map_err(|e| e.to_string())?;
            if json {
                print_json(&val)?;
            } else {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&val).map_err(|e| e.to_string())?
                );
            }
            Ok(())
        }
        ConfigSub::Set { key, value } => {
            let parsed_val: serde_json::Value =
                serde_json::from_str(&value).unwrap_or_else(|_| value.clone().into());
            // A name may look like a number.
            let val = match b.config_set(key.clone(), parsed_val.clone()).await {
                Err(e)
                    if e.to_rpc_code_and_message().0 == codes::INVALID_PARAMS
                        && !parsed_val.is_string() =>
                {
                    b.config_set(key, value.into()).await
                }
                val => val,
            };
            let val = val.map_err(|e| e.to_string())?;
            if json {
                print_json(&val)?;
            } else {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&val).map_err(|e| e.to_string())?
                );
                if b.status().await.is_ok_and(|s| s.restart) {
                    eprintln!("Some settings only count once FileShare was started again.");
                }
            }
            Ok(())
        }
    }
}

async fn handle_receive(
    b: Arc<dyn Backend>,
    with_code: bool,
    dir: Option<PathBuf>,
    ttl: u64,
    yes: bool,
    json: bool,
    detach: bool,
) -> Result<(), Undone> {
    let mut ev_rx = b.subscribe().await.map_err(|e| e.to_string())?;
    let mut code = None;
    if with_code {
        let res = b.code_create(Some(ttl)).await.map_err(|e| e.to_string())?;
        if json {
            print_json(&res)?;
        } else {
            println!("Share this transfer code with the sender: {}", res.code);
            println!("QR URI: {}", res.qr_uri);
            if let Ok(art) = render_qr_unicode(&res.qr_uri) {
                println!("\n{art}");
            }
        }
        code = Some(res.code);
    } else if !json {
        let st = b.status().await.map_err(|e| e.to_string())?;
        println!(
            "Waiting for incoming offer on {} ({})...",
            st.peer_id, st.fingerprint
        );
    }

    let abs_dest = dir.map(absolutize_path).transpose()?;

    // With a code it's for whoever used it, not for others who offer something.
    let mut from = None;
    let list = async || b.transfers_list().await.map_err(|e| e.to_string());
    let mut known: Vec<TransferSummary> = list().await?;
    let before: HashSet<TransferId> = known.iter().map(|t| t.id).collect();
    let mut stop = pin!(tokio::signal::ctrl_c());
    let offer = 'offer: loop {
        for t in std::mem::take(&mut known) {
            if t.role != Role::Receiver || code.is_some() && from != Some(t.peer) {
                continue;
            }
            if t.status == Status::AwaitingDecision {
                break 'offer t;
            }
            // Nobody's asked about it.
            let runs = matches!(
                t.status,
                Status::Active | Status::PartDone | Status::Completed
            );
            if runs && !before.contains(&t.id) {
                if !json {
                    let into = t.dest_dir.as_deref().map(|d| d.display().to_string());
                    let into = into.map_or(String::new(), |d| format!(" into {d}"));
                    println!("{} is taken without asking{into}.", t.id);
                }
                return wait_one_shot_transfer(b, t.id, json, detach).await;
            }
        }
        tokio::select! {
            biased;
            _ = &mut stop => {
                if !json {
                    println!("\nInterrupted.");
                }
                return Err(STOPPED);
            }
            ev = Event::next(&mut ev_rx) => match ev {
                Some(Event::OfferReceived { transfer } | Event::TransferUpdated { transfer }) => {
                    known = vec![transfer];
                }
                Some(Event::CodeUsed { nameplate, peer })
                    if code.as_ref().is_some_and(|c| c.starts_with(&nameplate)) =>
                {
                    from = Some(peer);
                    known = list().await?;
                }
                // It may have come while the service was restarted.
                Some(Event::Missed) => known = list().await?,
                Some(_) => {}
                None => return Err("event stream closed".into()),
            }
        }
    };

    if !json {
        let offer = b.whole(offer.clone()).await.map_err(|e| e.to_string())?;
        print!("{}", format_full_offer(&offer, None, abs_dest.as_deref()));
    }
    let accepted = if yes {
        true
    } else if json {
        return Err("confirmation required before accepting (pass --yes)".into());
    } else {
        prompt_confirm("Accept this transfer? [y/N] ").await?
    };

    if !accepted {
        b.reject(offer.id, Some("rejected by user".into()))
            .await
            .map_err(|e| e.to_string())?;
        if !json {
            println!("Rejected {}.", offer.id);
        }
        return Err(DECLINED);
    }

    b.accept(offer.id, None, abs_dest)
        .await
        .map_err(|e| e.to_string())?;
    wait_one_shot_transfer(b, offer.id, json, detach).await
}

/// The service is gone, or back.
async fn connection_changes(up: &mut Option<tokio::sync::watch::Receiver<bool>>) {
    let changed = match up {
        Some(up) => up.changed().await.is_ok(),
        None => false,
    };
    if !changed {
        std::future::pending().await
    }
}

/// How long to wait for a service that's gone.
const GIVE_UP: Duration = Duration::from_secs(60);

/// Follow a transfer until it reaches a terminal state. With a daemon
/// (`detach`), Ctrl-C only stops watching and the transfer continues in the
/// background; in one-shot mode Ctrl-C pauses it so progress is kept.
async fn wait_one_shot_transfer(
    b: Arc<dyn Backend>,
    id: TransferId,
    json: bool,
    detach: bool,
) -> Result<(), Undone> {
    wait_among(&MultiProgress::new(), b, id, json, detach).await
}

/// The same with its bar among others.
async fn wait_among(
    bars: &MultiProgress,
    b: Arc<dyn Backend>,
    id: TransferId,
    json: bool,
    detach: bool,
) -> Result<(), Undone> {
    let say = |what: String| bars.suspend(|| println!("{what}"));
    let removed = || Undone::from(format!("{id} isn't there any more: it was removed."));
    let mut ev_rx = b.subscribe().await.map_err(|e| e.to_string())?;
    let pb = if !json {
        let initial = b.transfers_get(id).await.map_err(|e| e.to_string())?;
        let (len, pos) = bar_position(&initial);
        let pb = bars.add(ProgressBar::new(len));
        pb.set_style(progress_style());
        pb.set_message(transfer_pb_msg(&initial));
        pb.set_position(pos);
        Some(pb)
    } else {
        None
    };

    let mut poll = tokio::time::interval(Duration::from_millis(250));
    // Events tell everything, unless some were missed.
    let mut ask = true;
    let mut up = b.connection_state();
    let (mut lost, mut known) = (None, None::<TransferSummary>);
    let mut told = Told::default();
    // Also while it's at something else.
    let mut stop = pin!(tokio::signal::ctrl_c());
    loop {
        let t = tokio::select! {
            biased;
            _ = &mut stop => {
                if detach {
                    if let Some(ref pb) = pb {
                        pb.abandon_with_message("detached; transfer continues in the daemon");
                    }
                    if !json {
                        say(format!("Transfer {id} continues in the background (`fsh watch` to follow)."));
                    }
                    return Err(STOPPED);
                }
                let _ = b.pause(id).await;
                if let Some(ref pb) = pb {
                    pb.abandon_with_message("paused (Ctrl-C); progress saved");
                }
                if json {
                    if let Ok(t) = b.transfers_get(id).await {
                        print_json(&transfer_to_json(&t))?;
                    }
                } else {
                    say(format!("Transfer {id} paused; progress saved for next resume."));
                }
                return Err(STOPPED);
            }
            _ = connection_changes(&mut up) => {
                ask = true;
                continue;
            }
            _ = poll.tick(), if ask => match b.transfers_get(id).await {
                Ok(t) => {
                    (lost, ask) = (None, false);
                    t
                }
                Err(e) if e.to_rpc_code_and_message().0 == codes::NOT_FOUND => {
                    return Err(removed());
                }
                // The service may be restarting.
                Err(e) => {
                    let since = *lost.get_or_insert_with(Instant::now);
                    if since.elapsed() > GIVE_UP {
                        return Err(e.to_string().into());
                    }
                    continue;
                }
            },
            ev = Event::next(&mut ev_rx) => match ev {
                Some(Event::Progress { id: eid, bytes_done, bytes_total }) if eid == id => {
                    if let Some(ref pb) = pb {
                        pb.set_length(bytes_total.max(1));
                        pb.set_position(bytes_done);
                    }
                    continue;
                }
                Some(Event::Hashing { id: eid, hashing }) if eid == id => {
                    let Some(mut t) = known.take() else { continue };
                    t.hashed(hashing);
                    t
                }
                Some(Event::TransferUpdated { transfer }) if transfer.id == id => transfer,
                Some(Event::TransferRemoved { id: gone, .. }) if gone == id => return Err(removed()),
                Some(Event::Missed) => {
                    ask = true;
                    continue;
                }
                Some(_) => continue,
                None => return Err(IpcError::Closed.to_string().into()),
            }
        };
        if let Some(ref pb) = pb {
            let (len, pos) = bar_position(&t);
            pb.set_length(len);
            pb.set_position(pos);
            pb.set_message(transfer_pb_msg(&t));
        }
        if !t.status.is_terminal() {
            told.say(&t, pb.as_ref());
            known = Some(t);
            continue;
        }
        if let Some(ref pb) = pb {
            pb.finish_with_message(transfer_pb_msg(&t));
        }
        if json {
            print_json(&transfer_to_json(&t))?;
        } else {
            say(format!("\n{}", format_transfer_row(&t)));
        }
        return match t.status {
            Status::Failed { reason } => Err(format!("transfer failed: {reason}").into()),
            Status::Rejected { reason } => Err(format!("transfer rejected: {reason}").into()),
            Status::Cancelled { reason, .. } => Err(format!("transfer cancelled: {reason}").into()),
            _ => Ok(()),
        };
    }
}

/// A line for each transfer, of those that are watched.
struct Bars {
    only: Option<TransferId>,
    all: MultiProgress,
    of: HashMap<TransferId, (ProgressBar, TransferSummary)>,
}

impl Bars {
    fn watched(&self, id: Option<TransferId>) -> bool {
        self.only.is_none() || id == self.only
    }

    fn show(&mut self, t: &TransferSummary) {
        let ended = t.status.is_terminal();
        if !self.watched(Some(t.id)) || (ended && !self.of.contains_key(&t.id)) {
            return;
        }
        let (bar, known) = self.of.entry(t.id).or_insert_with(|| {
            let bar = self.all.add(ProgressBar::new(1));
            bar.set_style(progress_style());
            (bar, t.clone())
        });
        *known = t.clone();
        let (len, pos) = bar_position(t);
        bar.set_length(len);
        bar.set_position(pos);
        bar.set_message(transfer_pb_msg(t));
        if ended {
            bar.finish();
        }
    }
}

async fn handle_watch(
    b: Arc<dyn Backend>,
    only: Option<TransferId>,
    json: bool,
) -> Result<(), Undone> {
    let mut events = b.subscribe().await.map_err(|e| e.to_string())?;
    let mut bars = Bars {
        only,
        all: MultiProgress::new(),
        of: HashMap::new(),
    };
    if !json {
        let all = b.transfers_list().await.map_err(|e| e.to_string())?;
        all.iter().for_each(|t| bars.show(t));
        if bars.of.is_empty() {
            let _ = bars
                .all
                .println("Watching for transfer events (Ctrl-C to stop)...");
        }
    }
    let mut stop = pin!(tokio::signal::ctrl_c());
    loop {
        let event = tokio::select! {
            biased;
            _ = &mut stop => return Ok(()),
            event = Event::next(&mut events) => event,
        };
        let Some(event) = event else { return Ok(()) };
        if json {
            if bars.watched(event.transfer()) || matches!(event, Event::Missed) {
                print_json(&event)?;
            }
            continue;
        }
        let known = bars.watched(event.transfer());
        match event {
            Event::Missed => {
                let all = b.transfers_list().await.unwrap_or_default();
                all.iter().for_each(|t| bars.show(t));
            }
            _ if !known => {}
            Event::OfferReceived { transfer } | Event::TransferUpdated { transfer } => {
                bars.show(&transfer);
            }
            Event::Progress {
                id,
                bytes_done,
                bytes_total,
            } => {
                if let Some((bar, _)) = bars.of.get(&id) {
                    bar.set_length(bytes_total.max(1));
                    bar.set_position(bytes_done);
                }
            }
            Event::Hashing { id, hashing } => {
                if let Some((_, known)) = bars.of.get(&id) {
                    let mut t = known.clone();
                    t.hashed(hashing);
                    bars.show(&t);
                }
            }
            Event::FileCompleted { path, .. } => {
                let _ = bars.all.println(format!("completed: {}", path.display()));
            }
            Event::Warning { message, .. } => {
                let _ = bars.all.println(format!("warning: {message}"));
            }
            _ => {}
        }
    }
}

async fn handle_daemon(
    cmd: DaemonCmd,
    json: bool,
    socket: Option<&str>,
    state_dir: Option<&Path>,
    download_dir: Option<&Path>,
) -> Result<(), Undone> {
    // Where it is may be in the settings it's started with.
    let config = match &cmd.sub {
        DaemonSub::Start { config, .. } => config.as_deref(),
        _ => None,
    };
    let folder = match state_dir {
        Some(dir) => Ok(dir.to_path_buf()),
        None => lock::state_dir(config),
    };
    let folder = match (folder, socket) {
        // It's reached all the same.
        (Err(_), Some(_)) => PathBuf::new(),
        (folder, _) => folder.map_err(|e| e.to_string())?,
    };
    // That changes with each start.
    let find = || match socket {
        Some(s) => Endpoint::from_user_arg(s),
        None => endpoint_of(&folder),
    };
    let endpoint = find();
    match cmd.sub {
        DaemonSub::Status => match IpcBackend::connect(endpoint.clone()).await {
            Ok(client) => {
                let st = client.status().await.map_err(|e| e.to_string())?;
                if json {
                    print_json(&serde_json::json!({
                        "running": true,
                        "endpoint": endpoint.to_string(),
                        "status": status_to_json(&st),
                    }))?;
                } else {
                    println!("Daemon is running at {endpoint}");
                    print!("{}", format_status(&st));
                }
                Ok(())
            }
            Err(e) if e.is_not_running() => {
                if json {
                    print_json(&serde_json::json!({
                        "running": false,
                        "endpoint": endpoint.to_string(),
                    }))?;
                } else {
                    println!("Daemon is not running (endpoint: {endpoint}).");
                }
                Err(NOT_RUNNING)
            }
            Err(e) => Err(e.to_string().into()),
        },
        DaemonSub::Stop => {
            let client = IpcBackend::connect(endpoint.clone())
                .await
                .map_err(|e| format!("cannot connect to daemon at {endpoint}: {e}"))?;
            let stopped = lock::stop(&client, &folder).await;
            stopped.map_err(|e| e.to_string())?;
            print_ok(
                json,
                &serde_json::json!({ "stopped": true, "endpoint": endpoint.to_string() }),
                &format!("Daemon at {endpoint} stopped."),
            )
        }
        DaemonSub::Start { foreground, config } => {
            if IpcBackend::connect(endpoint.clone()).await.is_ok() {
                return print_ok(
                    json,
                    &serde_json::json!({ "started": false, "already_running": true, "endpoint": endpoint.to_string() }),
                    &format!("Daemon is already running at {endpoint}."),
                );
            }

            let bin = find_daemon_binary();
            let mut proc_cmd = std::process::Command::new(&bin);
            if let Some(c) = config {
                proc_cmd.arg("--config").arg(c);
            }
            if let Some(s) = state_dir {
                proc_cmd.arg("--state-dir").arg(s);
            }
            if let Some(d) = download_dir {
                proc_cmd.arg("--download-dir").arg(d);
            }
            if let Some(sock) = socket {
                proc_cmd.arg("--socket").arg(sock);
            }

            if foreground {
                let status = proc_cmd
                    .status()
                    .map_err(|e| format!("failed to launch {bin:?}: {e}"))?;
                if !status.success() {
                    return Err(format!("fileshared exited with status {status}").into());
                }
                return Ok(());
            }

            proc_cmd
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            let mut child = proc_cmd
                .spawn()
                .map_err(|e| format!("failed to start {bin:?}: {e}"))?;

            // A long history takes a while to read.
            let since = Instant::now();
            while since.elapsed() < Duration::from_secs(60) {
                let endpoint = find();
                if IpcBackend::connect(endpoint.clone()).await.is_ok() {
                    return print_ok(
                        json,
                        &serde_json::json!({ "started": true, "pid": child.id(), "endpoint": endpoint.to_string() }),
                        &format!("Started fileshared (pid {}) at {endpoint}.", child.id()),
                    );
                }
                if let Ok(Some(status)) = child.try_wait() {
                    return Err(format!(
                        "fileshared ended at once ({status}). `fsh daemon start --foreground` says why."
                    )
                    .into());
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let pid = child.id();
            Err(format!("fileshared was started (pid {pid}), but doesn't answer yet.").into())
        }
    }
}

fn find_daemon_binary() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate = dir.join(if cfg!(windows) {
                "fileshared.exe"
            } else {
                "fileshared"
            });
            if candidate.exists() {
                return candidate;
            }
        }
    }
    PathBuf::from("fileshared")
}

fn progress_style() -> ProgressStyle {
    ProgressStyle::with_template(
        "{spinner:.green} [{elapsed_precise}] [{wide_bar:.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec}, {eta}) {msg}",
    )
    .unwrap_or_else(|_| ProgressStyle::default_bar())
    .progress_chars("#>-")
}

/// Says why a transfer doesn't go on, once each.
#[derive(Default)]
struct Told(Option<String>);

impl Told {
    fn say(&mut self, t: &TransferSummary, bar: Option<&ProgressBar>) {
        let why = crate::format::waits_for(t);
        if why == self.0 {
            return;
        }
        if let Some(why) = &why {
            let say = || eprintln!("{why}");
            bar.map_or_else(say, |bar| bar.suspend(say));
        }
        self.0 = why;
    }
}

/// Wait until a send's files are hashed (its offer is saved), showing
/// progress.
async fn wait_prepared(
    bars: &MultiProgress,
    b: Arc<dyn Backend>,
    id: TransferId,
    json: bool,
) -> Result<(), Undone> {
    let mut events = b.subscribe().await.map_err(|e| e.to_string())?;
    let mut t = b.transfers_get(id).await.map_err(|e| e.to_string())?;
    let mut pb: Option<ProgressBar> = None;
    let mut told = Told::default();
    loop {
        let Some(h) = &t.preparing else {
            if let Some(pb) = pb {
                pb.finish_and_clear();
            }
            return match &t.status {
                Status::Failed { reason } => Err(reason.clone().into()),
                Status::Cancelled { reason, .. } => Err(format!("cancelled: {reason}").into()),
                _ => Ok(()),
            };
        };
        if !json {
            let bar = pb.get_or_insert_with(|| {
                let pb = bars.add(ProgressBar::new(h.bytes_total.max(1)));
                pb.set_style(progress_style());
                pb
            });
            bar.set_length(h.bytes_total.max(1));
            bar.set_position(h.bytes_done);
            bar.set_message(transfer_pb_msg(&t));
        }
        told.say(&t, pb.as_ref());
        match Event::next(&mut events).await {
            Some(Event::Hashing { id: which, hashing }) if which == id => t.hashed(hashing),
            Some(Event::TransferUpdated { transfer }) if transfer.id == id => t = transfer,
            Some(e) if e.transfer() == Some(id) || matches!(e, Event::Missed) => {
                t = b.transfers_get(id).await.map_err(|e| e.to_string())?;
            }
            Some(_) => {}
            None => return Err(IpcError::Closed.to_string().into()),
        }
    }
}

/// What a progress bar shows: hashing while the files are prepared (or
/// checked after a restart), the transfer itself otherwise.
fn bar_position(t: &TransferSummary) -> (u64, u64) {
    match t.hashing() {
        Some(h) => (h.bytes_total.max(1), h.bytes_done),
        None => (t.bytes_total.max(1), t.bytes_done),
    }
}

fn transfer_pb_msg(t: &TransferSummary) -> String {
    if t.paused_local {
        return format!("{} [paused]", t.id);
    }
    if let Some(h) = &t.preparing {
        return format!("{} [preparing: {}]", t.id, crate::format::hashing_text(h));
    }
    if let Some(h) = &t.checking_progress {
        return format!(
            "{} [checking saved data: {}]",
            t.id,
            crate::format::hashing_text(h)
        );
    }
    let path = t
        .paths
        .first()
        .map(|p| {
            if p.relayed {
                format!("relayed/{}", p.transport)
            } else {
                format!("direct/{}", p.transport)
            }
        })
        .unwrap_or_else(|| "connecting".into());
    format!("{} [{}]", t.id, path)
}

fn parse_transfer_id(s: &str) -> Result<TransferId, String> {
    let trimmed = s.trim();
    let id = match trimmed.len() == 36 && trimmed.matches('-').count() == 4 {
        true => trimmed.replace('-', "").parse(),
        false => trimmed.parse(),
    };
    id.map_err(|_| format!("{s:?} isn't the ID of a transfer: `fsh ls` shows them."))
}

fn parse_peer_id(s: &str) -> Result<PeerId, String> {
    s.trim()
        .parse::<PeerId>()
        .map_err(|e| format!("invalid peer id {s:?}: {e}"))
}

fn absolutize_path(p: PathBuf) -> Result<PathBuf, String> {
    if p.is_absolute() {
        Ok(p)
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(p))
            .map_err(|e| format!("cannot resolve path: {e}"))
    }
}

fn resolve_abs_paths(paths: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    paths
        .iter()
        .map(|p| {
            std::fs::canonicalize(p).map_err(|e| match e.kind() {
                std::io::ErrorKind::NotFound => format!("There's nothing at {}.", p.display()),
                _ => format!("Can't open {}: {e}", p.display()),
            })
        })
        .collect()
}

/// What the user types; nothing if nobody can.
async fn typed(prompt: &str) -> Result<Option<String>, Undone> {
    print!("{prompt}");
    io::stdout().flush().map_err(|e| e.to_string())?;
    let (done, line) = tokio::sync::oneshot::channel();
    // Nothing can stop it from waiting, so nothing waits for it.
    std::thread::spawn(move || {
        let mut line = String::new();
        let read = io::stdin().lock().read_line(&mut line);
        let _ = done.send(read.map(|n| (n > 0).then(|| line.trim().to_string())));
    });
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            println!();
            Err(STOPPED)
        }
        line = line => Ok(line.map_err(|e| e.to_string())?.map_err(|e| e.to_string())?),
    }
}

async fn prompt_confirm(prompt: &str) -> Result<bool, Undone> {
    let Some(line) = typed(prompt).await? else {
        return Err("There's nobody to ask here: pass --yes, or use a terminal.".into());
    };
    Ok(matches!(&*line.to_ascii_lowercase(), "y" | "yes"))
}

fn print_json<T: serde::Serialize>(val: &T) -> Result<(), Undone> {
    println!(
        "{}",
        serde_json::to_string_pretty(val).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn print_ok<T: serde::Serialize>(json: bool, val: &T, human: &str) -> Result<(), Undone> {
    if json {
        print_json(val)
    } else {
        println!("{human}");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fileshare_core::{
        engine::FileSummary, store::Status, transport::LinkInfo, wire::Role, Identity,
    };

    #[test]
    fn a_group_is_the_only_one_with_its_name() {
        let me = Identity::generate().peer_id();
        let group = |to: &str, name: &str| Group {
            to: format!("group://{to}"),
            name: name.into(),
            me,
            owner: None,
            asks: false,
            people: Vec::new(),
        };
        let all = [
            group("a", "Family"),
            group("b", "Family"),
            group("c", "Trip"),
        ];
        let the = |called| the_group(&all, called).map(|g| g.to.as_str());
        assert_eq!(the("Trip"), Ok("group://c"));
        assert_eq!(the("group://b"), Ok("group://b"));
        let why = the("Family").unwrap_err();
        assert!(why.contains("group://a, group://b"), "{why}");
        assert!(the("Work").is_err());
    }

    #[test]
    fn who_was_not_sent_anything_is_named() {
        let sent = |name: &str, error: Option<&str>| Sent {
            to: "someone".into(),
            name: Some(name.into()),
            id: None,
            error: error.map(Into::into),
        };
        let all = [
            sent("Ann", None),
            sent("Bob", Some("Away.")),
            sent("Eve", Some("Too large.")),
            sent("Zoe", Some("Away.")),
        ];
        assert_eq!(Sent::missed(&all[..1]), None);
        let said = "Not sent to Bob and Zoe: Away. Not sent to Eve: Too large.";
        assert_eq!(Sent::missed(&all).as_deref(), Some(said));
    }

    #[test]
    fn offer_formatter_shows_all_security_and_path_details() {
        let sender = Identity::generate().peer_id();
        let me = Identity::generate().peer_id();
        let t = TransferSummary {
            unheard: false,
            stranger: false,
            shared: None,
            as_of: 0,
            id: TransferId([0xAB; 16]),
            role: Role::Receiver,
            peer: sender,
            peer_name: Some("Alice".into()),
            peer_fingerprint: sender.fingerprint(),
            peer_verified: false,
            sas: PeerId::sas(&sender, &me),
            status: Status::AwaitingDecision,
            paused_local: false,
            paused_remote: false,
            remote_pause: None,
            message: Some("Vacation photos".into()),
            short: None,
            parts: None,
            files: vec![
                FileSummary {
                    index: 0,
                    path: "photos/a.jpg".into(),
                    size: 2048,
                    root: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
                    mime: None,
                    mtime: None,
                    accepted: true,
                    bytes_done: 0,
                    destination: Some(PathBuf::from("/tmp/dl/photos/a.jpg")),
                    complete: false,
                    failed: None,
                    waits: None,
                    priority: Default::default(),
                },
                FileSummary {
                    index: 1,
                    path: "photos/b.jpg".into(),
                    size: 4096,
                    root: "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210".into(),
                    mime: None,
                    mtime: None,
                    accepted: true,
                    bytes_done: 0,
                    destination: Some(PathBuf::from("/tmp/dl/photos/b.jpg")),
                    complete: false,
                    failed: None,
                    waits: None,
                    priority: Default::default(),
                },
            ],
            bytes_total: 6144,
            bytes_done: 0,
            dest_dir: Some(PathBuf::from("/tmp/dl")),
            paths: vec![LinkInfo {
                transport: "tcp".into(),
                remote: "tcp://127.0.0.1:7000".into(),
                relayed: false,
                via: None,
            }],
            created_at: 1,
            paused_reason: None,
            waiting_for_unmetered: false,
            allow_metered: false,
            rate_limit: None,
            checking: false,
            checking_progress: None,
            preparing: None,
        };

        let rendered = format_full_offer(&t, Some(&[1]), Some(Path::new("/tmp/custom")));
        assert!(rendered.contains("Alice"));
        assert!(rendered.contains(&sender.fingerprint()));
        assert!(rendered.contains(&PeerId::sas(&sender, &me)));
        assert!(rendered.contains("UNVERIFIED"));
        assert!(rendered.contains("Vacation photos"));
        assert!(rendered.contains("0123456789abcdef"));
        assert!(rendered.contains("fedcba9876543210"));
        let custom = Path::new("/tmp/custom").join("photos").join("b.jpg");
        assert!(rendered.contains(&custom.display().to_string()));
        assert!(rendered.contains("Selected: 1 files"));
    }

    #[test]
    fn qr_renders_unicode() {
        let art = render_qr_unicode("fileshare://peer/abc").unwrap();
        assert!(!art.is_empty());
    }
}
