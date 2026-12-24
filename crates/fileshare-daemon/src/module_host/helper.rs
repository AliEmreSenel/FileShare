//! What a module has outside FileShare ([`Outside`](fileshare_ipc::module::Outside)):
//! its script sets that up and takes it away again, as administrator.

use super::{Modules, Runs};
use fileshare_ipc::{module::Manifest, IpcError, Result};
use serde::Serialize;
use std::{
    io,
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::io::{AsyncWrite, AsyncWriteExt};

/// How it went, or goes.
#[derive(Clone, Default)]
pub struct Helped {
    busy: bool,
    note: Option<String>,
}

#[derive(Serialize)]
pub struct Helper {
    says: String,
    /// The user can read it before they give their password.
    script: PathBuf,
    installed: bool,
    /// It's being set up or taken away.
    busy: bool,
    note: Option<String>,
}

impl Modules {
    pub(super) fn helper(&self, about: &Manifest, runs: &Runs) -> Option<Helper> {
        let service = about.service.as_ref()?;
        let helped = self.helped.lock().unwrap();
        let Helped { busy, note } = helped.get(&about.id).cloned().unwrap_or_default();
        Some(Helper {
            says: service.says.clone(),
            script: runs.package().join(&service.setup),
            installed: service.socket.exists(),
            busy,
            note,
        })
    }

    pub(super) fn helper_is_busy(&self, id: &str) -> bool {
        let helped = self.helped.lock().unwrap();
        helped.get(id).is_some_and(|h| h.busy)
    }

    /// Set a module's helper up, or take it away: then the module goes too,
    /// if it's to. That waits for the user's password, so how it goes is in
    /// the list of modules.
    pub(super) fn set_helper(&self, id: &str, on: bool, and_module: bool) -> Result<()> {
        let me = self.shared.host.upgrade().ok_or(IpcError::Closed)?;
        let (about, runs) = self.running(id)?;
        if about.service.is_none() {
            return Err(IpcError::NotFound(format!("{} has no helper.", about.name)));
        }
        let mut helped = self.helped.lock().unwrap();
        let now = helped.entry(id.to_string()).or_default();
        if now.busy {
            return Err(IpcError::Protocol(format!(
                "{}'s helper is being set up or removed already.",
                about.name
            )));
        }
        *now = Helped {
            busy: true,
            note: None,
        };
        drop(helped);
        tokio::spawn(me.helper_task(about, runs, on, and_module));
        Ok(())
    }

    async fn helper_task(self: Arc<Self>, about: Manifest, runs: Runs, on: bool, and_module: bool) {
        let mut said = Vec::new();
        let why = run(&about, &runs.package(), on, &mut said).await;
        let why = why.unwrap_or_else(|e| Some(e.to_string()));
        let said = String::from_utf8_lossy(&said).into_owned();
        // What the script wants the user to know.
        let note = said.lines().find_map(|l| l.strip_prefix("NOTE:"));
        let mut note = why.or(note.map(|n| n.trim().to_string()));
        if and_module && note.is_none() {
            note = self.take_out(&about.id).await.err().map(|e| e.to_string());
            if note.is_none() {
                self.helped.lock().unwrap().remove(&about.id);
                return;
            }
        }
        let now = Helped { busy: false, note };
        self.helped.lock().unwrap().insert(about.id, now);
    }
}

impl Runs {
    pub fn package(&self) -> PathBuf {
        match self {
            Self::Bundled(at) | Self::Added(at) => at.clone(),
            Self::Here(_) | Self::Compiled(_) => PathBuf::new(),
        }
    }
}

/// Run the script as root, once the user has given their password. What it
/// prints goes to `out`. Why it didn't work, if it didn't.
#[cfg(target_os = "linux")]
pub async fn run(
    about: &Manifest,
    package: &Path,
    on: bool,
    out: &mut (impl AsyncWrite + Unpin),
) -> io::Result<Option<String>> {
    use std::process::Stdio;
    use tokio::io::{AsyncBufReadExt, BufReader};
    let service = about.service.as_ref();
    let service = service.ok_or(io::ErrorKind::NotFound)?;
    let script = package.join(&service.setup);
    if !script.is_file() {
        let why = format!("This FileShare came without {}'s setup.", about.name);
        return Ok(Some(why));
    }
    let arg = match on {
        // SAFETY: it can't fail.
        true => unsafe { libc::getuid() }.to_string(),
        false => "--remove".into(),
    };
    // systemd asks for the password itself. `pkexec` can't from here:
    // FileShare's service may not gain privileges.
    let run = tokio::process::Command::new("systemd-run")
        .args(["--quiet", "--wait", "--pipe", "--collect", "/bin/sh"])
        .arg(&script)
        .arg(&arg)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn();
    let by_hand = format!(
        "Run this in a terminal: sudo sh '{}' {arg}",
        script.display()
    );
    let Ok(mut run) = run else {
        return Ok(Some(by_hand));
    };
    let from = run.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?;
    let mut lines = BufReader::new(from).lines();
    while let Some(line) = lines.next_line().await? {
        out.write_all(format!("{line}\n").as_bytes()).await?;
    }
    let ran = run.wait_with_output().await?;
    if ran.status.success() {
        return Ok(None);
    }
    let said = String::from_utf8_lossy(&ran.stderr);
    tracing::warn!(module = about.id, "{}: {said}", script.display());
    let why = said.trim().lines().last().unwrap_or("it didn't work");
    let what = match on {
        true => "wasn't set up",
        false => "wasn't removed",
    };
    Ok(Some(format!("{} {what}: {why}. {by_hand}", about.name)))
}

#[cfg(not(target_os = "linux"))]
pub async fn run(
    _: &Manifest,
    _: &Path,
    _: bool,
    _: &mut (impl AsyncWrite + Unpin),
) -> io::Result<Option<String>> {
    Ok(Some("It can't be set up on this system.".into()))
}
