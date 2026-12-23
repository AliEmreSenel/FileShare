//! Installed plugins: getting a package, what's in it, and running it.

use super::{Plugins, Runs, Shared};
use fileshare_ipc::{
    plugin::{self, Manifest},
    IpcError, Result,
};
use serde::Serialize;
use std::{
    io::{self, Read},
    path::{Component, Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, BufReader},
    process::{Child, Command},
};

/// What a package may take up, unpacked.
const MAX_PACKAGE: u64 = 500 * 1024 * 1024;
/// Shorter than a client waits for an answer.
const FETCH_WITHIN: Duration = Duration::from_secs(40);
/// Addresses that mean something else. The built-in plugins' are FileShare's.
const TAKEN: [&str; 5] = ["bluetooth", "fileshare", "file", "http", "https"];

/// A fetched package waiting for the user's yes.
struct Waiting {
    token: u64,
    manifest: Manifest,
}

/// Held while plugins come and go. Counts the packages fetched.
#[derive(Default)]
pub struct Fetched(tokio::sync::Mutex<(u64, Option<Waiting>)>);

/// A fetched package, for the user to decide about.
#[derive(Serialize)]
pub struct Offer {
    token: u64,
    #[serde(flatten)]
    manifest: Manifest,
    from: String,
    /// The version it would replace.
    installed: Option<String>,
}

impl Plugins {
    pub(super) fn launch_installed(&self) {
        let entries = std::fs::read_dir(&self.shared.dir).into_iter().flatten();
        for path in entries.flatten().map(|e| e.path()) {
            let id = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if !valid_id(id) || !path.is_dir() {
                continue;
            }
            match manifest(&path) {
                Ok(m) if m.id == id && !self.is_built_in(id) => self.launch(m, Runs::Installed),
                Ok(m) => {
                    tracing::warn!(id, says = m.id, "ignoring a plugin with another one's name")
                }
                Err(e) => tracing::warn!(id, "ignoring a plugin: {e}"),
            }
        }
    }

    fn is_built_in(&self, id: &str) -> bool {
        let all = self.all.lock().unwrap();
        all.get(id).is_some_and(|p| matches!(p.runs, Runs::Here(_)))
    }

    /// Stop a plugin and wait until it's gone. `false` if there's none.
    async fn halt(&self, id: &str) -> bool {
        let Some(p) = self.all.lock().unwrap().remove(id) else {
            return false;
        };
        let _ = p.stop.send(true);
        let _ = p.task.await;
        true
    }

    pub(super) async fn fetch(&self, from: String) -> Result<Offer> {
        let mut fetched = self.fetched.0.lock().await;
        fetched.1 = None;
        let to = self.shared.dir.join(".new");
        let (manifest, from) = blocking(move || {
            let (from, package) = open(&from)?;
            clear(&to)?;
            std::fs::create_dir_all(&to).map_err(|e| e.to_string())?;
            Ok((unpack(package, &to)?, from))
        })
        .await?;
        if self.is_built_in(&manifest.id) {
            let why = format!("{} is built into FileShare already.", manifest.name);
            return Err(IpcError::InvalidParams(why));
        }
        let installed = self.all.lock().unwrap();
        let current = installed.get(&manifest.id);
        let current = current.map(|p| p.manifest.version.clone());
        fetched.0 += 1;
        let token = fetched.0;
        fetched.1 = Some(Waiting {
            token,
            manifest: manifest.clone(),
        });
        Ok(Offer {
            token,
            manifest,
            from,
            installed: current,
        })
    }

    pub(super) async fn install(&self, token: u64) -> Result<()> {
        let mut fetched = self.fetched.0.lock().await;
        let new = fetched.1.take_if(|f| f.token == token);
        let gone =
            || IpcError::InvalidParams("Another plugin was fetched since. Try again.".into());
        let manifest = new.ok_or_else(gone)?.manifest;
        self.halt(&manifest.id).await;
        let (dir, id) = (self.shared.dir.clone(), manifest.id.clone());
        let put = blocking(move || {
            let (old, at) = (dir.join(".old"), dir.join(&id));
            clear(&old)?;
            if at.exists() {
                std::fs::rename(&at, &old).map_err(|e| e.to_string())?;
            }
            if let Err(e) = std::fs::rename(dir.join(".new"), &at) {
                let _ = std::fs::rename(&old, &at);
                return Err(e.to_string());
            }
            // The new one is in place; leftovers go the next time.
            let _ = clear(&old);
            Ok(())
        });
        let put = put.await;
        // Whichever is there now: the new one, or the old one again.
        if let Ok(m) = self::manifest(&self.shared.dir.join(&manifest.id)) {
            tracing::info!(plugin = m.id, version = m.version, "starting plugin");
            self.launch(m, Runs::Installed);
        }
        put
    }

    pub(super) async fn remove_plugin(&self, id: String) -> Result<()> {
        let _busy = self.fetched.0.lock().await;
        if self.is_built_in(&id) || !self.halt(&id).await {
            return Err(IpcError::NotFound(format!(
                "There's no plugin {id:?} to remove."
            )));
        }
        self.shared.forget(&id);
        let dir = self.shared.dir.clone();
        blocking(move || {
            clear(&data_dir(&dir, &id))?;
            clear(&dir.join(&id))
        })
        .await
    }
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> std::result::Result<T, String> + Send + 'static,
) -> Result<T> {
    let done = tokio::task::spawn_blocking(work).await;
    done.map_err(|e| IpcError::Protocol(e.to_string()))?
        .map_err(IpcError::Protocol)
}

/// Remove a folder that may not be there.
fn clear(dir: &Path) -> std::result::Result<(), String> {
    match std::fs::remove_dir_all(dir) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(format!("{}: {e}", dir.display())),
        _ => Ok(()),
    }
}

fn data_dir(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("{id}.data"))
}

/// Start an installed plugin's program, to talk to over its stdin and stdout.
pub fn start(
    shared: &Shared,
    manifest: &Manifest,
) -> Result<(impl AsyncRead + AsyncWrite + Unpin + Send, Child)> {
    let id = &manifest.id;
    let data = data_dir(&shared.dir, id);
    std::fs::create_dir_all(&data)?;
    let dir = shared.dir.join(id);
    let mut command = Command::new(dir.join(&manifest.program));
    command
        .current_dir(&dir)
        .env(plugin::DATA_DIR, &data)
        .env(plugin::SOCKET, &shared.endpoint)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    let mut child = command.spawn()?;
    let piped = || io::Error::other("no pipe");
    let stream = tokio::io::join(
        child.stdout.take().ok_or_else(piped)?,
        child.stdin.take().ok_or_else(piped)?,
    );
    if let Some(err) = child.stderr.take() {
        let id = id.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(err).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                tracing::info!(plugin = id, "{line}");
            }
        });
    }
    Ok((stream, child))
}

fn valid_id(id: &str) -> bool {
    let ok = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
    (2..=32).contains(&id.len()) && id.chars().all(ok) && id.starts_with(|c: char| c != '-')
}

/// A plugin's description of itself, checked.
fn manifest(dir: &Path) -> std::result::Result<Manifest, String> {
    let at = dir.join("plugin.json");
    let text = std::fs::read(&at).map_err(|_| "this isn't a FileShare plugin".to_string())?;
    let m: Manifest = serde_json::from_slice(&text).map_err(|e| format!("plugin.json: {e}"))?;
    if !valid_id(&m.id) || TAKEN.contains(&m.id.as_str()) {
        return Err(format!("plugin.json: {:?} can't be a plugin's id", m.id));
    }
    let shown = [&m.name, &m.version, &m.description];
    let shown = shown.into_iter().chain(&m.homepage);
    if m.name.trim().is_empty() || shown.flat_map(|s| s.chars()).any(char::is_control) {
        return Err("plugin.json: its name or description can't be shown".into());
    }
    let inside = (m.program.components()).all(|c| matches!(c, Component::Normal(_)));
    if !inside || !dir.join(&m.program).is_file() {
        return Err(format!("its program {} is missing", m.program.display()));
    }
    Ok(m)
}

#[derive(Debug, PartialEq, Eq)]
enum Source {
    File(PathBuf),
    Url(String),
}

/// What the user typed: a package's path or link, or the GitHub project that
/// publishes it (`owner/name` or its address).
fn source(from: &str) -> std::result::Result<Source, String> {
    let from = from.trim();
    if Path::new(from).is_absolute() {
        return Ok(Source::File(from.into()));
    }
    let project = from
        .strip_prefix("https://github.com/")
        .unwrap_or(from)
        .trim_end_matches('/');
    let named = |s: &str| {
        let ok = |c: char| c.is_ascii_alphanumeric() || "-_.".contains(c);
        !s.is_empty() && !s.starts_with('.') && s.chars().all(ok)
    };
    if let Some((owner, name)) = project.split_once('/') {
        if named(owner) && named(name) {
            return Ok(Source::Url(format!(
                "https://github.com/{owner}/{name}/releases/latest/download/{name}-{}-{}.tar.gz",
                std::env::consts::OS,
                std::env::consts::ARCH,
            )));
        }
    }
    if from.starts_with("https://") {
        return Ok(Source::Url(from.into()));
    }
    Err("Give a GitHub project (owner/name), an https:// link or a package's full path.".into())
}

/// The package, and where it really comes from.
fn open(from: &str) -> std::result::Result<(String, Box<dyn Read>), String> {
    let url = match source(from)? {
        Source::File(path) => {
            let shown = path.display().to_string();
            let file = std::fs::File::open(&path).map_err(|e| format!("{shown}: {e}"))?;
            return Ok((shown, Box::new(io::BufReader::new(file))));
        }
        Source::Url(url) => url,
    };
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .https_only(true)
        .timeout_global(Some(FETCH_WITHIN))
        .build()
        .into();
    match agent.get(&url).call() {
        Ok(r) => Ok((url, Box::new(r.into_body().into_reader()))),
        Err(ureq::Error::StatusCode(404)) => {
            Err(format!("There's no package for this computer at {url}"))
        }
        Err(e) => Err(format!("Couldn't get {url}: {e}")),
    }
}

/// Unpack a `.tar.gz` into the empty folder `to`: files and folders only,
/// and none outside it.
fn unpack(package: impl Read, to: &Path) -> std::result::Result<Manifest, String> {
    let bad = |e: io::Error| format!("The package can't be read: {e}");
    let mut left = MAX_PACKAGE;
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(package));
    for entry in archive.entries().map_err(bad)? {
        let mut entry = entry.map_err(bad)?;
        let kind = entry.header().entry_type();
        if kind.is_pax_global_extensions() {
            continue;
        }
        let path = entry.path().map_err(bad)?.display().to_string();
        if !kind.is_file() && !kind.is_dir() {
            return Err(format!("The package has a link or device in it: {path}"));
        }
        left = left
            .checked_sub(entry.size())
            .ok_or("The package is too big.")?;
        if !entry.unpack_in(to).map_err(bad)? {
            return Err(format!("The package reaches outside its folder: {path}"));
        }
    }
    manifest(to)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn package(files: &[(&str, &str)]) -> Vec<u8> {
        let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut tar = tar::Builder::new(gz);
        for (name, text) in files {
            let mut h = tar::Header::new_gnu();
            // Written as is: `set_path` refuses what a hostile package has.
            h.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
            h.set_size(text.len() as u64);
            h.set_mode(0o4755);
            h.set_cksum();
            tar.append(&h, text.as_bytes()).unwrap();
        }
        tar.into_inner().unwrap().finish().unwrap()
    }

    const JSON: &str = r#"{"id":"echo","name":"Echo","version":"1","program":"bin/echo"}"#;

    #[test]
    fn packages_stay_in_their_folder() {
        let dir = tempfile::tempdir().unwrap();
        let to = |name: &str| {
            let to = dir.path().join(name);
            std::fs::create_dir(&to).unwrap();
            to
        };
        let good = package(&[("plugin.json", JSON), ("bin/echo", "x")]);
        let at = to("good");
        assert_eq!(unpack(&good[..], &at).unwrap().id, "echo");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = at.join("bin/echo").metadata().unwrap().permissions().mode();
            assert_eq!(mode & 0o7111, 0o111, "runs, but not as someone else");
        }
        let out = package(&[("../out", "x"), ("plugin.json", JSON), ("bin/echo", "x")]);
        assert!(unpack(&out[..], &to("bad")).is_err());
        assert!(!dir.path().join("out").exists());

        let missing = package(&[("plugin.json", JSON)]);
        assert!(unpack(&missing[..], &to("missing")).is_err());
        for (i, (was, is)) in [
            (r#""echo""#, r#""bluetooth""#),
            (r#""echo""#, r#""../x""#),
            ("bin/echo", "/bin/sh"),
            ("bin/echo", "../../bin/sh"),
        ]
        .iter()
        .enumerate()
        {
            let json = JSON.replacen(was, is, 1);
            let p = package(&[("plugin.json", &json), ("bin/echo", "x")]);
            assert!(unpack(&p[..], &to(&i.to_string())).is_err(), "{json}");
        }
        assert!(unpack(&b"not a package"[..], &to("junk")).is_err());
    }

    #[test]
    fn sources_are_projects_links_and_files() {
        let latest = Source::Url(format!(
            "https://github.com/me/thing/releases/latest/download/thing-{}-{}.tar.gz",
            std::env::consts::OS,
            std::env::consts::ARCH
        ));
        assert_eq!(source("me/thing").unwrap(), latest);
        assert_eq!(source(" https://github.com/me/thing/ ").unwrap(), latest);
        let link = "https://example.org/a/b.tar.gz";
        assert_eq!(source(link).unwrap(), Source::Url(link.into()));
        let file = std::env::temp_dir().join("p.tar.gz");
        let typed = file.to_str().unwrap();
        assert_eq!(source(typed).unwrap(), Source::File(file.clone()));
        for no in ["", "thing", "http://example.org/p", "../me", "a/b/c"] {
            assert!(source(no).is_err(), "{no}");
        }
    }
}
