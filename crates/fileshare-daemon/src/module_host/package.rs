//! Added modules: getting a package and what's in it.
#![cfg_attr(feature = "app-store", allow(dead_code))]

use super::{wasm, Modules, Runs};
use fileshare_ipc::{
    module::{Manifest, Need, INTERFACE},
    IpcError, Result,
};
use serde::Serialize;
use std::{
    io::{self, Read},
    path::{Component, Path, PathBuf},
    time::Duration,
};

/// What a package may take up, unpacked.
const MAX_PACKAGE: u64 = 500 * 1024 * 1024;
/// Shorter than a client waits for an answer.
const FETCH_WITHIN: Duration = Duration::from_secs(40);
/// What isn't a module users can add: the built-in ones, also those this build
/// doesn't have, and addresses that mean something else.
const TAKEN: [&str; 17] = [
    "bluetooth",
    "file",
    "fileshare",
    "http",
    "https",
    "ice",
    "kad",
    "lan",
    "mailbox",
    "mainline",
    "module",
    "nostr",
    "quic",
    "relay",
    "rendezvous",
    "tcp",
    "webrtc",
];

/// A fetched package waiting for the user's yes.
struct Waiting {
    token: u64,
    manifest: Manifest,
}

/// Held while modules come and go. Counts the packages fetched.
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
    /// What the user has to allow, if that one wasn't allowed it already.
    asks: Vec<&'static str>,
}

impl Modules {
    /// Start the modules that came with the app and those that were added.
    pub(super) fn launch_added(&self) {
        // One that was added when the app didn't have it yet gives way.
        let all = packages(self.bundled.as_deref()).map(|(m, at)| (m, Runs::Bundled(at)));
        let added = packages(Some(&self.shared.dir)).map(|(m, at)| (m, Runs::Added(at)));
        for (m, runs) in all.chain(added.filter(|_| cfg!(not(feature = "app-store")))) {
            if !self.is_built_in(&m.id) {
                self.launch(m, runs);
            }
        }
    }

    fn is_built_in(&self, id: &str) -> bool {
        let all = self.all.lock().unwrap();
        let added = |p: &super::Running| matches!(p.runs, Runs::Added(_));
        all.get(id).is_some_and(|p| !added(p))
    }

    /// Stop a module and wait until it's gone. `false` if there's none.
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
        let (current, had) = current
            .map(|p| (p.manifest.version.clone(), p.manifest.needs.clone()))
            .unzip();
        fetched.0 += 1;
        let token = fetched.0;
        fetched.1 = Some(Waiting {
            token,
            manifest: manifest.clone(),
        });
        let had = had.unwrap_or_default();
        let new = manifest.needs.iter().filter(|n| !had.contains(n));
        Ok(Offer {
            token,
            asks: new.map(|n| n.says()).collect(),
            manifest,
            from,
            installed: current,
        })
    }

    pub(super) async fn install(&self, token: u64) -> Result<()> {
        let mut fetched = self.fetched.0.lock().await;
        let new = fetched.1.take_if(|f| f.token == token);
        let gone =
            || IpcError::InvalidParams("Another module was fetched since. Try again.".into());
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
            tracing::info!(module = m.id, version = m.version, "starting module");
            let at = self.shared.dir.join(&m.id);
            self.launch(m, Runs::Added(at));
        }
        put
    }

    pub(super) async fn remove_module(&self, id: String) -> Result<()> {
        let _busy = self.fetched.0.lock().await;
        if self.is_built_in(&id) || !self.halt(&id).await {
            return Err(IpcError::NotFound(format!(
                "There's no module {id:?} to remove."
            )));
        }
        self.shared.forget(&id);
        let dir = self.shared.dir.clone();
        blocking(move || {
            wasm::forget(&dir, &id);
            clear(&data_dir(&dir, &id))?;
            clear(&dir.join(&id))
        })
        .await
    }
}

/// The packages in a folder, each in one with its module's name.
fn packages(dir: Option<&Path>) -> impl Iterator<Item = (Manifest, PathBuf)> {
    let entries = dir.and_then(|d| std::fs::read_dir(d).ok()).into_iter();
    let paths = entries.flatten().flatten().map(|e| e.path());
    paths.filter_map(|path| {
        let id = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if !valid_id(id) || !path.is_dir() {
            return None;
        }
        match manifest(&path) {
            Ok(m) if m.id == id => Some((m, path)),
            Ok(m) => {
                tracing::warn!(id, says = m.id, "ignoring a module with another one's name");
                None
            }
            Err(e) => {
                tracing::warn!(id, "ignoring a module: {e}");
                None
            }
        }
    })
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

pub fn data_dir(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("{id}.data"))
}

fn valid_id(id: &str) -> bool {
    let ok = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
    (2..=32).contains(&id.len()) && id.chars().all(ok) && id.starts_with(|c: char| c != '-')
}

/// A module's description of itself, checked.
fn manifest(dir: &Path) -> std::result::Result<Manifest, String> {
    #[derive(serde::Deserialize)]
    struct Made {
        interface: u32,
    }
    let at = dir.join("module.json");
    let text = std::fs::read(&at).map_err(|_| "this isn't a FileShare module".to_string())?;
    let bad = |e: serde_json::Error| format!("module.json: {e}");
    // First, as a newer one may say things that mean nothing here.
    let made: Made = serde_json::from_slice(&text).map_err(bad)?;
    if made.interface > INTERFACE {
        return Err("it needs a newer version of FileShare".into());
    }
    let m: Manifest = serde_json::from_slice(&text).map_err(bad)?;
    if !valid_id(&m.id) || TAKEN.contains(&m.id.as_str()) {
        return Err(format!("module.json: {:?} can't be a module's id", m.id));
    }
    let shown = [&m.name, &m.version, &m.description];
    let shown = shown.into_iter().chain(&m.homepage);
    if m.name.trim().is_empty() || shown.flat_map(|s| s.chars()).any(char::is_control) {
        return Err("module.json: its name or description can't be shown".into());
    }
    if !dir.join(wasm::PROGRAM).is_file() {
        return Err(format!("its program {} is missing", wasm::PROGRAM));
    }
    if let Some(service) = &m.service {
        let normal = |c| matches!(c, Component::Normal(_));
        if !service.setup.components().all(normal) || !dir.join(&service.setup).is_file() {
            return Err(format!("its setup {} is missing", service.setup.display()));
        }
        if !m.needs.contains(&Need::Administrator) {
            return Err("module.json: a service needs \"administrator\"".into());
        }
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
                "https://github.com/{owner}/{name}/releases/latest/download/{name}.tar.gz"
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
        Err(ureq::Error::StatusCode(404)) => Err(format!("There's no package at {url}")),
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

    const JSON: &str =
        r#"{"id":"echo","type":"transfer","name":"Echo","version":"1","interface":1}"#;
    const ROOT: &str = r#"{"id":"echo","type":"service","name":"Echo","version":"1","interface":1,
        "needs":["administrator"],"service":{"setup":"bin/setup","socket":"/run/echo.sock"}}"#;

    #[test]
    fn packages_stay_in_their_folder() {
        let dir = tempfile::tempdir().unwrap();
        let to = |name: &str| {
            let to = dir.path().join(name);
            std::fs::create_dir(&to).unwrap();
            to
        };
        let good = package(&[
            ("module.json", ROOT),
            ("module.wasm", "x"),
            ("bin/setup", "x"),
        ]);
        let at = to("good");
        assert_eq!(unpack(&good[..], &at).unwrap().id, "echo");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = at.join("bin/setup").metadata().unwrap().permissions();
            assert_eq!(mode.mode() & 0o7111, 0o111, "runs, but not as someone else");
        }
        let out = package(&[("../out", "x"), ("module.json", JSON), ("module.wasm", "x")]);
        assert!(unpack(&out[..], &to("bad")).is_err());
        assert!(!dir.path().join("out").exists());

        let missing = package(&[("module.json", JSON)]);
        assert!(unpack(&missing[..], &to("missing")).is_err());
        for (i, (json, was, is)) in [
            (JSON, r#""echo""#, r#""bluetooth""#),
            (JSON, r#""echo""#, r#""../x""#),
            (JSON, r#""transfer""#, r#""magic""#),
            (JSON, r#""interface":1"#, r#""interface":99"#),
            (ROOT, "bin/setup", "/bin/sh"),
            (ROOT, "bin/setup", "../../bin/sh"),
            (ROOT, r#""administrator""#, ""),
        ]
        .iter()
        .enumerate()
        {
            let json = json.replacen(was, is, 1);
            let p = package(&[
                ("module.json", &json),
                ("module.wasm", "x"),
                ("bin/setup", "x"),
            ]);
            assert!(unpack(&p[..], &to(&i.to_string())).is_err(), "{json}");
        }
        assert!(unpack(&b"not a package"[..], &to("junk")).is_err());
    }

    #[test]
    fn built_in_modules_keep_their_names() {
        for m in [crate::modules::connections(), crate::modules::services()].concat() {
            let about = m.about();
            assert!(TAKEN.contains(&&*about.id), "{} can be taken", about.id);
            assert!(!about.name.is_empty() && !about.description.is_empty());
        }
    }

    #[test]
    fn sources_are_projects_links_and_files() {
        let latest = "https://github.com/me/thing/releases/latest/download/thing.tar.gz";
        let latest = Source::Url(latest.into());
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
