//! Cross-platform local IPC endpoint resolution (`docs/IPC.md`).

use std::{
    fmt,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Endpoint {
    Unix(PathBuf),
    Pipe(String),
}

impl Endpoint {
    pub fn unix(path: impl Into<PathBuf>) -> Self {
        Self::Unix(path.into())
    }

    pub fn pipe(name: impl Into<String>) -> Self {
        Self::Pipe(name.into())
    }

    pub fn from_user_arg(s: &str) -> Self {
        #[cfg(windows)]
        {
            if s.starts_with(r"\\.\pipe\") {
                Self::Pipe(s.to_string())
            } else {
                Self::Pipe(format!(r"\\.\pipe\{}", s.trim_start_matches('\\')))
            }
        }
        #[cfg(not(windows))]
        {
            Self::Unix(PathBuf::from(s))
        }
    }
}

/// Longest Unix socket path accepted on every supported platform.
pub const MAX_UNIX_SOCKET_PATH: usize = 100;

/// Where the service listens, unless it's told where. Others find it by
/// [`crate::lock::endpoint_of`].
///
/// - Unix: `$XDG_RUNTIME_DIR/fileshare/daemon.sock` for the user's own, and
///   `<state dir>/daemon.sock` for any other: that's someone else
/// - Windows: a pipe with a name nobody else can guess, and so not take
pub fn default_endpoint_with_state(state_dir: &Path) -> Endpoint {
    #[cfg(windows)]
    {
        let _ = state_dir;
        let name = fileshare_core::manifest::TransferId::random();
        Endpoint::Pipe(format!(r"\\.\pipe\fileshare-{name}"))
    }
    #[cfg(not(windows))]
    {
        let mine = crate::lock::state_dir(None).is_ok_and(|own| own == state_dir);
        let name = match mine {
            true => "daemon.sock".into(),
            false => {
                use std::hash::{Hash, Hasher};
                let mut name = std::hash::DefaultHasher::new();
                state_dir.hash(&mut name);
                format!("{:016x}.sock", name.finish())
            }
        };
        let folder = |var, sub: &str| {
            let dir = std::env::var_os(var).filter(|x| !x.is_empty())?;
            Some(PathBuf::from(dir).join(sub).join(&name))
        };
        // sockaddr_un paths are limited to ~104 bytes (macOS) / 108 (Linux):
        // take the first candidate that fits.
        let mut candidates = vec![state_dir.join("daemon.sock")];
        if let Some(xdg) = folder("XDG_RUNTIME_DIR", "fileshare") {
            candidates.insert(usize::from(!mine), xdg);
        }
        candidates.extend(folder("HOME", ".fileshare"));
        let first = candidates[0].clone();
        Endpoint::Unix(
            candidates
                .into_iter()
                .find(|p| p.as_os_str().len() <= MAX_UNIX_SOCKET_PATH)
                .unwrap_or(first),
        )
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Endpoint::Unix(p) => write!(f, "{}", p.display()),
            Endpoint::Pipe(p) => f.write_str(p),
        }
    }
}
