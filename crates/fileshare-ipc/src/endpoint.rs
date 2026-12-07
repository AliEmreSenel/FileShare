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

    /// Resolve the default local IPC endpoint per `docs/IPC.md`:
    /// - Unix: `$XDG_RUNTIME_DIR/fileshare/daemon.sock`, falling back to `<state dir>/daemon.sock`
    /// - Windows: `\\.\pipe\fileshare-<username>`
    pub fn default_local() -> Self {
        default_endpoint_with_state(&fileshare_core::engine::default_dirs("fileshare").0)
    }

    /// Resolve the default endpoint given an explicit state directory fallback.
    pub fn default_endpoint_with_state(state_dir: &Path) -> Self {
        default_endpoint_with_state(state_dir)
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

pub fn default_endpoint_with_state(state_dir: &Path) -> Endpoint {
    #[cfg(windows)]
    {
        let _ = state_dir;
        let user = std::env::var("USERNAME")
            .ok()
            .filter(|u| !u.trim().is_empty())
            .unwrap_or_else(|| "user".to_string());
        let sanitized: String = user
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') { c } else { '_' })
            .collect();
        Endpoint::Pipe(format!(r"\\.\pipe\fileshare-{sanitized}"))
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR") {
            let p = PathBuf::from(xdg);
            if !p.as_os_str().is_empty() {
                return Endpoint::Unix(p.join("fileshare").join("daemon.sock"));
            }
        }
        Endpoint::Unix(state_dir.join("daemon.sock"))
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
